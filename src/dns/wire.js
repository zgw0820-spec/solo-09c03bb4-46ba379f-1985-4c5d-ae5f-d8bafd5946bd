// Low-level DNS wire helpers and the strict name decoder used by the replay
// parser. Every loop in here is bounded: malformed input turns into a
// DnsParseError (never into an infinite loop or an unbounded allocation).

export const TYPE_A = 1;
export const TYPE_NS = 2;
export const TYPE_CNAME = 5;
export const TYPE_SOA = 6;
export const TYPE_TXT = 16;
export const TYPE_AAAA = 28;
export const TYPE_SRV = 33;
export const TYPE_IXFR = 251;
export const TYPE_AXFR = 252;
export const CLASS_IN = 1;

export const TYPE_NAMES = {
  1: 'A',
  2: 'NS',
  5: 'CNAME',
  6: 'SOA',
  12: 'PTR',
  15: 'MX',
  16: 'TXT',
  28: 'AAAA',
  33: 'SRV',
  41: 'OPT',
  251: 'IXFR',
  252: 'AXFR',
  255: 'ANY'
};

export const CLASS_NAMES = { 1: 'IN', 2: 'CS', 3: 'CH', 4: 'HS' };

// Record (RR) types allowed inside replay streams.
export const ALLOWED_TYPES = new Set([TYPE_A, TYPE_AAAA, TYPE_CNAME, TYPE_SRV, TYPE_TXT, TYPE_SOA]);
// Question QTYPEs additionally allow the zone-transfer meta types. IXFR/AXFR
// may only appear in questions, never as record TYPEs.
export const ALLOWED_QTYPES = new Set([...ALLOWED_TYPES, TYPE_IXFR, TYPE_AXFR]);

export const MAX_NAME_WIRE = 255;
export const MAX_PACKET_BYTES = 65535;
export const MAX_POINTER_JUMPS = 128;

export class DnsParseError extends Error {
  constructor(code, offset, reason, detail = {}) {
    super(reason);
    this.name = 'DnsParseError';
    this.code = code;
    this.offset = Math.max(0, offset | 0);
    this.reason = reason;
    this.detail = detail;
  }
}

export function typeName(t) {
  return TYPE_NAMES[t] || `TYPE${t}`;
}

export function className(c) {
  return CLASS_NAMES[c] || `CLASS${c}`;
}

export function asciiLower(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    const c = bytes[i];
    out += c >= 0x41 && c <= 0x5a ? String.fromCharCode(c + 0x20) : String.fromCharCode(c);
  }
  return out;
}

export function labelText(label) {
  let out = '';
  for (let i = 0; i < label.length; i++) {
    const b = label[i];
    if (b === 0x2e) out += '\\.';
    else if (b === 0x5c) out += '\\\\';
    else if (b >= 0x21 && b <= 0x7e) out += String.fromCharCode(b);
    else out += '\\' + String(b).padStart(3, '0');
  }
  return out;
}

export function nameText(labels) {
  if (!labels || labels.length === 0) return '.';
  return labels.map(labelText).join('.');
}

export function nameKey(labels) {
  return labels.map((l) => asciiLower(l)).join('\u0000');
}

export function nameWireLength(labels) {
  let n = 1; // terminal root label
  for (const l of labels) n += 1 + l.length;
  return n;
}

// Bounded probe: does following pointers from `start` ever reach `origin` or
// repeat a location? Used only to choose between "loop" and "forward" for the
// diagnostic; all jumps are hard-capped so this cannot hang.
function pointerChainLoops(buf, start, origin) {
  let p = start;
  const seen = new Set([origin]);
  for (let step = 0; step < MAX_POINTER_JUMPS; step++) {
    if (p >= buf.length || (buf[p] & 0xc0) !== 0xc0) return false;
    if (seen.has(p)) return true;
    seen.add(p);
    if (p + 1 >= buf.length) return false;
    p = ((buf[p] & 0x3f) << 8) | buf[p + 1];
    if (seen.has(p)) return true;
  }
  return true;
}

// Decode a possibly-compressed domain name starting at `start`.
// Returns { labels, end, wireLength } where `end` is the offset just after the
// first literal part of the name (i.e. where parsing of the enclosing record
// continues). Throws DnsParseError for every malformed shape.
export function decodeName(buf, start) {
  if (start >= buf.length) {
    throw new DnsParseError('truncated', buf.length, `域名在偏移 ${start} 处超出报文长度 ${buf.length}`);
  }
  const labels = [];
  let p = start;
  let end = -1;
  let wire = 1; // include the terminating zero octet
  let jumps = 0;
  const visited = new Set();

  while (true) {
    if (p >= buf.length) {
      throw new DnsParseError('truncated', buf.length, `域名在偏移 ${p} 处被截断（到达报文末尾）`);
    }
    const b = buf[p];
    const top = b & 0xc0;

    if (top === 0xc0) {
      if (p + 1 >= buf.length) {
        throw new DnsParseError('truncated', p, `0xC0 指针在偏移 ${p} 处缺少第二个字节`);
      }
      const target = ((b & 0x3f) << 8) | buf[p + 1];
      if (target >= buf.length) {
        throw new DnsParseError('pointer-oob', p, `0xC0 指针指向 ${target}，超出报文长度 ${buf.length}`, { target });
      }
      if (target === p) {
        throw new DnsParseError('pointer-loop', p, `0xC0 指针在偏移 ${p} 指向自身，形成环`, { target });
      }
      if (visited.has(target)) {
        throw new DnsParseError('pointer-loop', p, `0xC0 指针在偏移 ${p} 处进入已访问的指针链 ${target}，形成环`, { target });
      }
      if (target > p) {
        // Forward pointers are illegal, but if following them leads back into
        // this pointer, report the cycle (the more precise diagnosis) first.
        if (pointerChainLoops(buf, target, p)) {
          throw new DnsParseError('pointer-loop', p, `0xC0 指针在偏移 ${p} 前跳到 ${target} 后经指针链绕回，形成环`, { target });
        }
        throw new DnsParseError('pointer-forward', p, `0xC0 指针在偏移 ${p} 前跳到 ${target}（压缩指针只能指向更早的位置）`, { target });
      }
      visited.add(target);
      jumps += 1;
      if (jumps > MAX_POINTER_JUMPS) {
        throw new DnsParseError('pointer-loop', p, `0xC0 指针链超过 ${MAX_POINTER_JUMPS} 跳，疑似成环`, { jumps });
      }
      if (end < 0) end = p + 2;
      p = target;
      continue;
    }

    if (top !== 0) {
      throw new DnsParseError(
        'label-reserved',
        p,
        `地址偏移 ${p} 的标签长度字节为 0x${b.toString(16).padStart(2, '0')}（二进制 ${b.toString(2).padStart(8, '0')}）：高两位为保留值，标签最长只能 63 字节`,
        { byte: b, labelLength: b & 0x3f, reserved: true, impliedLength: b }
      );
    }

    if (b === 0) {
      if (end < 0) end = p + 1;
      break;
    }

    const len = b;
    if (len > 63) {
      throw new DnsParseError('label-reserved', p, `标签长度 ${len} 超过 63 字节`, { labelLength: len });
    }
    wire += len + 1;
    if (wire > MAX_NAME_WIRE) {
      throw new DnsParseError(
        'name-too-long',
        p,
        `域名展开线长超过 ${MAX_NAME_WIRE} 字节（在偏移 ${p} 的标签处达到 ${wire} 字节）`,
        { wireLength: wire }
      );
    }
    if (p + 1 + len > buf.length) {
      throw new DnsParseError(
        'truncated',
        p,
        `偏移 ${p} 的标签声明 ${len} 字节数据，但报文只剩 ${Math.max(0, buf.length - p - 1)} 字节`
      );
    }
    labels.push(buf.subarray(p + 1, p + 1 + len));
    p += 1 + len;
  }

  return { labels, end, wireLength: wire, start };
}

export function encodeNameUncompressed(labels) {
  let total = 1;
  for (const l of labels) total += 1 + l.length;
  const out = Buffer.alloc(total);
  let p = 0;
  for (const l of labels) {
    if (l.length > 63) throw new Error('label too long for encoding');
    out[p++] = l.length;
    l.copy(out, p);
    p += l.length;
  }
  out[p] = 0;
  return out;
}
