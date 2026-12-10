import {
  DnsParseError,
  decodeName,
  typeName,
  className,
  TYPE_NAMES,
  CLASS_NAMES,
  ALLOWED_TYPES,
  ALLOWED_QTYPES,
  CLASS_IN,
  TYPE_A,
  TYPE_AAAA,
  TYPE_CNAME,
  TYPE_SOA,
  TYPE_SRV,
  TYPE_TXT,
  nameWireLength
} from './wire.js';

const HEADER_LEN = 12;

function u16(buf, p) {
  return (buf[p] << 8) | buf[p + 1];
}

function u32(buf, p) {
  return ((buf[p] << 24) >>> 0) + (buf[p + 1] << 16) + (buf[p + 2] << 8) + buf[p + 3];
}

// SOA REFRESH/RETRY/EXPIRE are signed 32-bit per RFC 1035 (SERIAL/MINIMUM are
// unsigned); keep both readings available.
function s32(buf, p) {
  return (u32(buf, p) | 0);
}

function ipv4Text(bytes) {
  return `${bytes[0]}.${bytes[1]}.${bytes[2]}.${bytes[3]}`;
}

function ipv6Text(bytes) {
  const groups = [];
  for (let i = 0; i < 16; i += 2) groups.push(u16(bytes, i).toString(16));
  // RFC 5952-ish compression for display only.
  let bestStart = -1;
  let bestLen = 0;
  let runStart = -1;
  groupLoop: for (let i = 0; i < 8; i++) {
    if (groups[i] === '0') {
      if (runStart < 0) runStart = i;
      const runLen = i - runStart + 1;
      if (runLen > bestLen) {
        bestLen = runLen;
        bestStart = runStart;
      }
    } else {
      runStart = -1;
    }
    if (i === 7) break groupLoop;
  }
  if (bestLen < 2) return groups.join(':');
  const head = groups.slice(0, bestStart).join(':');
  const tail = groups.slice(bestStart + bestLen).join(':');
  if (!head && !tail) return '::';
  if (!head) return `::${tail}`;
  if (!tail) return `${head}::`;
  return `${head}::${tail}`;
}

function readCharacterStrings(buf, start, end) {
  const strings = [];
  let p = start;
  while (p < end) {
    const len = buf[p];
    if (p + 1 + len > end) {
      throw new DnsParseError(
        'rdlength-mismatch',
        p,
        `TXT 字符段在偏移 ${p} 声明 ${len} 字节，超出 RDLENGTH 边界（剩余 ${end - p - 1} 字节）`,
        { rdataStart: start, rdataEnd: end }
      );
    }
    strings.push(buf.subarray(p + 1, p + 1 + len));
    p += 1 + len;
  }
  if (p !== end) {
    throw new DnsParseError('rdlength-mismatch', p, `TXT 字符段未恰好填满 RDLENGTH（解析停在 ${p}，应为 ${end}）`);
  }
  return strings;
}

function parseQuestion(buf, cursor, index) {
  const decoded = decodeName(buf, cursor);
  let p = decoded.end;
  if (p + 4 > buf.length) {
    throw new DnsParseError('truncated', p, `问题 ${index} 的 QTYPE/QCLASS 需要 4 字节，但报文只剩 ${buf.length - p} 字节`);
  }
  const qtype = u16(buf, p);
  const qclass = u16(buf, p + 2);
  if (qclass !== CLASS_IN) {
    throw new DnsParseError(
      'class-other',
      p + 2,
      `问题 ${index} 的 QCLASS=${qclass}（${className(qclass)}），仅允许 IN(1)`,
      { qclass, qtype }
    );
  }
  if (!ALLOWED_QTYPES.has(qtype)) {
    throw new DnsParseError(
      'type-other',
      p,
      `问题 ${index} 的 QTYPE=${qtype}（${typeName(qtype)}），仅允许 A/AAAA/CNAME/SRV/TXT/SOA/AXFR/IXFR`,
      { qtype, qclass }
    );
  }
  return {
    question: { name: decoded.labels, nameText: null, type: qtype, class: qclass, nameOffset: cursor, typeOffset: p },
    next: p + 4
  };
}

function parseRecord(buf, cursor, sectionName, index) {
  const decoded = decodeName(buf, cursor);
  const nameEnd = decoded.end;
  if (nameEnd + 10 > buf.length) {
    throw new DnsParseError(
      'truncated',
      nameEnd,
      `${sectionName} 记录 ${index} 的 TYPE/CLASS/TTL/RDLENGTH 需要 10 字节，但报文只剩 ${buf.length - nameEnd} 字节`
    );
  }
  const type = u16(buf, nameEnd);
  const cls = u16(buf, nameEnd + 2);
  const ttl = ((buf[nameEnd + 4] << 24) >>> 0) + (buf[nameEnd + 5] << 16) + (buf[nameEnd + 6] << 8) + buf[nameEnd + 7];
  const rdlength = u16(buf, nameEnd + 8);
  const typeOffset = nameEnd;
  const classOffset = nameEnd + 2;
  const rdlengthOffset = nameEnd + 8;
  const rdataStart = nameEnd + 10;
  const rdataEnd = rdataStart + rdlength;

  if (cls !== CLASS_IN) {
    throw new DnsParseError(
      'class-other',
      classOffset,
      `${sectionName} 记录 ${index} 的 CLASS=${cls}（${className(cls)}），仅允许 IN(1)`,
      { section: sectionName, recordIndex: index, class: cls, type }
    );
  }
  if (!ALLOWED_TYPES.has(type)) {
    throw new DnsParseError(
      'type-other',
      typeOffset,
      `${sectionName} 记录 ${index} 的 TYPE=${type}（${typeName(type)}），记录仅允许 A/AAAA/CNAME/SRV/TXT/SOA（IXFR/AXFR 只能出现在问题节）`,
      { section: sectionName, recordIndex: index, type, class: cls }
    );
  }
  if (rdataEnd > buf.length) {
    throw new DnsParseError(
      'rdlength-mismatch',
      rdlengthOffset,
      `${sectionName} 记录 ${index} 的 RDLENGTH=${rdlength}，从偏移 ${rdataStart} 起超出报文长度 ${buf.length}（差 ${rdataEnd - buf.length} 字节）`,
      { section: sectionName, recordIndex: index, rdlength, rdataStart, packetLength: buf.length }
    );
  }

  let rdata;
  switch (type) {
    case TYPE_A: {
      if (rdlength !== 4) {
        throw new DnsParseError(
          'rdlength-mismatch',
          rdlengthOffset,
          `${sectionName} 记录 ${index} 为 A 类型，RDLENGTH 必须为 4，实际为 ${rdlength}`,
          { section: sectionName, recordIndex: index, rdlength, expected: 4 }
        );
      }
      const bytes = buf.subarray(rdataStart, rdataEnd);
      rdata = { kind: 'A', bytes, address: ipv4Text(bytes) };
      break;
    }
    case TYPE_AAAA: {
      if (rdlength !== 16) {
        throw new DnsParseError(
          'rdlength-mismatch',
          rdlengthOffset,
          `${sectionName} 记录 ${index} 为 AAAA 类型，RDLENGTH 必须为 16，实际为 ${rdlength}`,
          { section: sectionName, recordIndex: index, rdlength, expected: 16 }
        );
      }
      const bytes = buf.subarray(rdataStart, rdataEnd);
      rdata = { kind: 'AAAA', bytes, address: ipv6Text(bytes) };
      break;
    }
    case TYPE_CNAME: {
      const target = decodeName(buf, rdataStart);
      if (target.end !== rdataEnd) {
        throw new DnsParseError(
          'rdlength-mismatch',
          rdataStart,
          `${sectionName} 记录 ${index} 为 CNAME，域名在偏移 ${target.end} 结束，但 RDLENGTH 声明到 ${rdataEnd}，相差 ${rdataEnd - target.end} 字节`,
          { section: sectionName, recordIndex: index, rdlength, nameEnd: target.end, rdataEnd }
        );
      }
      rdata = { kind: 'CNAME', target: target.labels };
      break;
    }
    case TYPE_SRV: {
      if (rdlength < 7) {
        throw new DnsParseError(
          'rdlength-mismatch',
          rdlengthOffset,
          `${sectionName} 记录 ${index} 为 SRV，RDLENGTH 至少为 7（6 字节字段 + 根名），实际为 ${rdlength}`,
          { section: sectionName, recordIndex: index, rdlength, expectedMin: 7 }
        );
      }
      const target = decodeName(buf, rdataStart + 6);
      if (target.end !== rdataEnd) {
        throw new DnsParseError(
          'rdlength-mismatch',
          rdataStart + 6,
          `${sectionName} 记录 ${index} 为 SRV，目标域名在偏移 ${target.end} 结束，但 RDLENGTH 声明到 ${rdataEnd}，相差 ${rdataEnd - target.end} 字节`,
          { section: sectionName, recordIndex: index, rdlength, nameEnd: target.end, rdataEnd }
        );
      }
      rdata = {
        kind: 'SRV',
        priority: u16(buf, rdataStart),
        weight: u16(buf, rdataStart + 2),
        port: u16(buf, rdataStart + 4),
        target: target.labels
      };
      break;
    }
    case TYPE_TXT: {
      rdata = { kind: 'TXT', strings: readCharacterStrings(buf, rdataStart, rdataEnd) };
      break;
    }
    case TYPE_SOA: {
      if (rdlength < 2) {
        throw new DnsParseError(
          'rdlength-mismatch',
          rdlengthOffset,
          `${sectionName} 记录 ${index} 为 SOA，RDLENGTH 至少为 2（MNAME/RNAME 两个域名 + 20 字节字段），实际为 ${rdlength}`,
          { section: sectionName, recordIndex: index, rdlength, expectedMin: 22 }
        );
      }
      const mname = decodeName(buf, rdataStart);
      if (mname.end >= rdataEnd) {
        throw new DnsParseError(
          'rdlength-mismatch',
          rdataStart,
          `${sectionName} 记录 ${index} 为 SOA，MNAME 之后没有空间容纳 RNAME 与 20 字节字段`,
          { section: sectionName, recordIndex: index, rdlength, mnameEnd: mname.end, rdataEnd }
        );
      }
      const rname = decodeName(buf, mname.end);
      const fieldsStart = rname.end;
      if (rdataEnd - fieldsStart !== 20) {
        throw new DnsParseError(
          'rdlength-mismatch',
          fieldsStart,
          `${sectionName} 记录 ${index} 为 SOA，SERIAL/REFRESH/RETRY/EXPIRE/MINIMUM 必须恰好 20 字节，实际剩余 ${rdataEnd - fieldsStart} 字节`,
          { section: sectionName, recordIndex: index, rdlength, remaining: rdataEnd - fieldsStart, expected: 20 }
        );
      }
      rdata = {
        kind: 'SOA',
        mname: mname.labels,
        rname: rname.labels,
        serial: u32(buf, fieldsStart),
        refresh: s32(buf, fieldsStart + 4),
        retry: s32(buf, fieldsStart + 8),
        expire: s32(buf, fieldsStart + 12),
        minimum: u32(buf, fieldsStart + 16)
      };
      break;
    }
    default:
      throw new DnsParseError('type-other', typeOffset, `${sectionName} 记录 ${index} 类型不受支持`);
  }

  return {
    record: {
      name: decoded.labels,
      type,
      class: cls,
      ttl,
      rdata,
      section: sectionName,
      nameOffset: cursor,
      typeOffset,
      rdataOffset: rdataStart,
      rdlengthOffset
    },
    next: rdataEnd
  };
}

export function parsePacket(buf, packetIndex, streamOffset = 0) {
  if (buf.length < HEADER_LEN) {
    throw new DnsParseError(
      'truncated',
      buf.length,
      `报文长度 ${buf.length} 字节，不足 DNS 头部 12 字节`,
      { packetLength: buf.length }
    );
  }
  const id = u16(buf, 0);
  const flags = u16(buf, 2);
  const counts = {
    qd: u16(buf, 4),
    an: u16(buf, 6),
    ns: u16(buf, 8),
    ar: u16(buf, 10)
  };
  let cursor = HEADER_LEN;
  const questions = [];
  const answers = [];
  const authority = [];
  const additional = [];

  for (let i = 0; i < counts.qd; i++) {
    if (cursor >= buf.length) {
      throw new DnsParseError(
        'count-mismatch',
        cursor,
        `头部 QDCOUNT=${counts.qd}，准备解析第 ${i + 1} 个问题，但报文在偏移 ${cursor} 已结束`,
        { section: 'QUESTION', expected: counts.qd, index: i + 1, counts }
      );
    }
    const r = parseQuestion(buf, cursor, i + 1);
    questions.push(r.question);
    cursor = r.next;
  }

  const sections = [
    ['ANSWER', counts.an, answers],
    ['AUTHORITY', counts.ns, authority],
    ['ADDITIONAL', counts.ar, additional]
  ];
  for (const [sectionName, count, target] of sections) {
    for (let i = 0; i < count; i++) {
      if (cursor >= buf.length) {
        throw new DnsParseError(
          'count-mismatch',
          cursor,
          `头部 ${sectionName === 'ANSWER' ? 'ANCOUNT' : sectionName === 'AUTHORITY' ? 'NSCOUNT' : 'ARCOUNT'}=${count}，准备解析第 ${i + 1} 条记录，但报文在偏移 ${cursor} 已结束`,
          { section: sectionName, expected: count, index: i + 1, counts }
        );
      }
      const r = parseRecord(buf, cursor, sectionName, i + 1);
      target.push(r.record);
      cursor = r.next;
    }
  }

  if (cursor !== buf.length) {
    throw new DnsParseError(
      'count-mismatch',
      cursor,
      `头部声明共 ${counts.qd + counts.an + counts.ns + counts.ar} 条（Q=${counts.qd}/AN=${counts.an}/NS=${counts.ns}/AR=${counts.ar}），解析在偏移 ${cursor} 结束，但报文长 ${buf.length} 字节，多出 ${buf.length - cursor} 字节`,
      { counts, cursor, packetLength: buf.length }
    );
  }

  return {
    index: packetIndex,
    streamOffset,
    id,
    flags,
    counts,
    questions,
    answers,
    authority,
    additional,
    length: buf.length,
    buffer: buf
  };
}

// Parse a replay stream made of repeated [u16 BE length][packet] frames.
// Never throws for malformed data: every problem becomes an entry in `errors`.
export function parseReplayStream(buffer, { stopAfterErrors = Infinity } = {}) {
  const packets = [];
  const errors = [];
  let offset = 0;
  let packetIndex = 0;

  while (offset < buffer.length) {
    const remaining = buffer.length - offset;
    if (remaining < 2) {
      errors.push({
        packetIndex: packetIndex + 1,
        offset: 0,
        streamOffset: offset,
        code: 'stream-truncated',
        reason: `流在偏移 ${offset} 只剩 ${remaining} 字节，不足以构成 2 字节大端长度字段`,
        detail: { remaining }
      });
      break;
    }
    const length = (buffer[offset] << 8) | buffer[offset + 1];
    offset += 2;
    if (length > buffer.length - offset) {
      errors.push({
        packetIndex: packetIndex + 1,
        offset: 0,
        streamOffset: offset - 2,
        code: 'stream-truncated',
        reason: `第 ${packetIndex + 1} 个包声明长度 ${length} 字节，但流中只剩 ${buffer.length - offset} 字节（截断）`,
        detail: { declaredLength: length, available: buffer.length - offset }
      });
      break;
    }
    packetIndex += 1;
    const packet = buffer.subarray(offset, offset + length);
    const streamOffset = offset - 2;
    try {
      const parsed = parsePacket(packet, packetIndex, streamOffset);
      packets.push(parsed);
    } catch (err) {
      if (err instanceof DnsParseError) {
        errors.push({
          packetIndex,
          offset: err.offset,
          streamOffset,
          code: err.code,
          reason: err.reason,
          detail: err.detail
        });
      } else {
        errors.push({
          packetIndex,
          offset: 0,
          streamOffset,
          code: 'internal-error',
          reason: `解析包 ${packetIndex} 时发生内部错误：${err.message}`,
          detail: {}
        });
      }
      if (errors.length >= stopAfterErrors) {
        offset += length;
        break;
      }
    }
    offset += length;
  }

  return {
    packets,
    errors,
    stats: {
      packetCount: packetIndex,
      validPackets: packets.length,
      errorPackets: errors.length,
      bytes: buffer.length
    }
  };
}
