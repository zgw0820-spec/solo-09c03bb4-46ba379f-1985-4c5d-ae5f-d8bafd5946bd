import {
  encodeNameUncompressed,
  nameKey,
  MAX_PACKET_BYTES
} from './wire.js';

const MAX_POINTER_OFFSET = 0x3fff;
// A hard ceiling for encoder output. The product limit (65535) is enforced by
// assertPacketSize at publish time so oversized *rewritten* packets are
// reported as packet-too-large rather than as an opaque encoder failure.
const ENCODER_HARD_LIMIT = 4 * 1024 * 1024;

// Deterministic packet encoder with RFC 1035 0xC0 name compression.
// A name suffix is compressed only against an earlier, byte-identical suffix
// already emitted in this packet, so the same input always yields the same
// output bytes (important for "retransmission consistent" downloads).
export function encodePacket(packet) {
  const chunks = [];
  let offset = 0;
  const compression = new Map();

  function append(buf) {
    chunks.push(buf);
    offset += buf.length;
    if (offset > ENCODER_HARD_LIMIT) {
      throw new Error(`packet grew beyond ${ENCODER_HARD_LIMIT} bytes while encoding`);
    }
  }

  function appendU16(value) {
    const b = Buffer.allocUnsafe(2);
    b[0] = (value >>> 8) & 0xff;
    b[1] = value & 0xff;
    append(b);
  }

  function appendU32(value) {
    const b = Buffer.allocUnsafe(4);
    b[0] = (value >>> 24) & 0xff;
    b[1] = (value >>> 16) & 0xff;
    b[2] = (value >>> 8) & 0xff;
    b[3] = value & 0xff;
    append(b);
  }

  function rawLabelKey(labels, from) {
    // Byte-exact key: compressing case-variant names would silently change
    // case, so only truly identical suffixes are shared.
    let key = '';
    for (let i = from; i < labels.length; i++) {
      key += labels[i].length + ':' + labels[i].toString('hex') + '|';
    }
    return key;
  }

  function emitName(labels) {
    const n = labels.length;
    let chosen = -1;
    // Prefer the longest suffix (smallest index) that is already on the wire.
    for (let i = 0; i < n; i++) {
      const key = rawLabelKey(labels, i);
      const target = compression.get(key);
      if (target !== undefined && target <= MAX_POINTER_OFFSET) {
        chosen = i;
        break;
      }
    }

    if (chosen >= 0) {
      for (let i = 0; i < chosen; i++) {
        const label = labels[i];
        const at = offset;
        if (at <= MAX_POINTER_OFFSET) {
          const key = rawLabelKey(labels, i);
          if (!compression.has(key)) compression.set(key, at);
        }
        const head = Buffer.allocUnsafe(1 + label.length);
        head[0] = label.length;
        label.copy(head, 1);
        append(head);
      }
      const target = compression.get(rawLabelKey(labels, chosen));
      const ptr = Buffer.allocUnsafe(2);
      ptr[0] = 0xc0 | ((target >>> 8) & 0x3f);
      ptr[1] = target & 0xff;
      append(ptr);
      return;
    }

    for (let i = 0; i < n; i++) {
      const label = labels[i];
      const at = offset;
      if (at <= MAX_POINTER_OFFSET) {
        const key = rawLabelKey(labels, i);
        if (!compression.has(key)) compression.set(key, at);
      }
      const head = Buffer.allocUnsafe(1 + label.length);
      head[0] = label.length;
      label.copy(head, 1);
      append(head);
    }
    append(Buffer.from([0]));
  }

  function emitRecord(record) {
    emitName(record.name);
    appendU16(record.type);
    appendU16(record.class);
    appendU32(record.ttl >>> 0);
    const rdlengthAt = chunks.length;
    appendU16(0);
    const rdataStart = offset;

    switch (record.type) {
      case 1:
        if (record.rdata.bytes.length !== 4) throw new Error('A rdata must be 4 bytes');
        append(record.rdata.bytes);
        break;
      case 28:
        if (record.rdata.bytes.length !== 16) throw new Error('AAAA rdata must be 16 bytes');
        append(record.rdata.bytes);
        break;
      case 5:
        emitName(record.rdata.target);
        break;
      case 33:
        appendU16(record.rdata.priority);
        appendU16(record.rdata.weight);
        appendU16(record.rdata.port);
        emitName(record.rdata.target);
        break;
      case 16: {
        for (const s of record.rdata.strings) {
          if (s.length > 255) throw new Error('TXT string exceeds 255 bytes');
          append(Buffer.from([s.length]));
          append(s);
        }
        break;
      }
      case 6: {
        emitName(record.rdata.mname);
        emitName(record.rdata.rname);
        appendU32(record.rdata.serial >>> 0);
        appendU32(record.rdata.refresh >>> 0);
        appendU32(record.rdata.retry >>> 0);
        appendU32(record.rdata.expire >>> 0);
        appendU32(record.rdata.minimum >>> 0);
        break;
      }
      default:
        throw new Error(`unsupported rtype ${record.type}`);
    }

    const rdlength = offset - rdataStart;
    const placeholder = chunks[rdlengthAt];
    placeholder[0] = (rdlength >>> 8) & 0xff;
    placeholder[1] = rdlength & 0xff;
  }

  const { id, flags, counts, questions, answers, authority, additional } = packet;
  appendU16(id);
  appendU16(flags);
  appendU16(counts.qd);
  appendU16(counts.an);
  appendU16(counts.ns);
  appendU16(counts.ar);
  for (const q of questions) {
    emitName(q.name);
    appendU16(q.type);
    appendU16(q.class);
  }
  for (const r of answers) emitRecord(r);
  for (const r of authority) emitRecord(r);
  for (const r of additional) emitRecord(r);

  return Buffer.concat(chunks, offset);
}

// Encode a whole DNS response. `answers` are parsed-record shaped objects.
export function encodeResponse({ id, flags, question, answers, rcode }) {
  const packet = {
    id,
    flags,
    counts: { qd: question ? 1 : 0, an: answers.length, ns: 0, ar: 0 },
    questions: question ? [question] : [],
    answers,
    authority: [],
    additional: []
  };
  return encodePacket(packet);
}

export function encodeQuery({ id = 0x1234, flags = 0x0100, name, type = 1, class: qclass = 1 }) {
  const q = Buffer.allocUnsafe(12);
  q[0] = (id >>> 8) & 0xff;
  q[1] = id & 0xff;
  q[2] = (flags >>> 8) & 0xff;
  q[3] = flags & 0xff;
  q[4] = 0;
  q[5] = 1;
  q[6] = q[7] = q[8] = q[9] = q[10] = q[11] = 0;
  const nameBuf = encodeNameUncompressed(name);
  const tail = Buffer.allocUnsafe(4);
  tail[0] = (type >>> 8) & 0xff;
  tail[1] = type & 0xff;
  tail[2] = (qclass >>> 8) & 0xff;
  tail[3] = qclass & 0xff;
  return Buffer.concat([q, nameBuf, tail]);
}

export function encodeReplayStream(packets) {
  const chunks = [];
  for (const p of packets) {
    const body = p.buffer ? p.buffer : encodePacket(p);
    const len = Buffer.allocUnsafe(2);
    len[0] = (body.length >>> 8) & 0xff;
    len[1] = body.length & 0xff;
    chunks.push(len, body);
  }
  return Buffer.concat(chunks);
}
