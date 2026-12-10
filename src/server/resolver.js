import { parsePacket } from '../dns/parser.js';
import { encodePacket } from '../dns/encoder.js';
import { DnsParseError, typeName, nameText, TYPE_NAMES } from '../dns/wire.js';

function rcodeFlag(rcode) {
  return rcode & 0x0f;
}

// Build an authoritative-style response from the active snapshot. Returns
// { buffer, ...view } for a well-formed single-question query, or null if the
// query itself is malformed (caller drops it).
export function answerQuery(snapshot, msg, { now = Date.now() } = {}) {
  const started = process.hrtime.bigint();
  let packet;
  try {
    packet = parsePacket(msg, 0, 0);
  } catch (err) {
    if (err instanceof DnsParseError) return null;
    throw err;
  }
  if (packet.questions.length !== 1) return null;
  const q = packet.questions[0];

  const responseFlags = buildFlags(packet.flags, 0);
  const view = {
    qnameText: nameText(q.name),
    qtypeName: TYPE_NAMES[q.type] || `TYPE${q.type}`,
    chain: [],
    answers: [],
    version: snapshot ? snapshot.version : 0
  };

  let rcode = 0;
  let answerRecords = [];
  // Zone transfer meta-types are only served over TCP (5353/tcp). On UDP they
  // get a deterministic NOTIMP instead of being silently treated as records.
  if (q.type === 251 || q.type === 252) {
    rcode = 4; // NOTIMP
  } else if (!snapshot) {
    rcode = 3; // no policy published yet: behave like an empty zone
  } else {
    const lookup = q.class === 1 ? snapshot.resolve(q.name, q.type, q.class) : null;
    if (lookup) {
      // resolve() already collects the rewritten CNAME records along the chain
      // plus the requested-type records at the tail, in order. Emit them verbatim
      // so the answer reflects exactly the active snapshot.
      answerRecords = lookup.answers;
      view.chain = lookup.chain.map((c) => ({ ownerText: nameText(c.owner), targetText: nameText(c.target) }));
    } else {
      rcode = 3;
    }
  }

  // Response packet: same question, flags QR/AA/RD-copy/RA off, rcode set.
  const counts = { qd: 1, an: answerRecords.length, ns: 0, ar: 0 };
  const flags = ((0x8000 | 0x0400 | (packet.flags & 0x0100)) & ~0x000f) | rcodeFlag(rcode);
  const outPacket = {
    id: packet.id,
    flags,
    counts,
    questions: [{ name: q.name, type: q.type, class: q.class }],
    answers: answerRecords.map((r) => ({
      name: r.name,
      type: r.type,
      class: r.class,
      ttl: r.ttl,
      rdata: r.rdata
    })),
    authority: [],
    additional: []
  };
  const buffer = encodePacket(outPacket);

  for (const a of answerRecords) {
    const value =
      a.type === 1 || a.type === 28
        ? a.rdata.address
        : a.type === 5
          ? nameText(a.rdata.target)
          : a.type === 33
            ? `${nameText(a.rdata.target)} ${a.rdata.port}`
            : a.type === 16
              ? a.rdata.strings.map((s) => Buffer.from(s).toString()).join(' | ')
              : a.type === 6
                ? `serial=${a.rdata.serial >>> 0} ${nameText(a.rdata.mname)} ${nameText(a.rdata.rname)}`
                : '';
    view.answers.push({
      typeName: TYPE_NAMES[a.type] || `TYPE${a.type}`,
      nameText: nameText(a.name),
      value,
      synthesised: !!a.synthesised
    });
  }
  view.rcode = rcode;
  view.tookMs = Number(process.hrtime.bigint() - started) / 1e6;
  return { buffer, ...view };
}

function buildFlags(queryFlags, rcode) {
  const qr = 0x8000;
  const opcode = queryFlags & 0x7800;
  const rd = queryFlags & 0x0100;
  const aa = 0x0400;
  return qr | opcode | aa | rd | rcodeFlag(rcode);
}

export { buildFlags, rcodeFlag };
