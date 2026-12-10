// RFC 5936 AXFR / RFC 1995 IXFR response planning and frame generation.
//
// Every generated DNS message owns an independent 0xC0 compression context
// (the encoder resets its table per packet), and records are packed into
// frames under a conservative byte ceiling so a single in-memory zone can
// serve arbitrarily many concurrent transfers with bounded buffers.

import { encodePacket } from './encoder.js';
import { nameKey, nameText, TYPE_SOA } from './wire.js';
import { serialEq } from './serial.js';

// Keep frames comfortably below the 65535 wire ceiling even after names are
// re-encoded with compression differences.
const FRAME_TARGET_BYTES = 16_000;
const HARD_FRAME_BYTES = 65_000;

export function transferFlags(queryFlags) {
  const qr = 0x8000;
  const opcode = queryFlags & 0x7800;
  const rd = queryFlags & 0x0100;
  const aa = 0x0400;
  return qr | opcode | aa | rd;
}

function makeMessage({ id, flags, question, answers }) {
  return encodePacket({
    id,
    flags,
    counts: { qd: question ? 1 : 0, an: answers.length, ns: 0, ar: 0 },
    questions: question ? [question] : [],
    answers,
    authority: [],
    additional: []
  });
}

// Pack a flat record sequence into DNS messages, never exceeding the size
// ceiling. A single record that is itself oversized gets its own frame only
// when it still fits under the hard cap; otherwise an error is thrown (such a
// record could not have been accepted at publish time).
function chunkRecords(records, { id, flags, question }) {
  const frames = [];
  let current = [];
  let currentSize = 0;

  const flush = () => {
    if (current.length === 0) return;
    frames.push(makeMessage({ id, flags, question, answers: current }));
    current = [];
    currentSize = 0;
  };

  for (const rec of records) {
    const estimate = recordWireEstimate(rec);
    if (estimate > HARD_FRAME_BYTES) {
      throw new Error(`单条记录编码后约 ${estimate} 字节，超过分帧硬上限 ${HARD_FRAME_BYTES}`);
    }
    if (current.length > 0 && currentSize + estimate > FRAME_TARGET_BYTES) flush();
    current.push(rec);
    currentSize += estimate;
  }
  flush();
  return frames;
}

// Upper-bound wire estimate used only for chunking; the encoder produces the
// exact bytes and every name is uncompressed in the pessimistic case.
function recordWireEstimate(rec) {
  let n = nameLen(rec.name) + 10;
  const r = rec.rdata;
  switch (rec.type) {
    case 1:
      n += 4;
      break;
    case 28:
      n += 16;
      break;
    case 5:
      n += nameLen(r.target);
      break;
    case 33:
      n += 6 + nameLen(r.target);
      break;
    case 16:
      n += r.strings.reduce((a, s) => a + 1 + s.length, 0);
      break;
    case 6:
      n += nameLen(r.mname) + nameLen(r.rname) + 20;
      break;
    default:
      n += 32;
  }
  return n;
}

function nameLen(labels) {
  let n = 1;
  for (const l of labels) n += 1 + l.length;
  return n;
}

function stripSection(rec) {
  // Serialised records keep their parsed shape; the section marker is not
  // emitted on the wire but harmless if present. Keep references intact.
  return rec;
}

// --- planning ----------------------------------------------------------------

// Decide how to answer a zone-transfer request against the retained snapshot
// history. Returns { kind: 'ixfr-same'|'ixfr'|'axfr', ... }.
export function planTransfer({ snapshots, question, clientSerial }) {
  const apexKey = nameKey(question.name);
  // The newest retained snapshot for this apex is the last match (history is
  // append-only); `.find` would wrongly select the oldest matching version.
  let current = null;
  for (const s of snapshots) {
    if (s.zone && s.zone.apexKey() === apexKey) current = s;
  }
  if (!current) current = snapshots[snapshots.length - 1] || null;
  if (!current || !current.zone) {
    return { kind: 'none', reason: 'no-zone' };
  }

  if (question.type === 252) {
    return { kind: 'axfr', from: current, frames: null };
  }

  // IXFR
  const curSerial = current.zone.soa.rdata.serial >>> 0;
  if (clientSerial != null && serialEq(clientSerial, curSerial)) {
    return { kind: 'ixfr-same', from: current, serial: curSerial };
  }
  if (clientSerial != null) {
    const older = snapshots
      .filter((s) => s.zone && s.zone.apexKey() === apexKey)
      .find((s) => serialEq(s.zone.soa.rdata.serial >>> 0, clientSerial));
    if (older && older !== current) {
      return { kind: 'ixfr', from: older, to: current, clientSerial };
    }
  }
  // No retained history at the client's serial: fall back to full AXFR.
  return { kind: 'axfr', from: current, fallback: true };
}

function zoneRecordMaps(zone) {
  const map = new Map();
  for (const [nameKeyString, m] of zone.byName) {
    for (const [rk, rec] of m.entries()) map.set(`${nameKeyString}\u0000${rk}`, rec);
  }
  return map;
}

// Compute RFC 1995 deltas between two retained snapshots. The apex SOA is a
// block marker and is emitted separately by the caller, so it never appears in
// the delete/add lists.
export function diffZones(oldZone, newZone) {
  const a = zoneRecordMaps(oldZone);
  const b = zoneRecordMaps(newZone);
  const deletes = [];
  const adds = [];
  const keys = new Set([...a.keys(), ...b.keys()]);
  const sorted = [...keys].sort();
  for (const k of sorted) {
    const inOld = a.has(k);
    const inNew = b.has(k);
    if (inOld && !inNew) {
      if (a.get(k).type !== TYPE_SOA) deletes.push(a.get(k));
    } else if (!inOld && inNew) {
      if (b.get(k).type !== TYPE_SOA) adds.push(b.get(k));
    }
  }
  return { deletes: deletes.map(stripSection), adds: adds.map(stripSection) };
}

// --- frame builders ----------------------------------------------------------

// Full AXFR: opening SOA, every data record, closing SOA (same SOA object).
export function buildAxfrFrames({ snapshot, question, id }) {
  const zone = snapshot.zone;
  const soa = zone.soa;
  const records = [soa, ...zone.dataRecords(), soa];
  const flags = transferFlags(0);
  return {
    kind: 'AXFR',
    serial: soa.rdata.serial >>> 0,
    frames: chunkRecords(records, { id, flags, question }),
    recordCount: records.length
  };
}

// IXFR answering a client already at the current serial: one message holding
// just the current SOA (RFC 1995 no-change response).
export function buildIxfrSameFrames({ snapshot, question, id }) {
  const soa = snapshot.zone.soa;
  const flags = transferFlags(0);
  return {
    kind: 'IXFR',
    serial: soa.rdata.serial >>> 0,
    frames: [makeMessage({ id, flags, question, answers: [soa] })],
    recordCount: 1
  };
}

// IXFR built from two retained snapshots: startSOA, deletes, endSOA, adds.
export function buildIxfrFrames({ oldSnapshot, newSnapshot, question, id }) {
  const zone = newSnapshot.zone;
  const { deletes, adds } = diffZones(oldSnapshot.zone, newSnapshot.zone);
  const startSoa = oldSnapshot.zone.soa;
  const endSoa = newSnapshot.zone.soa;
  const records = [startSoa, ...deletes, endSoa, ...adds];
  const flags = transferFlags(0);
  return {
    kind: 'IXFR',
    serial: endSoa.rdata.serial >>> 0,
    frames: chunkRecords(records, { id, flags, question }),
    recordCount: records.length,
    deletes: deletes.length,
    adds: adds.length
  };
}

// Top-level helper used by both the TCP server and the web download endpoint.
export function generateTransfer({ history, question, id, clientSerial }) {
  const plan = planTransfer({ snapshots: history, question, clientSerial });
  if (plan.kind === 'none') return null;
  if (plan.kind === 'axfr') return { plan, ...buildAxfrFrames({ snapshot: plan.from, question, id }) };
  if (plan.kind === 'ixfr-same') return { plan, ...buildIxfrSameFrames({ snapshot: plan.from, question, id }) };
  return { plan, ...buildIxfrFrames({ oldSnapshot: plan.from, newSnapshot: plan.to, question, id }) };
}

// RFC 1035 §4.2.2 TCP framing: each DNS message is prefixed by a 16-bit BE
// length. Returns { messages, leftover } so a partial final message is kept.
export function parseTcpStream(buffer) {
  const messages = [];
  let offset = 0;
  while (buffer.length - offset >= 2) {
    const len = (buffer[offset] << 8) | buffer[offset + 1];
    if (buffer.length - offset - 2 < len) break;
    messages.push(buffer.subarray(offset + 2, offset + 2 + len));
    offset += 2 + len;
  }
  return { messages, consumed: offset, leftover: buffer.subarray(offset) };
}

export function frameTcpMessage(message) {
  if (message.length > 65535) throw new Error('DNS 消息超过 65535 字节，无法加 TCP 长度前缀');
  const len = Buffer.allocUnsafe(2);
  len[0] = (message.length >>> 8) & 0xff;
  len[1] = message.length & 0xff;
  return Buffer.concat([len, message]);
}

export function describePlan(plan) {
  if (plan.kind === 'ixfr-same') return { kind: 'ixfr-same', reason: '客户端序号与当前序号相同，回单 SOA 无变更应答' };
  if (plan.kind === 'ixfr') return { kind: 'ixfr', reason: '命中留存历史版本，回 RFC 1995 增量帧', clientSerial: plan.clientSerial };
  return { kind: 'axfr', reason: plan.fallback ? '未命中留存历史，按 RFC 5936 转为完整 AXFR' : '客户端请求 AXFR', fallback: !!plan.fallback };
}

// Canonical, deterministic message sequence for a zone-backed snapshot's own
// stored stream (no question section; AXFR layout SOA...data...SOA). Repeated
// generation must be byte-identical so snapshot hashes stay stable.
export function buildZoneStreamPackets(zone) {
  const soa = zone.soa;
  const records = [soa, ...zone.dataRecords(), soa];
  return chunkRecords(records, { id: 0, flags: 0, question: null });
}

export { FRAME_TARGET_BYTES, HARD_FRAME_BYTES, nameText, TYPE_SOA };
