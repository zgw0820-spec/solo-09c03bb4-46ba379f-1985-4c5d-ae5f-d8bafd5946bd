import { parseReplayStream } from './parser.js';
import { encodePacket } from './encoder.js';
import { buildPolicy, rewritePacket, assertRewrittenLimits, assertPacketSize, PolicyError } from './policy.js';
import { Snapshot } from './snapshot.js';
import { MAX_PACKET_BYTES, TYPE_NAMES } from './wire.js';

// Turn an uploaded replay stream into a validated, rewritten snapshot.
// Steps are all-or-nothing: any parse or policy error returns { ok:false }
// and the caller must leave the live snapshot untouched.
export function compileStream(buffer, form, { sourceName = 'upload' } = {}) {
  const parsed = parseReplayStream(buffer);
  if (parsed.errors.length > 0) {
    return {
      ok: false,
      stage: 'parse',
      errors: parsed.errors.map((e) => ({ ...e, stage: 'parse' })),
      stats: parsed.stats
    };
  }

  let policy;
  try {
    policy = buildPolicy(form || {});
  } catch (err) {
    if (err instanceof PolicyError) {
      return { ok: false, stage: 'policy', errors: [{ stage: 'policy', code: err.code, reason: err.reason, detail: err.detail, packetIndex: null, offset: null }], stats: parsed.stats };
    }
    throw err;
  }

  const rewritten = [];
  for (const packet of parsed.packets) {
    const r = rewritePacket(packet, policy);
    let buf;
    try {
      buf = encodePacket({ ...r.packet, counts: r.packet.counts });
    } catch (err) {
      return {
        ok: false,
        stage: 'encode',
        errors: [{ stage: 'encode', packetIndex: packet.index, offset: 0, code: 'encode-failed', reason: `第 ${packet.index} 个包编码失败：${err.message}`, detail: {} }],
        stats: parsed.stats
      };
    }
    rewritten.push({ packet: r.packet, buffer: buf, nameRewrites: r.nameRewrites, original: packet });
  }

  try {
    assertRewrittenLimits(rewritten, policy);
    for (const r of rewritten) assertPacketSize(r.buffer, r.packet.index);
  } catch (err) {
    if (err instanceof PolicyError) {
      return {
        ok: false,
        stage: 'limits',
        errors: [{ stage: 'limits', code: err.code, reason: err.reason, detail: err.detail, packetIndex: err.detail?.packetIndex ?? null, offset: null }],
        stats: parsed.stats
      };
    }
    throw err;
  }

  // Capacity guard: the replay corpus is in-memory for fast streaming. The
  // product requirement is that memory must not grow with number of served
  // download requests or packets *streamed*; the compiled corpus is fixed at
  // publish time. Still enforce an explicit ceiling so a hostile upload
  // cannot exhaust the process.
  const totalBytes = rewritten.reduce((a, r) => a + r.buffer.length, 0);
  if (totalBytes > 256 * 1024 * 1024) {
    return {
      ok: false,
      stage: 'limits',
      errors: [{ stage: 'limits', code: 'stream-too-large', reason: `改写后总字节数 ${totalBytes} 超过 256 MiB 上限`, detail: { totalBytes }, packetIndex: null, offset: null }],
      stats: parsed.stats
    };
  }

  const packets = rewritten.map((r) => ({ ...r.packet, compressedBuffer: r.buffer }));
  const snapshot = new Snapshot({
    version: 0,
    policy,
    packets,
    meta: {
      sourceName,
      packetCount: packets.length,
      nameRewrites: rewritten.reduce((a, r) => a + r.nameRewrites, 0),
      bytesIn: buffer.length,
      bytesOut: totalBytes,
      uncompressedBytesOut: packets.reduce((a, p) => a + p.length, 0),
      parsedStats: parsed.stats
    }
  });

  return {
    ok: true,
    policy,
    snapshot,
    stats: parsed.stats,
    rawPacketCount: parsed.packets.length,
    totalBytes
  };
}

export function previewRewrite(buffer, form, { limit = 100 } = {}) {
  const parsed = parseReplayStream(buffer);
  if (parsed.errors.length > 0) {
    return { ok: false, stage: 'parse', errors: parsed.errors.map((e) => ({ ...e, stage: 'parse' })), stats: parsed.stats };
  }
  let policy;
  try {
    policy = buildPolicy(form || {});
  } catch (err) {
    if (err instanceof PolicyError) {
      return { ok: false, stage: 'policy', errors: [{ stage: 'policy', code: err.code, reason: err.reason, detail: err.detail }], stats: parsed.stats };
    }
    throw err;
  }
  const rows = [];
  for (const packet of parsed.packets) {
    if (rows.length >= limit) break;
    const r = rewritePacket(packet, policy);
    const original = serializePacketSummary(packet);
    const after = serializePacketSummary(r.packet);
    rows.push({
      index: packet.index,
      offset: packet.streamOffset,
      id: packet.id,
      length: packet.length,
      flags: packet.flags,
      counts: packet.counts,
      questions: r.packet.questions.map((q, i) => ({
        index: i + 1,
        before: { name: nameText(packet.questions[i]?.name), type: packet.questions[i]?.type },
        after: { name: nameText(q.name), type: q.type },
        rewritten: !!q.rewritten
      })),
      records: [...r.packet.answers, ...r.packet.authority, ...r.packet.additional].map((rec, i) => ({
        index: i + 1,
        section: rec.section,
        type: rec.type,
        typeName: TYPE_NAMES[rec.type] || `TYPE${rec.type}`,
        before: original.records[i]?.name,
        targetBefore: original.records[i]?.target,
        after: nameText(rec.name),
        targetAfter: rec.type === 5 || rec.type === 33 ? nameText(rec.rdata.target) : '',
        rewritten: !!rec.rewritten,
        targetRewritten: !!(rec.rdata && rec.rdata.rewritten)
      }))
    });
  }
  return {
    ok: true,
    policy,
    rows,
    stats: parsed.stats,
    nameRewrites: rows.reduce((a, row) => a + row.questions.filter((q) => q.rewritten).length, 0)
  };
}

function nameText(labels) {
  if (!labels) return '';
  return labels.map((l) => Buffer.from(l).toString()).join('.');
}

function serializePacketSummary(packet) {
  // Include RDATA names so the rewrite preview can show CNAME/SRV target edits.
  return {
    records: [...packet.answers, ...packet.authority, ...packet.additional].map((r) => {
      let before = nameText(r.name);
      let targetBefore = '';
      if (r.type === 5 || r.type === 33) targetBefore = nameText(r.rdata.target);
      return { name: before, target: targetBefore, value: before };
    })
  };
}
