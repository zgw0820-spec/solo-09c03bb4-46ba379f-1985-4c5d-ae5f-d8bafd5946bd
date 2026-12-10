import { parseReplayStream } from './parser.js';
import { encodePacket } from './encoder.js';
import { buildPolicy, rewritePacket, assertRewrittenLimits, assertPacketSize, PolicyError } from './policy.js';
import { Snapshot } from './snapshot.js';
import { TYPE_NAMES, TYPE_SOA } from './wire.js';
import { detectTransferMode, buildBaselineZone, mergeIxfr, ZoneError } from './zone.js';

// Shared first half of compile/preview: strict parse, policy build, per-packet
// rewrite and deterministic re-encode, plus size ceilings. All-or-nothing:
// any failure returns { ok:false } and the caller leaves the live state alone.
function prepareCompilation(buffer, form, { sourceName = 'upload' } = {}) {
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

  const totalBytes = rewritten.reduce((a, r) => a + r.buffer.length, 0);
  if (totalBytes > 256 * 1024 * 1024) {
    return {
      ok: false,
      stage: 'limits',
      errors: [{ stage: 'limits', code: 'stream-too-large', reason: `改写后总字节数 ${totalBytes} 超过 256 MiB 上限`, detail: { totalBytes }, packetIndex: null, offset: null }],
      stats: parsed.stats
    };
  }

  return { ok: true, parsed, policy, rewritten, totalBytes, sourceName };
}

function zoneErrorResult(err, stage, stats) {
  if (err instanceof ZoneError) {
    return {
      ok: false,
      stage,
      errors: [{ stage, code: err.code, reason: err.reason, detail: err.detail, packetIndex: err.packetIndex, offset: err.offset }],
      stats
    };
  }
  throw err;
}

// Turn an uploaded replay stream into a validated, rewritten snapshot (legacy
// or zone baseline), or a prepared IXFR descriptor that the store merges onto
// its currently published zone.
export function compileStream(buffer, form, { sourceName = 'upload' } = {}) {
  const prep = prepareCompilation(buffer, form, { sourceName });
  if (!prep.ok) return prep;
  const { parsed, policy, rewritten, totalBytes } = prep;
  const packets = rewritten.map((r) => ({ ...r.packet, compressedBuffer: r.buffer }));
  const modeInfo = detectTransferMode(packets);

  const baseMeta = {
    sourceName,
    packetCount: packets.length,
    nameRewrites: rewritten.reduce((a, r) => a + r.nameRewrites, 0),
    bytesIn: buffer.length,
    bytesOut: totalBytes,
    uncompressedBytesOut: packets.reduce((a, p) => a + p.length, 0),
    parsedStats: parsed.stats,
    mode: modeInfo.mode
  };

  if (modeInfo.mode === 'ixfr') {
    // Structural zone validation happens against the live zone in LiveStore,
    // which owns the published history. Hand back the prepared packets only.
    return {
      ok: true,
      mode: 'ixfr',
      policy,
      packets,
      stats: parsed.stats,
      rawPacketCount: parsed.packets.length,
      totalBytes,
      meta: baseMeta
    };
  }

  let zone = null;
  if (modeInfo.mode === 'axfr' || modeInfo.mode === 'soa-baseline') {
    try {
      zone = buildBaselineZone(packets, { mode: modeInfo.mode });
    } catch (err) {
      return zoneErrorResult(err, 'zone', parsed.stats);
    }
  }

  const snapshot = new Snapshot({
    version: 0,
    policy,
    packets,
    zone,
    mode: zone ? modeInfo.mode : 'legacy',
    meta: { ...baseMeta, zone: zone ? zone.stats() : null }
  });

  return {
    ok: true,
    mode: modeInfo.mode,
    policy,
    snapshot,
    zone,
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
        targetAfter: rec.type === 5 || rec.type === 33 ? nameText(rec.rdata.target) : rec.type === 6 ? `${nameText(rec.rdata.mname)} / ${nameText(rec.rdata.rname)}` : '',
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

// Validate an IXFR packet set against a previously published zone snapshot
// without publishing. Returns the same located-error shape as compileStream.
export function validateIxfr(packets, previousSnapshot, stats) {
  if (!previousSnapshot || !previousSnapshot.zone) {
    return {
      ok: false,
      stage: 'zone',
      errors: [{
        stage: 'zone',
        code: 'ixfr-no-baseline',
        reason: 'IXFR 合入要求线上已存在含 SOA 的区基线（请先上线单 SOA 或 AXFR 基线）',
        detail: {},
        packetIndex: packets[0]?.index ?? 1,
        offset: 12
      }],
      stats
    };
  }
  try {
    const merged = mergeIxfr(previousSnapshot.zone, packets);
    return { ok: true, ...merged, stats };
  } catch (err) {
    return zoneErrorResult(err, 'zone', stats);
  }
}

function nameText(labels) {
  if (!labels) return '';
  return labels.map((l) => Buffer.from(l).toString()).join('.');
}

function serializePacketSummary(packet) {
  // Include RDATA names so the rewrite preview can show CNAME/SRV/SOA edits.
  return {
    records: [...packet.answers, ...packet.authority, ...packet.additional].map((r) => {
      let before = nameText(r.name);
      let targetBefore = '';
      if (r.type === 5 || r.type === 33) targetBefore = nameText(r.rdata.target);
      if (r.type === 6) targetBefore = `${nameText(r.rdata.mname)} / ${nameText(r.rdata.rname)}`;
      return { name: before, target: targetBefore, value: before };
    })
  };
}

export { TYPE_SOA };
