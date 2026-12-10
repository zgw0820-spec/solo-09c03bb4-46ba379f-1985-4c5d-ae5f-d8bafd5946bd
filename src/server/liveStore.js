import { createHash } from 'node:crypto';
import { compileStream, previewRewrite, validateIxfr } from '../dns/pipeline.js';
import { PolicyRegistry, Snapshot } from '../dns/snapshot.js';
import { parseReplayStream } from '../dns/parser.js';
import { SAMPLES } from '../dns/samples.js';
import { nameText, TYPE_NAMES } from '../dns/wire.js';
import { mergeIxfr, ZoneError } from '../dns/zone.js';

const MAX_UPLOAD_BYTES = 32 * 1024 * 1024;
const MAX_UPLOADS = 24;
const MAX_PREVIEW_PACKETS = 300;
const MAX_PREVIEW_RECORDS = 2000;

export const sampleBuffers = new Map();
for (const s of SAMPLES) {
  try {
    sampleBuffers.set(s.id, s.build());
  } catch (err) {
    console.error('failed to build sample', s.id, err);
  }
}

export class LiveStore {
  constructor() {
    this.registry = new PolicyRegistry();
    this.uploads = new Map();
    this.uploadSeq = 0;
    this.inFlightDownloads = 0;
    this.downloadRequests = 0;
    this.bytesStreamed = 0;
    this.streamCache = new Map();
    this.startedAt = Date.now();
    this.publishHistory = [];
  }

  active() {
    return this.registry.active;
  }

  listSamples() {
    return SAMPLES.map((s) => ({
      id: s.id,
      title: s.title,
      kind: s.kind,
      description: s.description,
      bytes: sampleBuffers.get(s.id)?.length ?? 0
    }));
  }

  sampleBuffer(id) {
    return sampleBuffers.get(id) || null;
  }

  putUpload(buffer, name = 'upload.bin') {
    if (buffer.length > MAX_UPLOAD_BYTES) {
      const err = new Error(`上传文件 ${buffer.length} 字节超过 ${MAX_UPLOAD_BYTES} 字节上限`);
      err.code = 'upload-too-large';
      throw err;
    }
    const id = `up-${++this.uploadSeq}`;
    this.uploads.set(id, { id, name, buffer, createdAt: Date.now() });
    while (this.uploads.size > MAX_UPLOADS) {
      const oldest = this.uploads.keys().next().value;
      this.uploads.delete(oldest);
    }
    return id;
  }

  getUpload(id) {
    return this.uploads.get(id) || null;
  }

  resolveSource({ sampleId, uploadId }) {
    if (sampleId) {
      const buf = this.sampleBuffer(sampleId);
      if (!buf) return { error: { code: 'sample-not-found', reason: `样本 ${sampleId} 不存在` } };
      const meta = SAMPLES.find((s) => s.id === sampleId);
      return { buffer: buf, name: `${sampleId}.replay`, title: meta.title };
    }
    if (uploadId) {
      const up = this.getUpload(uploadId);
      if (!up) return { error: { code: 'upload-not-found', reason: `上传记录 ${uploadId} 不存在（可能已被驱逐）` } };
      return { buffer: up.buffer, name: up.name, title: up.name };
    }
    return { error: { code: 'source-required', reason: '请选择样本或上传文件' } };
  }

  analyze({ sampleId, uploadId, source, target, previewLimit = MAX_PREVIEW_PACKETS }) {
    const src = this.resolveSource({ sampleId, uploadId });
    if (src.error) return { ok: false, stage: 'source', errors: [{ stage: 'source', ...src.error }] };

    const parsed = parseReplayStream(src.buffer);
    const hasPolicy = !!(source && target);
    let rewrite = null;
    if (hasPolicy && parsed.errors.length === 0) {
      rewrite = previewRewrite(src.buffer, { source, target }, { limit: previewLimit });
    }

    const packets = [];
    let recordCount = 0;
    for (const p of parsed.packets) {
      if (packets.length >= previewLimit) break;
      const rows = [];
      for (const q of p.questions) {
        rows.push({
          section: 'QUESTION',
          name: nameText(q.name),
          type: q.type,
          typeName: TYPE_NAMES[q.type] || `TYPE${q.type}`,
          class: q.class,
          ttl: null,
          value: '',
          flags: q.class
        });
      }
      for (const rec of [...p.answers, ...p.authority, ...p.additional]) {
        if (recordCount >= MAX_PREVIEW_RECORDS) break;
        recordCount += 1;
        let value = '';
        if (rec.type === 1 || rec.type === 28) value = rec.rdata.address;
        else if (rec.type === 5) value = nameText(rec.rdata.target);
        else if (rec.type === 33) value = `${nameText(rec.rdata.target)} (prio ${rec.rdata.priority}, weight ${rec.rdata.weight}, port ${rec.rdata.port})`;
        else if (rec.type === 16) value = rec.rdata.strings.map((s) => Buffer.from(s).toString()).join(' | ');
        else if (rec.type === 6) value = `SOA ${nameText(rec.rdata.mname)} ${nameText(rec.rdata.rname)} serial=${rec.rdata.serial >>> 0}`;
        rows.push({
          section: rec.section,
          name: nameText(rec.name),
          type: rec.type,
          typeName: TYPE_NAMES[rec.type] || `TYPE${rec.type}`,
          class: rec.class,
          ttl: rec.ttl,
          value,
          flags: rec.class
        });
      }
      packets.push({
        index: p.index,
        offset: p.streamOffset,
        id: p.id,
        length: p.length,
        flags: p.flags,
        counts: p.counts,
        rows
      });
    }

    // Zone-transfer semantic validation (runs after a clean parse + rewrite).
    let transfer = null;
    if (parsed.errors.length === 0 && hasPolicy && rewrite?.ok) {
      transfer = this.validateTransferFromBuffer(src.buffer, { source, target });
    }

    return {
      ok: parsed.errors.length === 0 && !(transfer && transfer.ok === false),
      source: { name: src.name, title: src.title, bytes: src.buffer.length },
      stats: parsed.stats,
      errors: parsed.errors.concat(transfer?.ok === false ? transfer.errors : []),
      packets,
      truncatedPreview: parsed.packets.length > previewLimit || recordCount >= MAX_PREVIEW_RECORDS,
      rewrite,
      transfer,
      policy: hasPolicy ? { source, target } : null
    };
  }

  // Run the zone-level checks (baseline materialisation or IXFR merge) without
  // publishing anything.
  validateTransferFromBuffer(buffer, form) {
    const compiled = compileStream(buffer, form);
    if (!compiled.ok) return compiled;
    if (compiled.mode === 'ixfr') {
      const previous = this.active();
      return validateIxfr(compiled.packets, previous, compiled.stats);
    }
    if (compiled.zone) {
      return { ok: true, mode: compiled.mode, zone: compiled.zone.stats(), stats: compiled.stats };
    }
    return { ok: true, mode: 'legacy', stats: compiled.stats };
  }

  publish({ sampleId, uploadId, source, target }) {
    const src = this.resolveSource({ sampleId, uploadId });
    if (src.error) {
      return { ok: false, stage: 'source', errors: [{ stage: 'source', ...src.error }] };
    }
    const result = compileStream(src.buffer, { source, target }, { sourceName: src.name });
    if (!result.ok) return result;

    let snapshot;
    if (result.mode === 'ixfr') {
      const previous = this.active();
      if (!previous || !previous.zone) {
        return {
          ok: false,
          stage: 'zone',
          errors: [{
            stage: 'zone',
            code: 'ixfr-no-baseline',
            reason: 'IXFR 合入要求线上已存在含 SOA 的区基线（请先上线单 SOA 或 AXFR 基线）',
            detail: {},
            packetIndex: result.packets[0]?.index ?? 1,
            offset: 12
          }],
          stats: result.stats
        };
      }
      let merged;
      try {
        merged = mergeIxfr(previous.zone, result.packets);
      } catch (err) {
        if (err instanceof ZoneError) {
          return {
            ok: false,
            stage: 'zone',
            errors: [{ stage: 'zone', code: err.code, reason: err.reason, detail: err.detail, packetIndex: err.packetIndex, offset: err.offset }],
            stats: result.stats
          };
        }
        throw err;
      }
      snapshot = new Snapshot({
        version: 0,
        policy: result.policy,
        packets: result.packets,
        zone: merged.zone,
        mode: 'ixfr',
        meta: {
          ...result.meta,
          zone: merged.zone.stats(),
          ixfrBlocks: merged.blocks.length,
          baseVersion: previous.version,
          serials: merged.serials
        }
      });
    } else {
      snapshot = result.snapshot;
    }

    snapshot.sourceName = src.name;
    snapshot.sha256 = computeStreamHash(snapshot);
    this.registry.publish(snapshot);
    this.publishHistory.push({
      version: snapshot.version,
      mode: snapshot.mode,
      source,
      target,
      sourceName: src.name,
      packetCount: snapshot.buffers.length,
      bytes: snapshot.totalBytes,
      serial: snapshot.zone?.soa ? snapshot.zone.soa.rdata.serial >>> 0 : null,
      at: new Date().toISOString()
    });
    if (this.publishHistory.length > 10) this.publishHistory.shift();
    return {
      ok: true,
      version: snapshot.version,
      mode: snapshot.mode,
      stats: snapshot.stats(),
      sha256: snapshot.sha256,
      totalBytes: snapshot.totalBytes
    };
  }

  state() {
    const snap = this.active();
    return {
      version: this.registry.version,
      active: snap ? snap.stats() : null,
      sha256: snap ? snap.sha256 : null,
      startedAt: new Date(this.startedAt).toISOString(),
      uptimeSeconds: Math.floor((Date.now() - this.startedAt) / 1000),
      inFlightDownloads: this.inFlightDownloads,
      downloadRequests: this.downloadRequests,
      bytesStreamed: this.bytesStreamed,
      publishHistory: this.publishHistory,
      memory: memorySnapshot()
    };
  }
}

function memorySnapshot() {
  const m = process.memoryUsage();
  return {
    rss: m.rss,
    heapUsed: m.heapUsed,
    heapTotal: m.heapTotal,
    external: m.external,
    arrayBuffers: m.arrayBuffers
  };
}

export function computeStreamHash(snapshot) {
  const hash = createHash('sha256');
  for (const entry of snapshot.buffers) {
    const len = Buffer.alloc(2);
    len.writeUInt16BE(entry.buffer.length, 0);
    hash.update(len);
    hash.update(entry.buffer);
  }
  return hash.digest('hex');
}

// Streaming generator over frame bytes. Uses the snapshot captured by the
// caller; publishing a newer version does not affect an ongoing iteration.
export async function* streamFrames(snapshot) {
  for (const entry of snapshot.buffers) {
    const len = Buffer.allocUnsafe(2);
    len[0] = (entry.buffer.length >>> 8) & 0xff;
    len[1] = entry.buffer.length & 0xff;
    yield len;
    yield entry.buffer;
  }
}
