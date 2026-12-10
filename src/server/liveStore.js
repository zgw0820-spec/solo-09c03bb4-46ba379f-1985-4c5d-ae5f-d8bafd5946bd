import { createHash } from 'node:crypto';
import { compileStream, previewRewrite } from '../dns/pipeline.js';
import { PolicyRegistry } from '../dns/snapshot.js';
import { SampleWriter } from '../dns/sampleWriter.js';
import { parseReplayStream } from '../dns/parser.js';
import { SAMPLES } from '../dns/samples.js';
import { encodePacket } from '../dns/encoder.js';
import { nameText } from '../dns/wire.js';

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
          typeName: q.type === 1 ? 'A' : q.type === 28 ? 'AAAA' : q.type === 5 ? 'CNAME' : q.type === 33 ? 'SRV' : q.type === 16 ? 'TXT' : `TYPE${q.type}`,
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
        rows.push({
          section: rec.section,
          name: nameText(rec.name),
          type: rec.type,
          typeName: rec.type === 1 ? 'A' : rec.type === 28 ? 'AAAA' : rec.type === 5 ? 'CNAME' : rec.type === 33 ? 'SRV' : rec.type === 16 ? 'TXT' : `TYPE${rec.type}`,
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

    return {
      ok: parsed.errors.length === 0,
      source: { name: src.name, title: src.title, bytes: src.buffer.length },
      stats: parsed.stats,
      errors: parsed.errors,
      packets,
      truncatedPreview: parsed.packets.length > previewLimit || recordCount >= MAX_PREVIEW_RECORDS,
      rewrite,
      policy: hasPolicy ? { source, target } : null
    };
  }

  publish({ sampleId, uploadId, source, target }) {
    const src = this.resolveSource({ sampleId, uploadId });
    if (src.error) {
      return { ok: false, stage: 'source', errors: [{ stage: 'source', ...src.error }] };
    }
    const result = compileStream(src.buffer, { source, target }, { sourceName: src.name });
    if (!result.ok) return result;

    const snapshot = result.snapshot;
    snapshot.sourceName = src.name;
    snapshot.sha256 = computeStreamHash(snapshot);
    this.registry.publish(snapshot);
    this.publishHistory.push({
      version: snapshot.version,
      source,
      target,
      sourceName: src.name,
      packetCount: snapshot.buffers.length,
      bytes: snapshot.totalBytes,
      at: new Date().toISOString()
    });
    if (this.publishHistory.length > 10) this.publishHistory.shift();
    return {
      ok: true,
      version: snapshot.version,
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
