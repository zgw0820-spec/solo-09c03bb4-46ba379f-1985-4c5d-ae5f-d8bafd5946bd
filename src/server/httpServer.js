import http from 'node:http';
import { Readable } from 'node:stream';
import { LiveStore, streamFrames, computeStreamHash } from './liveStore.js';
import { UdpDnsServer } from './dnsServer.js';
import { TcpDnsServer } from './tcpServer.js';
import { answerQuery } from './resolver.js';
import { encodeQuery } from '../dns/encoder.js';
import { parseReplayStream, parsePacket } from '../dns/parser.js';
import { nameText } from '../dns/wire.js';
import { generateTransfer, frameTcpMessage, describePlan } from '../dns/transfer.js';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(HERE, '../../public');
const MAX_BODY = 32 * 1024 * 1024;

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon'
};

export class AppServer {
  constructor({ store = new LiveStore(), dnsServer = null, tcpDnsServer = null, logger = console } = {}) {
    this.store = store;
    this.logger = logger;
    this.dnsServer = dnsServer || new UdpDnsServer({ store, port: Number(process.env.DNS_PORT || 5353), logger });
    this.tcpDnsServer = tcpDnsServer || new TcpDnsServer({ store, port: Number(process.env.DNS_PORT || 5353), logger });
    this.server = null;
    this.sseClients = new Set();
    this.startedAt = Date.now();
    this.shuttingDown = false;
  }

  async start({ host = process.env.HTTP_HOST || '0.0.0.0', port = Number(process.env.HTTP_PORT || 8080) } = {}) {
    this.server = http.createServer((req, res) => this.handle(req, res));
    this.server.requestTimeout = 0;
    this.server.headersTimeout = 60_000;
    this.server.on('clientError', (err, socket) => {
      try {
        socket.end('HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n');
      } catch {
        /* ignore */
      }
    });
    await new Promise((resolve, reject) => {
      this.server.once('error', reject);
      this.server.listen(port, host, () => {
        this.server.off('error', reject);
        resolve();
      });
    });
    if (process.env.DISABLE_DNS !== '1') {
      try {
        await this.dnsServer.start();
      } catch (err) {
        this.logger.error?.(`UDP DNS 未能启动：${err.message}（网页试查仍可用）`);
      }
      try {
        await this.tcpDnsServer.start();
      } catch (err) {
        this.logger.error?.(`TCP DNS(AXFR/IXFR) 未能启动：${err.message}`);
      }
    }
    this.notifyState();
    return this.server.address();
  }

  async stop() {
    this.shuttingDown = true;
    for (const client of this.sseClients) {
      try {
        client.end();
      } catch {
        /* ignore */
      }
    }
    this.sseClients.clear();
    await this.dnsServer.stop();
    await this.tcpDnsServer.stop();
    if (!this.server) return;
    await new Promise((resolve) => this.server.close(() => resolve()));
  }

  async handle(req, res) {
    const url = new URL(req.url, 'http://localhost');
    try {
      if (req.method === 'GET' && this.tryStatic(url, res)) return;
      if (url.pathname.startsWith('/api/')) {
        await this.handleApi(req, res, url);
        return;
      }
      sendJson(res, 404, { ok: false, error: 'not-found', reason: `路径 ${url.pathname} 不存在` });
    } catch (err) {
      this.logger.error?.('http handler error', err.stack || err);
      if (!res.headersSent) {
        sendJson(res, 500, { ok: false, error: 'internal-error', reason: err.message });
      } else {
        try {
          res.destroy();
        } catch {
          /* ignore */
        }
      }
    }
  }

  tryStatic(url, res) {
    if (url.pathname === '/') {
      return this.serveFile('/index.html', res, 'text/html; charset=utf-8');
    }
    if (url.pathname.startsWith('/api/')) return false;
    const safe = url.pathname.replace(/^\/+/, '');
    if (!/^[a-zA-Z0-9._/-]+$/.test(safe) || safe.includes('..')) {
      sendJson(res, 400, { ok: false, error: 'bad-path', reason: '非法静态资源路径' });
      return true;
    }
    const ext = path.extname(safe);
    return this.serveFile('/' + safe, res, MIME[ext] || 'application/octet-stream');
  }

  serveFile(rel, res, type) {
    const full = path.join(PUBLIC_DIR, rel);
    const p = readFile(full).then((data) => {
      res.writeHead(200, { 'content-type': type, 'cache-control': 'no-store' });
      res.end(data);
    });
    p.catch(() => {
      if (!res.headersSent) sendJson(res, 404, { ok: false, error: 'not-found', reason: `${rel} 不存在` });
    });
    return true;
  }

  async handleApi(req, res, url) {
    const p = url.pathname;
    const m = req.method;

    if (m === 'GET' && p === '/api/state') return sendJson(res, 200, this.statePayload());
    if (m === 'GET' && p === '/api/samples') {
      return sendJson(res, 200, { ok: true, samples: this.store.listSamples() });
    }
    if (m === 'GET' && p === '/api/events') return this.handleSse(req, res);

    let match;
    if (m === 'GET' && (match = p.match(/^\/api\/samples\/([^/]+)\/download$/))) {
      const id = decodeURIComponent(match[1]);
      const buf = this.store.sampleBuffer(id);
      if (!buf) return sendJson(res, 404, { ok: false, error: 'sample-not-found', reason: `样本 ${id} 不存在` });
      res.writeHead(200, {
        'content-type': 'application/octet-stream',
        'content-disposition': `attachment; filename="${id}.replay"`,
        'content-length': buf.length,
        'cache-control': 'no-store',
        'x-sample-id': id
      });
      return res.end(buf);
    }

    if (m === 'POST' && p === '/api/upload') return this.handleUpload(req, res);
    if (m === 'POST' && p === '/api/analyze') return this.handleJson(req, res, (body) => this.analyze(body));
    if (m === 'POST' && p === '/api/publish') return this.handleJson(req, res, (body) => this.publish(body));
    if (m === 'POST' && p === '/api/query') return this.handleJson(req, res, (body) => this.webQuery(body));

    if (m === 'GET' && p === '/api/stream/download') return this.streamDownload(req, res, url);
    if (m === 'HEAD' && p === '/api/stream/download') return this.streamDownload(req, res, url, true);

    if (m === 'GET' && p === '/api/zone/transfer') return this.zoneTransfer(req, res, url);

    if (m === 'GET' && p === '/api/dns/status') {
      return sendJson(res, 200, { ok: true, dns: this.dnsServer.status(), tcp: this.tcpDnsServer.status(), ...this.statePayload() });
    }
    return sendJson(res, 404, { ok: false, error: 'not-found', reason: `接口 ${m} ${p} 不存在` });
  }

  statePayload() {
    const snap = this.store.active();
    return {
      ok: true,
      state: {
        ...this.store.state(),
        dns: this.dnsServer.status(),
        tcp: this.tcpDnsServer.status(),
        sampleCount: this.store.listSamples().length,
        history: this.store.publishHistory
      },
      activeRecords: snap ? snap.sampleRecords(20) : [],
      serverTime: new Date().toISOString()
    };
  }

  analyze(body) {
    const { sampleId, uploadId, source, target } = body || {};
    return this.store.analyze({ sampleId, uploadId, source, target });
  }

  publish(body) {
    const { sampleId, uploadId, source, target } = body || {};
    if (typeof source !== 'string' || typeof target !== 'string' || !source.trim() || !target.trim()) {
      return { ok: false, stage: 'policy', errors: [{ stage: 'policy', code: 'suffix-invalid', reason: '源后缀和目标后缀都必须填写' }] };
    }
    const out = this.store.publish({ sampleId, uploadId, source, target });
    if (out.ok) this.notifyState();
    return out;
  }

  webQuery(body) {
    const name = typeof body?.name === 'string' ? body.name.trim() : '';
    const type = typeof body?.type === 'string' ? body.type.toUpperCase() : 'A';
    const typeCode = { A: 1, AAAA: 28, CNAME: 5, SRV: 33, TXT: 16, SOA: 6 }[type];
    if (!name || !typeCode) {
      return { ok: false, error: 'bad-query', reason: '请填写域名并选择 A/AAAA/CNAME/SRV/TXT/SOA 类型' };
    }
    const labels = parseInputName(name);
    if (!labels) {
      return { ok: false, error: 'bad-name', reason: `域名 "${name}" 格式不合法` };
    }
    const snap = this.store.active();
    if (!snap) {
      return { ok: false, error: 'no-policy', reason: '尚未上线任何改写快照，请先演练并上线' };
    }
    const query = encodeQuery({ id: 0x5157, name: labels, type: typeCode });
    const response = answerQuery(snap, query);
    if (!response) {
      return { ok: false, error: 'bad-query', reason: '构造的查询包无法解析' };
    }
    const parsed = parseResponse(response.buffer);
    return {
      ok: true,
      query: { name: nameText(labels), type, wire: query.toString('hex') },
      rcode: response.rcode,
      rcodeText: response.rcode === 0 ? 'NOERROR' : response.rcode === 3 ? 'NXDOMAIN' : `RCODE${response.rcode}`,
      version: snap.version,
      sha256: snap.sha256,
      chain: response.chain,
      answers: response.answers,
      response: {
        wire: response.buffer.toString('hex'),
        length: response.buffer.length,
        flags: parsed ? parsed.flags : null,
        counts: parsed ? parsed.counts : null,
        compressed: response.buffer.includes(0xc0)
      }
    };
  }

  async handleJson(req, res, fn) {
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      return sendJson(res, 413, { ok: false, error: 'bad-body', reason: err.message });
    }
    let out;
    try {
      out = fn(body);
    } catch (err) {
      this.logger.error?.('api failure', err.stack || err);
      return sendJson(res, 500, { ok: false, error: 'internal-error', reason: err.message });
    }
    // Structured validation results are delivered with 200: the UI renders
    // them as a detailed report rather than a generic HTTP error.
    return sendJson(res, 200, out);
  }

  async handleUpload(req, res) {
    const chunks = [];
    let total = 0;
    try {
      for await (const chunk of req) {
        total += chunk.length;
        if (total > MAX_BODY) {
          res.writeHead(413, { 'content-type': 'application/json; charset=utf-8', connection: 'close' });
          res.end(JSON.stringify({ ok: false, error: 'upload-too-large', reason: `上传超过 ${MAX_BODY} 字节上限` }));
          req.destroy();
          return;
        }
        chunks.push(chunk);
      }
    } catch (err) {
      return sendJson(res, 400, { ok: false, error: 'upload-failed', reason: err.message });
    }
    const buffer = Buffer.concat(chunks, total);
    if (buffer.length === 0) {
      return sendJson(res, 400, { ok: false, error: 'empty-upload', reason: '上传文件为空' });
    }
    const rawName = req.headers['x-filename'] || 'upload.replay';
    let filename = 'upload.replay';
    try {
      filename = decodeURIComponent(String(rawName)).slice(0, 120);
    } catch {
      filename = 'upload.replay';
    }
    const id = this.store.putUpload(buffer, filename);
    const parsed = parseReplayStream(buffer);
    return sendJson(res, 200, {
      ok: true,
      uploadId: id,
      name: filename,
      bytes: buffer.length,
      stats: parsed.stats,
      errors: parsed.errors
    });
  }

  streamDownload(req, res, url, headOnly = false) {
    const current = this.store.active();
    if (!current) {
      return sendJson(res, 409, { ok: false, error: 'no-policy', reason: '尚未上线任何改写快照，没有可下载的流' });
    }
    // Optional version pin: lets a client resume/repeat the exact bytes of an
    // older snapshot that is still retained in history.
    const requestedVersion = url.searchParams.get('version');
    let snapshot = current;
    if (requestedVersion != null) {
      const v = Number(requestedVersion);
      const found = this.store.registry.history.find((s) => s.version === v);
      if (!found) {
        return sendJson(res, 404, { ok: false, error: 'version-not-found', reason: `版本 ${requestedVersion} 不在保留的历史快照中` });
      }
      snapshot = found;
    }

    const sha256 = snapshot.sha256 || computeStreamHash(snapshot);
    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'content-disposition': `attachment; filename="rewritten-v${snapshot.version}.replay"`,
      'cache-control': 'no-store',
      'x-snapshot-version': String(snapshot.version),
      'x-snapshot-sha256': sha256,
      'x-stream-bytes': String(snapshot.totalBytes),
      'x-frame-count': String(snapshot.buffers.length),
      'x-rewrite-source': snapshot.policy?.source || '',
      'x-rewrite-target': snapshot.policy?.target || ''
    });
    if (headOnly) return res.end();

    this.store.downloadRequests += 1;
    this.store.inFlightDownloads += 1;
    this.notifyState();

    const body = Readable.from(
      (async function* () {
        try {
          for await (const chunk of streamFrames(snapshot)) {
            yield chunk;
          }
        } finally {
          // counter bookkeeping happens in the outer finally below
        }
      })(),
      { objectMode: false }
    );
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      this.store.inFlightDownloads = Math.max(0, this.store.inFlightDownloads - 1);
      this.notifyState();
    };
    body.on('data', (chunk) => {
      this.store.bytesStreamed += chunk.length;
    });
    res.on('close', finish);
    res.on('finish', finish);
    res.on('error', finish);
    body.pipe(res);
  }

  // Web counterpart of the 5353/tcp service: AXFR, or IXFR with an optional
  // client SOA serial (?serial=N). Same planner as TCP so behaviour matches:
  // same serial -> single SOA; retained history hit -> IXFR; otherwise AXFR.
  // The body is RFC 1035 TCP-style framed DNS messages, generated on demand,
  // each frame with its own independent 0xC0 compression table.
  zoneTransfer(req, res, url) {
    const current = this.store.active();
    if (!current || !current.zone) {
      return sendJson(res, 409, { ok: false, error: 'no-zone', reason: '尚未上线含 SOA 的区快照，无法提供 AXFR/IXFR' });
    }
    const qtypeText = (url.searchParams.get('type') || 'AXFR').toUpperCase();
    const qtype = qtypeText === 'IXFR' ? 251 : 252;
    const name = url.searchParams.get('name') || current.zone.apexLabels.map((l) => l.toString()).join('.');
    const labels = parseInputName(name);
    if (!labels) {
      return sendJson(res, 400, { ok: false, error: 'bad-name', reason: `区顶点名 "${name}" 格式不合法` });
    }
    let clientSerial = null;
    const serialParam = url.searchParams.get('serial');
    if (serialParam != null && serialParam !== '') {
      clientSerial = Number(serialParam) >>> 0;
      if (!/^\d+$/.test(serialParam)) {
        return sendJson(res, 400, { ok: false, error: 'bad-serial', reason: `序号 "${serialParam}" 必须是 0..4294967295 的整数` });
      }
    }

    const transfer = generateTransfer({
      history: this.store.registry.history,
      question: { name: labels, type: qtype, class: 1 },
      id: 0x5846,
      clientSerial
    });
    if (!transfer) {
      return sendJson(res, 409, { ok: false, error: 'no-zone', reason: '没有匹配该区顶点的已发布区' });
    }
    const plan = describePlan(transfer.plan);
    const framedChunks = transfer.frames.map((frame) => frameTcpMessage(frame));
    const totalBytes = framedChunks.reduce((a, b) => a + b.length, 0);

    res.writeHead(200, {
      'content-type': 'application/octet-stream',
      'content-disposition': `attachment; filename="${plan.kind}-${transfer.serial}.stream"`,
      'cache-control': 'no-store',
      'x-transfer-kind': plan.kind,
      'x-transfer-reason': encodeURIComponent(plan.reason),
      'x-frame-count': String(transfer.frames.length),
      'x-serial': String(transfer.serial),
      'x-stream-bytes': String(totalBytes)
    });

    this.store.downloadRequests += 1;
    this.store.inFlightDownloads += 1;
    this.notifyState();
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      this.store.inFlightDownloads = Math.max(0, this.store.inFlightDownloads - 1);
      this.notifyState();
    };
    res.on('close', finish);
    res.on('finish', finish);
    res.on('error', finish);

    // Generate lazily: only one framed message is buffered at a time, so memory
    // stays bounded regardless of zone size or concurrent clients.
    const body = Readable.from((async function* () {
      for (const chunk of framedChunks) {
        yield chunk;
      }
    })());
    body.on('data', (chunk) => {
      this.store.bytesStreamed += chunk.length;
    });
    body.pipe(res);
  }

  handleSse(req, res) {
    res.writeHead(200, {
      'content-type': 'text/event-stream; charset=utf-8',
      'cache-control': 'no-store',
      connection: 'keep-alive',
      'x-accel-buffering': 'no'
    });
    res.write(`retry: 2000\n\n`);
    const send = (event, data) => {
      try {
        res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
      } catch {
        /* ignore */
      }
    };
    send('state', this.statePayload().state);
    this.sseClients.add(res);
    const heartbeat = setInterval(() => {
      try {
        res.write(': heartbeat\n\n');
      } catch {
        /* ignore */
      }
    }, 15_000);
    const cleanup = () => {
      clearInterval(heartbeat);
      this.sseClients.delete(res);
    };
    req.on('close', cleanup);
    res.on('close', cleanup);
    res.on('error', cleanup);
  }

  notifyState() {
    if (this.sseClients.size === 0) return;
    const payload = this.statePayload().state;
    for (const client of this.sseClients) {
      try {
        client.write(`event: state\ndata: ${JSON.stringify(payload)}\n\n`);
      } catch {
        /* ignore */
      }
    }
  }
}

function parseInputName(text) {
  const clean = text.endsWith('.') ? text.slice(0, -1) : text;
  if (!clean) return null;
  const labels = clean.split('.');
  if (labels.some((l) => l.length === 0 || l.length > 63)) return null;
  for (const l of labels) {
    if (/[^a-zA-Z0-9_.\-\\]/.test(l)) return null;
    try {
      Buffer.from(l, 'ascii');
    } catch {
      return null;
    }
  }
  const total = 1 + labels.reduce((a, l) => a + 1 + l.length, 0);
  if (total > 255) return null;
  return labels.map((l) => Buffer.from(l, 'ascii'));
}

function parseResponse(buf) {
  try {
    return parsePacket(buf, 0, 0);
  } catch {
    return null;
  }
}

async function readJsonBody(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > 4 * 1024 * 1024) throw new Error('JSON 请求体超过 4 MiB');
    chunks.push(chunk);
  }
  const text = Buffer.concat(chunks, total).toString('utf8');
  if (!text.trim()) return {};
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('请求体不是合法 JSON');
  }
}

function sendJson(res, status, obj) {
  if (res.headersSent) return;
  const payload = JSON.stringify(obj);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(payload),
    'cache-control': 'no-store'
  });
  res.end(payload);
}
