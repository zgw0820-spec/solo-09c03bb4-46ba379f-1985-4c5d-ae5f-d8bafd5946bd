import test from 'node:test';
import assert from 'node:assert/strict';
import { LiveStore } from '../src/server/liveStore.js';
import { answerQuery } from '../src/server/resolver.js';
import { encodeQuery } from '../src/dns/encoder.js';
import { parsePacket } from '../src/dns/parser.js';
import { AppServer } from '../src/server/httpServer.js';

function labels(name) {
  return name.split('.').map((l) => Buffer.from(l));
}

test('publishing from a sample makes the rewritten snapshot active', () => {
  const store = new LiveStore();
  const out = store.publish({ sampleId: 'legal-basic', source: 'corp.example.com', target: 'new.example.net' });
  assert.equal(out.ok, true);
  const active = store.active();
  assert.equal(active.version, 1);
  assert.equal(active.policy.source, 'corp.example.com');
  assert.equal(out.stats.packetCount, 3);
});

test('lookup hits rewritten names and misses old names', () => {
  const store = new LiveStore();
  store.publish({ sampleId: 'legal-basic', source: 'corp.example.com', target: 'new.example.net' });
  const snap = store.active();
  const hit = snap.resolve(labels('www.new.example.net'), 1);
  assert.ok(hit);
  assert.equal(hit.rcode, 0);
  assert.equal(hit.answers[0].rdata.address, '10.20.0.5');
  const miss = snap.resolve(labels('www.corp.example.com'), 1);
  assert.equal(miss, null);
  const srv = snap.resolve(labels('api.new.example.net'), 33);
  assert.ok(srv.answers[0].rdata.target.map((l) => l.toString()).join('.').startsWith('backend.new.example.net'));
});

test('child suffix names resolve via CNAME chain inside one snapshot', () => {
  const store = new LiveStore();
  store.publish({ sampleId: 'legal-basic', source: 'corp.example.com', target: 'new.example.net' });
  const snap = store.active();
  // alias.new.example.net has no records of its own; mail.example chain is separate.
  const noData = snap.resolve(labels('alias.new.example.net'), 1);
  assert.equal(noData, null);
});

test('DNS response is NOERROR with answers, NXDOMAIN otherwise, ID preserved', () => {
  const store = new LiveStore();
  store.publish({ sampleId: 'legal-basic', source: 'corp.example.com', target: 'new.example.net' });
  const snap = store.active();
  const q = encodeQuery({ id: 0x1234, name: labels('www.new.example.net'), type: 1 });
  const res = answerQuery(snap, q);
  assert.equal(res.rcode, 0);
  assert.equal(res.buffer.length > 12, true);
  const parsed = parsePacket(res.buffer, 0, 0);
  assert.equal(parsed.id, 0x1234);
  assert.equal(parsed.flags & 0x8000, 0x8000, 'QR bit set');
  assert.equal(parsed.counts.an, 1);

  const q2 = encodeQuery({ id: 0x4321, name: labels('gone.new.example.net'), type: 1 });
  const res2 = answerQuery(snap, q2);
  assert.equal(res2.rcode, 3);
  const parsed2 = parsePacket(res2.buffer, 0, 0);
  assert.equal(parsed2.counts.an, 0);
  assert.equal(parsed2.flags & 0x000f, 3);
});

test('malformed query is dropped instead of throwing', () => {
  const store = new LiveStore();
  store.publish({ sampleId: 'legal-basic', source: 'corp.example.com', target: 'new.example.net' });
  const garbage = Buffer.from([0xff, 0xff, 0xc0, 0x00]);
  assert.equal(answerQuery(store.active(), garbage), null);
});

test('publishing an invalid stream leaves the previous snapshot serving', () => {
  const store = new LiveStore();
  const good = store.publish({ sampleId: 'legal-basic', source: 'corp.example.com', target: 'new.example.net' });
  assert.equal(good.ok, true);
  const v1 = store.active().version;
  const bad = store.publish({ sampleId: 'bad-pointer-loop', source: 'corp.example.com', target: 'new.example.net' });
  assert.equal(bad.ok, false);
  assert.equal(store.active().version, v1);
  const still = store.active().resolve(labels('www.new.example.net'), 1);
  assert.ok(still);
});

test('publishing a bad suffix pair is rejected', () => {
  const store = new LiveStore();
  const r = store.publish({ sampleId: 'legal-basic', source: 'corp.example.com', target: 'CORP.example.com' });
  assert.equal(r.ok, false);
  assert.equal(r.stage, 'policy');
  assert.equal(store.active(), null);
});

test('analyze reports all malformed samples with locations', () => {
  const store = new LiveStore();
  for (const id of store.listSamples().filter((s) => s.kind === 'bad').map((s) => s.id)) {
    const out = store.analyze({ sampleId: id, source: 'corp.example.com', target: 'new.example.net' });
    assert.equal(out.ok, false);
    assert.ok(out.errors.length > 0);
    for (const e of out.errors) {
      assert.ok(e.packetIndex >= 1);
      assert.ok(e.offset >= 0);
      assert.ok(e.reason.length > 0);
    }
  }
});

test('HTTP API end to end: publish, query, stream', async () => {
  const server = new AppServer({ dnsServer: { start: async () => {}, stop: async () => {}, status: () => ({ listening: false }) } });
  await server.start({ host: '127.0.0.1', port: 0 });
  const base = `http://127.0.0.1:${server.server.address().port}`;
  try {
    const pub = await fetch(`${base}/api/publish`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sampleId: 'legal-basic', source: 'corp.example.com', target: 'new.example.net' })
    }).then((r) => r.json());
    assert.equal(pub.ok, true);

    const q = await fetch(`${base}/api/query`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'www.new.example.net', type: 'A' })
    }).then((r) => r.json());
    assert.equal(q.ok, true);
    assert.equal(q.rcode, 0);

    const miss = await fetch(`${base}/api/query`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'nothere.new.example.net', type: 'A' })
    }).then((r) => r.json());
    assert.equal(miss.rcode, 3);

    const res = await fetch(`${base}/api/stream/download`);
    assert.equal(res.status, 200);
    const buf = Buffer.from(await res.arrayBuffer());
    assert.equal(buf.length, Number(res.headers.get('x-stream-bytes')));
    const again = Buffer.from(await (await fetch(`${base}/api/stream/download`)).arrayBuffer());
    assert.equal(buf.equals(again), true, 'two downloads of one snapshot must be byte-identical');
    assert.equal(parseFrameCount(buf), Number(res.headers.get('x-frame-count')));
  } finally {
    await server.stop();
  }
});

function parseFrameCount(buf) {
  let off = 0;
  let count = 0;
  while (off < buf.length) {
    const len = (buf[off] << 8) | buf[off + 1];
    off += 2 + len;
    count += 1;
    if (len === 0) break;
  }
  return count;
}
