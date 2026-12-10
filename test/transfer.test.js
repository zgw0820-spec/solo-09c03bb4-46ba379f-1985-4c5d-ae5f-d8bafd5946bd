import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { LiveStore } from '../src/server/liveStore.js';
import { AppServer } from '../src/server/httpServer.js';
import { TcpDnsServer } from '../src/server/tcpServer.js';
import { encodeQuery, encodePacket } from '../src/dns/encoder.js';
import { parsePacket } from '../src/dns/parser.js';
import {
  generateTransfer,
  planTransfer,
  buildAxfrFrames,
  buildIxfrSameFrames,
  buildIxfrFrames,
  diffZones,
  parseTcpStream,
  frameTcpMessage
} from '../src/dns/transfer.js';

const form = { source: 'corp.example.com', target: 'new.example.net' };
const labels = (name) => name.split('.').map((l) => Buffer.from(l));
const APEX = 'new.example.net';

function mergedStore() {
  const store = new LiveStore();
  store.publish({ sampleId: 'legal-soa-baseline', ...form });
  store.publish({ sampleId: 'legal-ixfr', ...form });
  return store;
}

test('AXFR frames open and close with the same SOA and every frame parses independently', () => {
  const store = mergedStore();
  const t = buildAxfrFrames({ snapshot: store.active(), question: { name: labels(APEX), type: 252, class: 1 }, id: 0x1111 });
  assert.equal(t.kind, 'AXFR');
  const all = t.frames.flatMap((f) => parsePacket(f, 0, 0).answers);
  assert.equal(all[0].type, 6);
  assert.equal(all.at(-1).type, 6);
  assert.equal(all[0].rdata.serial, all.at(-1).rdata.serial);
  // each frame is a self-contained, independently compressed DNS message
  for (const f of t.frames) {
    const p = parsePacket(f, 0, 0); // throws if malformed
    assert.equal(p.id, 0x1111);
  }
});

test('each transfer frame owns an independent 0xC0 compression context', () => {
  const store = mergedStore();
  const t = buildAxfrFrames({ snapshot: store.active(), question: { name: labels(APEX), type: 252, class: 1 }, id: 1 });
  // Compression pointers in any frame must resolve within that same frame.
  for (const f of t.frames) {
    parsePacket(f, 0, 0); // strict parser rejects cross-frame/invalid pointers
    assert.ok(f.length > 12);
  }
});

test('IXFR same-serial answer is a single message holding one SOA', () => {
  const store = mergedStore();
  const snap = store.active();
  const t = buildIxfrSameFrames({ snapshot: snap, question: { name: labels(APEX), type: 251, class: 1 }, id: 2 });
  assert.equal(t.frames.length, 1);
  assert.equal(t.recordCount, 1);
  const p = parsePacket(t.frames[0], 0, 0);
  assert.equal(p.counts.an, 1);
  assert.equal(p.answers[0].type, 6);
  assert.equal(p.answers[0].rdata.serial, snap.zone.soa.rdata.serial >>> 0);
});

test('IXFR delta between retained snapshots is SOA-delimited', () => {
  const store = mergedStore();
  const [v1, v2] = store.registry.history;
  const t = buildIxfrFrames({ oldSnapshot: v1, newSnapshot: v2, question: { name: labels(APEX), type: 251, class: 1 }, id: 3 });
  const all = t.frames.flatMap((f) => parsePacket(f, 0, 0).answers);
  // start SOA, deletes, end SOA, adds (SOA excluded from deltas)
  assert.equal(all[0].type, 6);
  assert.equal(all[0].rdata.serial, 2024010101);
  const endSoaIdx = all.findIndex((r, i) => i > 0 && r.type === 6);
  assert.ok(endSoaIdx > 1);
  assert.equal(all[endSoaIdx].rdata.serial, 2024010103);
  assert.equal(t.deletes, 2);
  assert.equal(t.adds, 2);
  for (const f of t.frames) parsePacket(f, 0, 0);
});

test('diffZones excludes the apex SOA and only reports real changes', () => {
  const store = mergedStore();
  const [v1, v2] = store.registry.history;
  const d = diffZones(v1.zone, v2.zone);
  assert.ok(!d.deletes.some((r) => r.type === 6));
  assert.ok(!d.adds.some((r) => r.type === 6));
  assert.equal(d.deletes.length, 2);
  assert.equal(d.adds.length, 2);
});

test('planner: same serial -> ixfr-same, history hit -> ixfr, miss -> AXFR fallback', () => {
  const store = mergedStore();
  const history = store.registry.history;
  const q = { name: labels(APEX), class: 1 };
  const cur = store.active().zone.soa.rdata.serial >>> 0;
  assert.equal(planTransfer({ snapshots: history, question: { ...q, type: 251 }, clientSerial: cur }).kind, 'ixfr-same');
  const hit = planTransfer({ snapshots: history, question: { ...q, type: 251 }, clientSerial: 2024010101 });
  assert.equal(hit.kind, 'ixfr');
  assert.equal(hit.to.version, history.at(-1).version);
  const miss = planTransfer({ snapshots: history, question: { ...q, type: 251 }, clientSerial: 42 });
  assert.equal(miss.kind, 'axfr');
  assert.equal(miss.fallback, true);
  assert.equal(planTransfer({ snapshots: history, question: { ...q, type: 252 } }).kind, 'axfr');
});

test('generateTransfer returns independently parsable frames for every plan', () => {
  const store = mergedStore();
  const history = store.registry.history;
  const q = { name: labels(APEX), class: 1 };
  const cur = store.active().zone.soa.rdata.serial >>> 0;
  for (const req of [
    { ...q, type: 252 },
    { ...q, type: 251 },
    { ...q, type: 251, clientSerial: cur },
    { ...q, type: 251, clientSerial: 2024010101 },
    { ...q, type: 251, clientSerial: 42 }
  ]) {
    const t = generateTransfer({ history, question: req, id: 7, clientSerial: req.clientSerial ?? null });
    assert.ok(t);
    for (const f of t.frames) parsePacket(f, 0, 0);
  }
});

test('TCP framing round-trips length prefixes and keeps partial tails', () => {
  const msg = encodeQuery({ id: 1, name: labels('a.test'), type: 1 });
  const framed = frameTcpMessage(msg);
  assert.equal(framed.length, msg.length + 2);
  assert.equal((framed[0] << 8) | framed[1], msg.length);
  const { messages, consumed } = parseTcpStream(Buffer.concat([framed, framed.subarray(0, 3)]));
  assert.equal(messages.length, 1);
  assert.equal(consumed, framed.length);
  const both = parseTcpStream(Buffer.concat([framed, framed]));
  assert.equal(both.messages.length, 2);
});

test('TCP server: AXFR, same-serial IXFR, fallback and error codes', async () => {
  const noUdp = { start: async () => {}, stop: async () => {}, status: () => ({ listening: false }) };
  const server = new AppServer({ dnsServer: noUdp, tcpDnsServer: new TcpDnsServer({ store: undefined, port: 0 }) });
  server.tcpDnsServer.store = server.store;
  await server.start({ host: '127.0.0.1', port: 0 });
  const port = server.tcpDnsServer.address().port;
  server.store.publish({ sampleId: 'legal-soa-baseline', ...form });
  server.store.publish({ sampleId: 'legal-ixfr', ...form });

  const roundTrip = (message) =>
    new Promise((resolve, reject) => {
      const sock = net.connect(port, '127.0.0.1');
      const chunks = [];
      sock.on('data', (c) => chunks.push(c));
      sock.on('end', () => resolve(parseTcpStream(Buffer.concat(chunks)).messages));
      sock.on('error', reject);
      sock.end(frameTcpMessage(message));
    });

  try {
    const axfr = await roundTrip(encodeQuery({ id: 0xc001, name: labels(APEX), type: 252 }));
    const axfrPackets = axfr.map((m) => parsePacket(m, 0, 0));
    assert.equal(axfrPackets[0].answers[0].type, 6);
    assert.equal(axfrPackets.at(-1).answers.at(-1).type, 6);

    const cur = server.store.active().zone.soa.rdata.serial >>> 0;
    const soaRec = server.store.active().zone.soa;
    const ixSame = encodePacket({
      id: 0xc002, flags: 0x0100,
      counts: { qd: 1, an: 0, ns: 1, ar: 0 },
      questions: [{ name: labels(APEX), type: 251, class: 1 }],
      answers: [],
      authority: [{ ...soaRec, rdata: { ...soaRec.rdata, serial: cur } }],
      additional: []
    });
    const same = (await roundTrip(ixSame)).map((m) => parsePacket(m, 0, 0));
    assert.equal(same.length, 1);
    assert.equal(same[0].counts.an, 1);
    assert.equal(same[0].answers[0].type, 6);

    // malformed -> FORMERR (1)
    const bad = (await roundTrip(Buffer.from([0xff, 0xff, 0xc0, 0x00]))).map((m) => parsePacket(m, 0, 0));
    assert.equal(bad[0].flags & 0x0f, 1);

    // non-transfer query over TCP -> NOTIMP (4)
    const ni = (await roundTrip(encodeQuery({ id: 0xc003, name: labels('www.new.example.net'), type: 1 }))).map((m) => parsePacket(m, 0, 0));
    assert.equal(ni[0].flags & 0x0f, 4);

    // counters reflect the transfers
    const status = server.tcpDnsServer.status();
    assert.ok(status.counters.axfr >= 1);
    assert.ok(status.counters.ixfr >= 1);
  } finally {
    await server.stop();
  }
});

test('TCP server refuses transfer when no zone is published', async () => {
  const noUdp = { start: async () => {}, stop: async () => {}, status: () => ({ listening: false }) };
  const server = new AppServer({ dnsServer: noUdp, tcpDnsServer: new TcpDnsServer({ store: undefined, port: 0 }) });
  server.tcpDnsServer.store = server.store;
  await server.start({ host: '127.0.0.1', port: 0 });
  const port = server.tcpDnsServer.address().port;
  try {
    const messages = await new Promise((resolve, reject) => {
      const sock = net.connect(port, '127.0.0.1');
      const chunks = [];
      sock.on('data', (c) => chunks.push(c));
      sock.on('end', () => resolve(parseTcpStream(Buffer.concat(chunks)).messages));
      sock.on('error', reject);
      sock.end(frameTcpMessage(encodeQuery({ id: 0xd001, name: labels('empty.test'), type: 252 })));
    });
    const p = parsePacket(messages[0], 0, 0);
    assert.equal(p.flags & 0x0f, 5); // REFUSED
  } finally {
    await server.stop();
  }
});
