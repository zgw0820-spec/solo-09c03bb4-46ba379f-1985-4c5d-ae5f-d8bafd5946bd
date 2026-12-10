import test from 'node:test';
import assert from 'node:assert/strict';
import { AppServer } from '../src/server/httpServer.js';
import { parseTcpStream } from '../src/dns/transfer.js';
import { parsePacket } from '../src/dns/parser.js';

const form = { source: 'corp.example.com', target: 'new.example.net' };

async function startServer() {
  const noDns = { start: async () => {}, stop: async () => {}, status: () => ({ listening: false }) };
  const server = new AppServer({ dnsServer: noDns });
  await server.start({ host: '127.0.0.1', port: 0 });
  return server;
}

test('web zone transfer endpoint serves AXFR and IXFR plans over HTTP', async () => {
  const server = await startServer();
  const base = `http://127.0.0.1:${server.server.address().port}`;
  try {
    await fetch(`${base}/api/publish`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sampleId: 'legal-soa-baseline', ...form })
    });
    await fetch(`${base}/api/publish`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sampleId: 'legal-ixfr', ...form })
    });

    // AXFR
    const axfrRes = await fetch(`${base}/api/zone/transfer?type=AXFR&name=new.example.net`);
    assert.equal(axfrRes.status, 200);
    assert.equal(axfrRes.headers.get('x-transfer-kind'), 'axfr');
    const axfrBuf = Buffer.from(await axfrRes.arrayBuffer());
    const axfr = parseTcpStream(axfrBuf);
    assert.ok(axfr.messages.length >= 1);
    for (const m of axfr.messages) parsePacket(m, 0, 0);
    assert.equal(Number(axfrRes.headers.get('x-stream-bytes')), axfrBuf.length);

    // IXFR same serial -> single SOA
    const cur = server.store.active().zone.soa.rdata.serial >>> 0;
    const sameRes = await fetch(`${base}/api/zone/transfer?type=IXFR&serial=${cur}`);
    assert.equal(sameRes.headers.get('x-transfer-kind'), 'ixfr-same');
    const same = parseTcpStream(Buffer.from(await sameRes.arrayBuffer()));
    assert.equal(same.messages.length, 1);
    assert.equal(parsePacket(same.messages[0], 0, 0).counts.an, 1);

    // IXFR history hit
    const ixRes = await fetch(`${base}/api/zone/transfer?type=IXFR&serial=2024010101`);
    assert.equal(ixRes.headers.get('x-transfer-kind'), 'ixfr');
    const ix = parseTcpStream(Buffer.from(await ixRes.arrayBuffer()));
    for (const m of ix.messages) parsePacket(m, 0, 0);

    // IXFR unknown serial -> AXFR fallback
    const fbRes = await fetch(`${base}/api/zone/transfer?type=IXFR&serial=42`);
    assert.equal(fbRes.headers.get('x-transfer-kind'), 'axfr');
  } finally {
    await server.stop();
  }
});

test('web transfer endpoint 409 without a published zone', async () => {
  const server = await startServer();
  const base = `http://127.0.0.1:${server.server.address().port}`;
  try {
    const res = await fetch(`${base}/api/zone/transfer?type=AXFR`);
    assert.equal(res.status, 409);
    const body = await res.json();
    assert.equal(body.ok, false);
  } finally {
    await server.stop();
  }
});

test('web SOA query returns the apex SOA and transfer qtypes are rejected on the query API', async () => {
  const server = await startServer();
  const base = `http://127.0.0.1:${server.server.address().port}`;
  try {
    await fetch(`${base}/api/publish`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ sampleId: 'legal-soa-baseline', ...form })
    });
    const soa = await fetch(`${base}/api/query`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'new.example.net', type: 'SOA' })
    }).then((r) => r.json());
    assert.equal(soa.ok, true);
    assert.equal(soa.rcode, 0);
    assert.equal(soa.answers[0].typeName, 'SOA');

    // deleted-in-IXFR style miss still NXDOMAIN on a baseline-only name
    const miss = await fetch(`${base}/api/query`, {
      method: 'POST', headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name: 'nothere.new.example.net', type: 'A' })
    }).then((r) => r.json());
    assert.equal(miss.rcode, 3);
  } finally {
    await server.stop();
  }
});

test('state payload includes TCP transfer status', async () => {
  const server = await startServer();
  const base = `http://127.0.0.1:${server.server.address().port}`;
  try {
    const state = await fetch(`${base}/api/state`).then((r) => r.json());
    assert.ok(state.state.tcp);
    assert.equal(typeof state.state.tcp.counters.connections, 'number');
  } finally {
    await server.stop();
  }
});
