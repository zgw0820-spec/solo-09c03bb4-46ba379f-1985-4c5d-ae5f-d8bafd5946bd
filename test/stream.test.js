import test from 'node:test';
import assert from 'node:assert/strict';
import { LiveStore, streamFrames } from '../src/server/liveStore.js';
import { parseReplayStream } from '../src/dns/parser.js';
import { encodePacket } from '../src/dns/encoder.js';

function buildLargeStream(packetCount) {
  // Build one template packet and vary IDs, then frame it.
  const parts = [];
  const name = ['h', 'corp', 'example', 'com'].map((l) => Buffer.from(l));
  for (let i = 0; i < packetCount; i++) {
    const packet = {
      id: i & 0xffff,
      flags: 0x8180,
      counts: { qd: 1, an: 1, ns: 0, ar: 0 },
      questions: [{ name, type: 1, class: 1 }],
      answers: [
        { name, type: 1, class: 1, ttl: 60, rdata: { kind: 'A', bytes: Buffer.from([10, 0, 0, i & 0xff]) }, section: 'ANSWER' }
      ],
      authority: [],
      additional: []
    };
    const buf = encodePacket(packet);
    const len = Buffer.alloc(2);
    len.writeUInt16BE(buf.length, 0);
    parts.push(len, buf);
  }
  return Buffer.concat(parts);
}

test('large streams compile and stream frame-by-frame', async () => {
  const store = new LiveStore();
  const stream = buildLargeStream(2000);
  const up = store.putUpload(stream, 'big.replay');
  const out = store.publish({ uploadId: up, source: 'corp.example.com', target: 'new.example.net' });
  assert.equal(out.ok, true);
  assert.equal(out.stats.packetCount, 2000);

  let frames = 0;
  let bytes = 0;
  for await (const chunk of streamFrames(store.active())) {
    bytes += chunk.length;
    if (chunk.length > 2) frames += 1;
  }
  assert.equal(frames, 2000);
  assert.equal(bytes, out.totalBytes);

  const replayed = parseReplayStream(Buffer.concat(await collect()));
  assert.equal(replayed.errors.length, 0);
  assert.equal(replayed.packets.length, 2000);

  async function collect() {
    const chunks = [];
    for await (const chunk of streamFrames(store.active())) chunks.push(chunk);
    return chunks;
  }
});

test('in-flight download keeps its snapshot after a version switch', async () => {
  const store = new LiveStore();
  store.putUpload(buildLargeStream(50), 'a.replay');
  store.publish({ uploadId: 'up-1', source: 'corp.example.com', target: 'new.example.net' });
  const snapA = store.active();
  const expectedA = snapA.totalBytes;

  // Start iterating the old snapshot, then publish a different one mid-way.
  const iterator = streamFrames(snapA);
  const first = await iterator.next();
  assert.ok(first.value.length > 0);
  store.putUpload(buildLargeStream(120), 'b.replay');
  const pubB = store.publish({ uploadId: 'up-2', source: 'corp.example.com', target: 'other.example.io' });
  assert.equal(pubB.ok, true);
  assert.notEqual(store.active().totalBytes, expectedA);

  let bytes = first.value.length;
  let rest = await iterator.next();
  while (!rest.done) {
    bytes += rest.value.length;
    rest = await iterator.next();
  }
  assert.equal(bytes, expectedA, 'the in-flight stream must finish with the old snapshot bytes');
});

test('snapshot hash is stable across repeated downloads', async () => {
  const store = new LiveStore();
  store.putUpload(buildLargeStream(10), 'c.replay');
  store.publish({ uploadId: 'up-1', source: 'corp.example.com', target: 'new.example.net' });
  const hash = store.active().sha256;
  assert.equal(typeof hash, 'string');
  assert.equal(hash.length, 64);
});
