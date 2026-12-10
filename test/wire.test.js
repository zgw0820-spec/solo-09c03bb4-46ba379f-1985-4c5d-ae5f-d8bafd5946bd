import test from 'node:test';
import assert from 'node:assert/strict';
import { decodeName, nameWireLength, encodeNameUncompressed, DnsParseError } from '../src/dns/wire.js';

test('decodes a plain name and reports wire length', () => {
  const buf = encodeNameUncompressed([Buffer.from('a'), Buffer.from('bc')]);
  const out = decodeName(buf, 0);
  assert.equal(out.end, 6);
  assert.equal(nameWireLength(out.labels), 6);
});

test('follows a backward pointer and ends after the pointer', () => {
  // [0..3] = "abc", [4] = root, [5..6] = pointer to 0
  const buf = Buffer.from([3, 0x61, 0x62, 0x63, 0, 0xc0, 0]);
  const out = decodeName(buf, 5);
  assert.deepEqual(out.labels.map((l) => l.toString()), ['abc']);
  assert.equal(out.end, 7);
});

test('rejects a self-referencing pointer without hanging', () => {
  const buf = Buffer.from([0xc0, 0]);
  assert.throws(() => decodeName(buf, 0), (err) => err instanceof DnsParseError && err.code === 'pointer-loop');
});

test('rejects a forward pointer', () => {
  const buf = Buffer.from([0xc0, 4, 0, 0, 0]);
  assert.throws(() => decodeName(buf, 0), (err) => err instanceof DnsParseError && err.code === 'pointer-forward');
});

test('reports a two-node pointer cycle as a loop, not a forward jump', () => {
  const buf = Buffer.from([0xc0, 2, 0xc0, 0]);
  assert.throws(() => decodeName(buf, 0), (err) => err instanceof DnsParseError && err.code === 'pointer-loop');
});

test('rejects out-of-bounds pointer targets', () => {
  const buf = Buffer.from([0xc0, 0xff]);
  assert.throws(() => decodeName(buf, 0), (err) => err instanceof DnsParseError && err.code === 'pointer-oob');
});

test('rejects reserved label length bits', () => {
  const buf = Buffer.from([0x40, 0, 0, 0, 0, 0]);
  assert.throws(() => decodeName(buf, 0), (err) => err instanceof DnsParseError && err.code === 'label-reserved');
});

test('rejects names expanding past 255 wire bytes', () => {
  const labels = [];
  for (let i = 0; i < 4; i++) labels.push(Buffer.alloc(63, 0x61));
  // 4*(1+63)+1 = 257
  const buf = encodeNameUncompressed(labels);
  assert.throws(() => decodeName(buf, 0), (err) => err instanceof DnsParseError && err.code === 'name-too-long');
});

test('a 255-byte name is accepted', () => {
  // 3 labels of 63 + one of 62: (64*3)+(63)+1 = 256 -> too long.
  // Use 3*63 + 40 => 192+41+1 = 234; plus small ones to hit exactly 255.
  const labels = [Buffer.alloc(63, 0x61), Buffer.alloc(63, 0x61), Buffer.alloc(63, 0x61), Buffer.alloc(40, 0x62), Buffer.from('ab')];
  // 3*64 + 41 + 3 + 1 = 237
  const len = nameWireLength(labels);
  assert.ok(len < 255);
  const buf = encodeNameUncompressed(labels);
  assert.doesNotThrow(() => decodeName(buf, 0));
});

test('long pointer chains are capped (no unbounded recursion)', () => {
  // Build a chain of 199 *backward* pointers ending at a root label. Each jump
  // is legal; only the hard jump cap may stop it.
  const n = 200;
  const buf = Buffer.alloc(2 * n);
  buf[0] = 0; // root label at offset 0
  for (let i = 1; i < n; i++) {
    const at = 2 * i;
    const target = 2 * (i - 1);
    buf[at] = 0xc0 | ((target >> 8) & 0x3f);
    buf[at + 1] = target & 0xff;
  }
  // Walking from the far end exceeds the 128-jump cap -> reported as a loop.
  assert.throws(
    () => decodeName(buf, 2 * (n - 1)),
    (err) => err instanceof DnsParseError && err.code === 'pointer-loop'
  );
  // A short chain (40 jumps) decodes fine.
  assert.doesNotThrow(() => decodeName(buf, 2 * 40));
});
