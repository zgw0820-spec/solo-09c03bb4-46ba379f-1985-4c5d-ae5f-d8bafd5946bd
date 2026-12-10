import test from 'node:test';
import assert from 'node:assert/strict';
import { SampleWriter } from '../src/dns/sampleWriter.js';
import { parseReplayStream } from '../src/dns/parser.js';
import { SAMPLES } from '../src/dns/samples.js';

test('all legal samples parse without errors', () => {
  for (const s of SAMPLES.filter((x) => x.kind === 'legal')) {
    const parsed = parseReplayStream(s.build());
    assert.equal(parsed.errors.length, 0, `${s.id}: ${parsed.errors.map((e) => e.reason).join('; ')}`);
    assert.ok(parsed.packets.length > 0);
  }
});

test('all malformed samples yield at least one located error', () => {
  for (const s of SAMPLES.filter((x) => x.kind === 'bad')) {
    const parsed = parseReplayStream(s.build());
    assert.ok(parsed.errors.length > 0, `${s.id} produced no errors`);
    for (const e of parsed.errors) {
      assert.equal(typeof e.packetIndex, 'number');
      assert.equal(typeof e.offset, 'number');
      assert.ok(e.reason.length > 0);
    }
  }
});

test('every error code we advertise is reachable', () => {
  const expected = new Set([
    'stream-truncated', 'count-mismatch', 'class-other', 'type-other',
    'label-reserved', 'pointer-oob', 'pointer-forward', 'pointer-loop',
    'name-too-long', 'rdlength-mismatch'
  ]);
  const seen = new Set();
  for (const s of SAMPLES.filter((x) => x.kind === 'bad')) {
    for (const e of parseReplayStream(s.build()).errors) seen.add(e.code);
  }
  for (const code of expected) assert.ok(seen.has(code), `code ${code} never produced`);
});

test('parsing is not quadratic and finishes fast on adversarial input', () => {
  const start = Date.now();
  const loop = SampleWriter.badPointerLoop();
  for (let i = 0; i < 200; i++) parseReplayStream(loop);
  assert.ok(Date.now() - start < 2000, 'repeated malformed parsing should be fast');
});

test('records report offsets inside the packet', () => {
  const parsed = parseReplayStream(SampleWriter.badRdlength());
  for (const err of parsed.errors) {
    assert.ok(err.offset >= 0);
    assert.equal(err.packetIndex >= 1, true);
  }
});
