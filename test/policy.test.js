import test from 'node:test';
import assert from 'node:assert/strict';
import { buildPolicy, rewriteLabels, rewritePacket, parseSuffix, PolicyError } from '../src/dns/policy.js';
import { parseReplayStream, parsePacket } from '../src/dns/parser.js';
import { SampleWriter } from '../src/dns/sampleWriter.js';
import { encodePacket } from '../src/dns/encoder.js';

const policy = buildPolicy({ source: 'corp.example.com', target: 'new.example.net' });

function labels(name) {
  return name.split('.').map((l) => Buffer.from(l));
}

test('suffix match is whole-label and case-insensitive', () => {
  const r = rewriteLabels(labels('WWW.CORP.Example.COM'), policy);
  assert.equal(r.rewritten, true);
  assert.equal(r.labels.map((l) => l.toString()).join('.'), 'WWW.new.example.net');
});

test('partial suffix does not match', () => {
  assert.equal(rewriteLabels(labels('www.mycorp.example.com'), policy).rewritten, false);
  assert.equal(rewriteLabels(labels('corp.example.com.evil.com'), policy).rewritten, false);
  assert.equal(rewriteLabels(labels('corp.example.co'), policy).rewritten, false);
});

test('bare suffix rewrites to bare target', () => {
  const r = rewriteLabels(labels('corp.example.com'), policy);
  assert.equal(r.rewritten, true);
  assert.equal(r.labels.map((l) => l.toString()).join('.'), 'new.example.net');
});

test('prefix label case is preserved', () => {
  const r = rewriteLabels(labels('MiXeD.corp.example.com'), policy);
  assert.equal(r.labels[0].toString(), 'MiXeD');
});

test('rewritePacket touches qname, owner, CNAME and SRV targets', () => {
  const parsed = parseReplayStream(SampleWriter.legalBasic());
  let total = 0;
  for (const p of parsed.packets) {
    const r = rewritePacket(p, policy);
    total += r.nameRewrites;
    const texts = [
      ...r.packet.questions.map((q) => q.name.map((l) => l.toString()).join('.')),
      ...r.packet.answers.map((a) => `${a.name.map((l) => l.toString()).join('.')}|${a.type}|${
        a.rdata.target ? a.rdata.target.map((l) => l.toString()).join('.') : ''
      }`)
    ].join(' ');
    assert.ok(!/corp\.example\.com/.test(texts), `unrewritten suffix in: ${texts}`);
  }
  assert.ok(total > 0);
});

test('rewritePacket never mutates the input packet', () => {
  const parsed = parseReplayStream(SampleWriter.legalBasic());
  const original = Buffer.from(parsed.packets[0].buffer);
  const before = JSON.stringify(parsed.packets[0].questions.map((q) => q.name.map((l) => l.toString())));
  rewritePacket(parsed.packets[0], policy);
  assert.equal(JSON.stringify(parsed.packets[0].questions.map((q) => q.name.map((l) => l.toString()))), before);
  assert.equal(parsed.packets[0].buffer.equals(original), true);
});

test('same source and target suffix is rejected', () => {
  assert.throws(() => buildPolicy({ source: 'a.b', target: 'A.B' }), (e) => e instanceof PolicyError && e.code === 'suffix-same');
});

test('invalid suffix text is rejected with field context', () => {
  assert.throws(() => parseSuffix('.corp.example.com', '源后缀'), (e) => e.code === 'suffix-invalid');
  assert.throws(() => parseSuffix('a..b', '源后缀'), (e) => e.code === 'suffix-invalid');
  assert.throws(() => parseSuffix('', '源后缀'), (e) => e.code === 'suffix-invalid');
  assert.throws(() => parseSuffix('a'.repeat(64), '源后缀'), (e) => e.code === 'suffix-label-too-long');
});

test('encoding is deterministic and compresses names', () => {
  const parsed = parseReplayStream(SampleWriter.legalBasic());
  for (const p of parsed.packets) {
    const r = rewritePacket(p, policy);
    const a = encodePacket(r.packet);
    const b = encodePacket(r.packet);
    assert.equal(a.equals(b), true);
    assert.ok(a.includes(0xc0), 'rewritten output should use 0xC0 compression');
    const reparsed = parsePacket(a, 0, 0);
    assert.equal(reparsed.questions.length, r.packet.questions.length);
    assert.equal(reparsed.answers.length, r.packet.answers.length);
  }
});
