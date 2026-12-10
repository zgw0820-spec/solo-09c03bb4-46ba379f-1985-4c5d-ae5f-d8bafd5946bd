import test from 'node:test';
import assert from 'node:assert/strict';
import { SampleWriter } from '../src/dns/sampleWriter.js';
import { parseReplayStream, parsePacket } from '../src/dns/parser.js';
import { encodePacket, encodeQuery } from '../src/dns/encoder.js';
import { buildPolicy, rewritePacket } from '../src/dns/policy.js';

const labels = (name) => name.split('.').map((l) => Buffer.from(l));

test('SOA record parses with MNAME, RNAME and five numeric fields', () => {
  const parsed = parseReplayStream(SampleWriter.legalSoaBaseline());
  assert.equal(parsed.errors.length, 0, parsed.errors.map((e) => e.reason).join('; '));
  const soa = parsed.packets[0].answers.find((r) => r.type === 6);
  assert.ok(soa);
  assert.equal(soa.rdata.kind, 'SOA');
  assert.equal(soa.rdata.mname.map((l) => l.toString()).join('.'), 'ns1.corp.example.com');
  assert.equal(soa.rdata.rname.map((l) => l.toString()).join('.'), 'hostmaster.corp.example.com');
  assert.equal(soa.rdata.serial >>> 0, 2024010101);
  assert.equal(soa.rdata.refresh, 7200);
  assert.equal(soa.rdata.minimum >>> 0, 3600);
  // offsets are captured for located error reporting
  assert.ok(soa.nameOffset >= 0);
  assert.ok(soa.rdataOffset >= 0);
});

test('IXFR/AXFR are accepted as question QTYPEs but rejected as record types', () => {
  const axfr = parseReplayStream(SampleWriter.legalAxfrFrames());
  assert.equal(axfr.errors.length, 0);
  assert.equal(axfr.packets[0].questions[0].type, 252);
  const ixfr = parseReplayStream(SampleWriter.legalIxfrFrames());
  assert.equal(ixfr.errors.length, 0);
  assert.equal(ixfr.packets[0].questions[0].type, 251);

  // A record claiming TYPE=AXFR must be rejected inside a record section.
  // Hand-assemble the wire bytes (the encoder rightly refuses rtype 252).
  const qname = Buffer.concat([Buffer.from([1]), Buffer.from('z'), Buffer.from([4]), Buffer.from('test'), Buffer.from([0])]);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(1, 0);
  header.writeUInt16BE(0x8180, 2);
  header.writeUInt16BE(1, 4); // QD
  header.writeUInt16BE(1, 6); // AN
  const question = Buffer.concat([qname, Buffer.from([0, 252, 0, 1])]);
  // owner pointer to qname at offset 12, then TYPE=252 CLASS=1 TTL=0 RDLENGTH=4
  const rrHead = Buffer.from([0xc0, 0x0c, 0x00, 0xfc, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04]);
  const bad = Buffer.concat([header, question, rrHead, Buffer.from([1, 2, 3, 4])]);
  assert.throws(() => parsePacket(bad, 0, 0), (e) => e.code === 'type-other');
});

test('SOA re-encodes deterministically and survives a parse round-trip', () => {
  const parsed = parseReplayStream(SampleWriter.legalSoaBaseline());
  const policy = buildPolicy({ source: 'corp.example.com', target: 'new.example.net' });
  for (const p of parsed.packets) {
    const r = rewritePacket(p, policy);
    const a = encodePacket(r.packet);
    const b = encodePacket(r.packet);
    assert.ok(a.equals(b));
    const back = parsePacket(a, 0, 0);
    const soa = back.answers.find((x) => x.type === 6);
    assert.equal(soa.rdata.serial, 2024010101);
    assert.equal(soa.rdata.mname.map((l) => l.toString()).join('.'), 'ns1.new.example.net');
    assert.equal(soa.rdata.rname.map((l) => l.toString()).join('.'), 'hostmaster.new.example.net');
  }
});

test('SOA suffix rewrite changes MNAME and RNAME alongside the owner name', () => {
  const parsed = parseReplayStream(SampleWriter.legalSoaBaseline());
  const policy = buildPolicy({ source: 'corp.example.com', target: 'new.example.net' });
  const r = rewritePacket(parsed.packets[0], policy);
  const soa = r.packet.answers.find((x) => x.type === 6);
  assert.equal(soa.name.map((l) => l.toString()).join('.'), 'new.example.net');
  assert.ok(soa.rdata.rewritten);
  assert.equal(soa.rdata.mname.map((l) => l.toString()).join('.'), 'ns1.new.example.net');
  assert.equal(soa.rdata.rname.map((l) => l.toString()).join('.'), 'hostmaster.new.example.net');
});

test('truncated SOA rdata is reported at a located offset', () => {
  const parsed = parseReplayStream(SampleWriter.badSoaRdlength());
  assert.equal(parsed.errors[0].code, 'rdlength-mismatch');
  assert.ok(parsed.errors[0].packetIndex >= 1);
  assert.ok(parsed.errors[0].offset >= 0);
});

test('SOA query question encodes with the right qtype and class IN', () => {
  const q = encodeQuery({ id: 0x3333, name: labels('apex.new.example.net'), type: 6 });
  const parsed = parsePacket(q, 0, 0);
  assert.equal(parsed.questions[0].type, 6);
  assert.equal(parsed.questions[0].class, 1);
});
