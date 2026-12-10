import test from 'node:test';
import assert from 'node:assert/strict';
import { LiveStore } from '../src/server/liveStore.js';
import { compileStream } from '../src/dns/pipeline.js';
import { SAMPLES } from '../src/dns/samples.js';
import { parseReplayStream } from '../src/dns/parser.js';
import { Zone, ZoneError, isNameInZone, recordKey } from '../src/dns/zone.js';
import { serialGt, serialEq, serialNext, serialForwardDelta } from '../src/dns/serial.js';

const form = { source: 'corp.example.com', target: 'new.example.net' };
const labels = (name) => name.split('.').map((l) => Buffer.from(l));

function baselineStore() {
  const store = new LiveStore();
  const out = store.publish({ sampleId: 'legal-soa-baseline', ...form });
  assert.equal(out.ok, true);
  return store;
}

test('RFC 1982 serial comparisons treat the half-space boundary correctly', () => {
  assert.equal(serialGt(2, 1), true);
  assert.equal(serialGt(1, 2), false);
  assert.equal(serialGt(5, 5), false);
  assert.equal(serialEq(5, 5), true);
  // wrap: 0 is greater than 2^32-1 by one forward step
  assert.equal(serialGt(0, 0xffffffff), true);
  assert.equal(serialGt(0xffffffff, 0), false);
  // exactly half a serial-space apart is undefined -> not greater
  assert.equal(serialGt(0x80000000, 0), false);
  assert.equal(serialNext(0xffffffff), 0);
  assert.equal(serialForwardDelta(10, 8), 2);
  assert.equal(serialForwardDelta(8, 10), null);
});

test('zone membership is whole-label and case-insensitive', () => {
  const apex = labels('new.example.net');
  assert.equal(isNameInZone(labels('www.new.example.net'), apex), true);
  assert.equal(isNameInZone(labels('NEW.Example.NET'), apex), true);
  assert.equal(isNameInZone(labels('new.example.net'), apex), true);
  assert.equal(isNameInZone(labels('notnew.example.net'), apex), false);
  assert.equal(isNameInZone(labels('example.net'), apex), false);
  assert.equal(isNameInZone(labels('new.example.net.evil.com'), apex), false);
});

test('single-SOA baseline materialises a zone with apex SOA', () => {
  const store = baselineStore();
  const snap = store.active();
  assert.equal(snap.mode, 'soa-baseline');
  assert.ok(snap.zone);
  assert.equal(snap.zone.soa.rdata.serial >>> 0, 2024010101);
  assert.deepEqual(snap.zone.apexLabels.map((l) => l.toString()), ['new', 'example', 'net']);
  // SOA MNAME/RNAME were rewritten to the target suffix
  assert.equal(snap.zone.soa.rdata.mname.map((l) => l.toString()).join('.'), 'ns1.new.example.net');
  assert.equal(snap.zone.soa.rdata.rname.map((l) => l.toString()).join('.'), 'hostmaster.new.example.net');
});

test('AXFR sample publishes and keeps identical opening/closing SOA', () => {
  const store = new LiveStore();
  const out = store.publish({ sampleId: 'legal-axfr', ...form });
  assert.equal(out.ok, true, JSON.stringify(out.errors));
  assert.equal(out.mode, 'axfr');
  assert.equal(out.stats.serial, 2024010101);
  assert.equal(out.stats.recordCount, 4); // SOA + www + api + srv (closing SOA not duplicated)
});

test('multi-frame IXFR merges across frames and advances the serial', () => {
  const store = baselineStore();
  const out = store.publish({ sampleId: 'legal-ixfr', ...form });
  assert.equal(out.ok, true, JSON.stringify(out.errors));
  assert.equal(out.mode, 'ixfr');
  assert.equal(out.stats.serial, 2024010103);
  assert.equal(out.stats.meta.ixfrBlocks, 2);
  assert.deepEqual(out.stats.meta.serials, [2024010101, 2024010102, 2024010103]);
});

test('merged zone: deleted names return NXDOMAIN, surviving other-type names return empty answer', () => {
  const store = baselineStore();
  store.publish({ sampleId: 'legal-ixfr', ...form });
  const snap = store.active();
  // txt.new.example.net was removed entirely
  assert.equal(snap.resolve(labels('txt.new.example.net'), 16), null);
  assert.equal(snap.resolve(labels('txt.new.example.net'), 1), null);
  // www still exists; asking AAAA (only A present) gives NOERROR with no answers
  const nodata = snap.resolve(labels('www.new.example.net'), 28);
  assert.ok(nodata);
  assert.equal(nodata.rcode, 0);
  assert.equal(nodata.answers.length, 0);
  // the replaced A record carries the new address
  const a = snap.resolve(labels('www.new.example.net'), 1);
  assert.equal(a.answers[0].rdata.address, '10.20.1.50');
  // the added AAAA record is present
  const aaaa = snap.resolve(labels('v6.api.new.example.net'), 28);
  assert.equal(aaaa.answers[0].rdata.address, '2001:db8::1a');
});

test('deletes ignore TTL and owner-name case', () => {
  const store = baselineStore();
  // legal-ixfr deletes www A with TTL 999 (baseline TTL 300) and uppercase WWW
  const out = store.publish({ sampleId: 'legal-ixfr', ...form });
  assert.equal(out.ok, true);
});

test('every malformed semantic sample is rejected with packet number and offset, snapshot unchanged', () => {
  const expected = {
    'bad-ixfr-serial-mismatch': 'ixfr-serial-mismatch',
    'bad-ixfr-delete-missing': 'zone-delete-missing',
    'bad-ixfr-out-of-zone': 'zone-out-of-zone',
    'bad-ixfr-serial-not-incremented': 'ixfr-serial-not-incremented',
    'bad-ixfr-duplicate': 'zone-duplicate-record',
    'bad-ixfr-cname-conflict': 'zone-cname-conflict',
    'bad-axfr-soa-mismatch': 'ixfr-structure'
  };
  for (const [id, code] of Object.entries(expected)) {
    const store = baselineStore();
    const before = store.active().version;
    const out = store.publish({ sampleId: id, ...form });
    assert.equal(out.ok, false, `${id} should be rejected`);
    assert.equal(out.errors[0].code, code, `${id} code`);
    assert.ok(out.errors[0].packetIndex >= 1, `${id} packetIndex`);
    assert.ok(out.errors[0].offset >= 0, `${id} offset`);
    assert.ok(out.errors[0].reason.length > 0, `${id} reason`);
    assert.equal(store.active().version, before, `${id} must not advance the snapshot`);
    assert.equal(store.active().zone.soa.rdata.serial >>> 0, 2024010101);
  }
});

test('wire-level SOA truncation is a parse error with located offset', () => {
  const sample = SAMPLES.find((s) => s.id === 'bad-soa-rdlength');
  const parsed = parseReplayStream(sample.build());
  assert.equal(parsed.errors.length > 0, true);
  assert.equal(parsed.errors[0].code, 'rdlength-mismatch');
  assert.ok(parsed.errors[0].offset >= 0);
});

test('IXFR without a published baseline is rejected and stays serving', () => {
  const store = new LiveStore();
  const out = store.publish({ sampleId: 'legal-ixfr', ...form });
  assert.equal(out.ok, false);
  assert.equal(out.errors[0].code, 'ixfr-no-baseline');
  assert.equal(store.active(), null);
});

test('rejected IXFR leaves the previous zone fully queryable (all-or-nothing)', () => {
  const store = baselineStore();
  const out = store.publish({ sampleId: 'bad-ixfr-cname-conflict', ...form });
  assert.equal(out.ok, false);
  const snap = store.active();
  const hit = snap.resolve(labels('www.new.example.net'), 1);
  assert.equal(hit.answers[0].rdata.address, '10.20.0.5');
  // txt record that a later block would delete is still present
  assert.ok(snap.resolve(labels('txt.new.example.net'), 16));
});

test('Zone rejects duplicate and CNAME-conflict adds directly', () => {
  const zone = new Zone(labels('z.test'));
  const soa = { name: labels('z.test'), type: 6, class: 1, ttl: 60, rdata: { kind: 'SOA', mname: labels('z.test'), rname: labels('z.test'), serial: 1, refresh: 2, retry: 3, expire: 4, minimum: 5 } };
  zone.replaceSoa(soa, { packetIndex: 1, offset: 0 });
  const aRec = { name: labels('host.z.test'), type: 1, class: 1, ttl: 60, rdata: { kind: 'A', bytes: Buffer.from([1, 2, 3, 4]) } };
  zone.addRecord(aRec, { packetIndex: 1, offset: 12 });
  assert.throws(() => zone.addRecord({ ...aRec, ttl: 999 }, { packetIndex: 1, offset: 13 }), (e) => e instanceof ZoneError && e.code === 'zone-duplicate-record');
  assert.throws(
    () => zone.addRecord({ name: labels('host.z.test'), type: 5, class: 1, ttl: 60, rdata: { kind: 'CNAME', target: labels('other.z.test') } }, { packetIndex: 1, offset: 14 }),
    (e) => e instanceof ZoneError && e.code === 'zone-cname-conflict'
  );
  // out-of-zone
  assert.throws(
    () => zone.addRecord({ name: labels('host.other.example'), type: 1, class: 1, ttl: 60, rdata: { kind: 'A', bytes: Buffer.from([1, 1, 1, 1]) } }, { packetIndex: 1, offset: 15 }),
    (e) => e.code === 'zone-out-of-zone'
  );
});

test('record identity ignores TTL but distinguishes rdata', () => {
  const r1 = { name: labels('h.z.test'), type: 1, class: 1, ttl: 60, rdata: { kind: 'A', bytes: Buffer.from([1, 2, 3, 4]) } };
  const r2 = { ...r1, ttl: 999 };
  assert.equal(recordKey(r1), recordKey(r2));
  const r3 = { ...r1, rdata: { kind: 'A', bytes: Buffer.from([4, 3, 2, 1]) } };
  assert.notEqual(recordKey(r1), recordKey(r3));
});

test('analyze surfaces zone-stage validation without publishing', () => {
  const store = baselineStore();
  const out = store.analyze({ sampleId: 'bad-ixfr-delete-missing', ...form });
  assert.equal(out.ok, false);
  assert.ok(out.errors.some((e) => e.code === 'zone-delete-missing'));
  assert.equal(store.active().zone.soa.rdata.serial >>> 0, 2024010101);
});

test('compileStream classifies transfer modes', () => {
  const legacy = compileStream(SAMPLES.find((s) => s.id === 'legal-basic').build(), form);
  assert.equal(legacy.mode, 'legacy');
  const base = compileStream(SAMPLES.find((s) => s.id === 'legal-soa-baseline').build(), form);
  assert.equal(base.mode, 'soa-baseline');
  const axfr = compileStream(SAMPLES.find((s) => s.id === 'legal-axfr').build(), form);
  assert.equal(axfr.mode, 'axfr');
  const ixfr = compileStream(SAMPLES.find((s) => s.id === 'legal-ixfr').build(), form);
  assert.equal(ixfr.mode, 'ixfr');
  assert.equal(ixfr.snapshot, undefined);
});
