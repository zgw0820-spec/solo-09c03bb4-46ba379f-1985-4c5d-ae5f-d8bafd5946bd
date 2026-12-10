// Hand-assembled wire bytes for the sample corpus. Bytes are built explicitly
// (rather than via the encoder) so malformed structures survive exactly as
// intended.
import { encodeQuery } from './encoder.js';
import { encodeNameUncompressed } from './wire.js';

const T_A = 1, T_CNAME = 5, T_TXT = 16, T_AAAA = 28, T_SRV = 33, T_MX = 15;
const C_IN = 1, C_CH = 3;

function label(s) {
  const b = Buffer.from(s, 'ascii');
  const out = Buffer.alloc(1 + b.length);
  out[0] = b.length;
  b.copy(out, 1);
  return out;
}

function n(name) {
  if (name === '' || name === null) return Buffer.from([0]);
  return Buffer.concat([...name.split('.').map(label), Buffer.from([0])]);
}

function nameFromLabels(list) {
  return Buffer.concat([...list.map(label), Buffer.from([0])]);
}

function hdr({ id = 0x4242, flags = 0x8180, qd = 1, an = 0, ns = 0, ar = 0 }) {
  const b = Buffer.alloc(12);
  b.writeUInt16BE(id, 0);
  b.writeUInt16BE(flags, 2);
  b.writeUInt16BE(qd, 4);
  b.writeUInt16BE(an, 6);
  b.writeUInt16BE(ns, 8);
  b.writeUInt16BE(ar, 10);
  return b;
}

function question(nameBuf, type = T_A, qclass = C_IN) {
  const t = Buffer.alloc(4);
  t.writeUInt16BE(type, 0);
  t.writeUInt16BE(qclass, 2);
  return Buffer.concat([nameBuf, t]);
}

function rr(nameBuf, type, cls, ttl, rdata) {
  const head = Buffer.alloc(10);
  head.writeUInt16BE(type, 0);
  head.writeUInt16BE(cls, 2);
  head.writeUInt32BE(ttl >>> 0, 4);
  head.writeUInt16BE(rdata.length, 8);
  return Buffer.concat([nameBuf, head, rdata]);
}

function ptr(offset) {
  const b = Buffer.alloc(2);
  b[0] = 0xc0 | ((offset >> 8) & 0x3f);
  b[1] = offset & 0xff;
  return b;
}

function stream(packets) {
  const parts = [];
  for (const p of packets) {
    const len = Buffer.alloc(2);
    len.writeUInt16BE(p.length, 0);
    parts.push(len, p);
  }
  return Buffer.concat(parts);
}

function txt(...strings) {
  const parts = [];
  for (const s of strings) {
    const b = Buffer.from(s, 'ascii');
    parts.push(Buffer.from([b.length]), b);
  }
  return Buffer.concat(parts);
}

// Builds where QNAME is at a known offset so we can hand-write pointers.
const QNAME_OFFSET = 12;

export class SampleWriter {
  static legalBasic() {
    const packets = [];

    // #1 www.corp.example.com A -> A record + CNAME, both owners compressed.
    const qname1 = n('www.corp.example.com');
    packets.push(Buffer.concat([
      hdr({ id: 0x1001, an: 2 }),
      question(qname1, T_A),
      rr(ptr(QNAME_OFFSET), T_A, C_IN, 300, Buffer.from([10, 20, 0, 5])),
      rr(ptr(QNAME_OFFSET), T_CNAME, C_IN, 300, n('alias.corp.example.com'))
    ]));

    // #2 api.corp.example.com with AAAA + SRV + TXT.
    const qname2 = n('api.corp.example.com');
    const aaaa = Buffer.from('20010db8000000000000000000000009', 'hex');
    packets.push(Buffer.concat([
      hdr({ id: 0x1002, an: 3 }),
      question(qname2, T_AAAA),
      rr(ptr(QNAME_OFFSET), T_AAAA, C_IN, 600, aaaa),
      rr(ptr(QNAME_OFFSET), T_SRV, C_IN, 600, Buffer.concat([
        Buffer.from([0x00, 0x01, 0x00, 0x02, 0x1f, 0x90]),
        n('backend.corp.example.com')
      ])),
      rr(ptr(QNAME_OFFSET), T_TXT, C_IN, 600, txt('owner=ops', 'region=cn-north'))
    ]));

    // #3 mail.corp.example.com: CNAME rdata reuses the "corp.example.com"
    // suffix of QNAME via a pointer into the question section.
    const qname3 = n('mail.corp.example.com');
    const suffixOffset = QNAME_OFFSET + 5; // at "corp"
    const rdata3 = Buffer.concat([label('smtp'), ptr(suffixOffset)]);
    packets.push(Buffer.concat([
      hdr({ id: 0x1003, an: 2 }),
      qname3,
      Buffer.from([0x00, 0x01, 0x00, 0x01]),
      rr(ptr(QNAME_OFFSET), T_CNAME, C_IN, 300, rdata3),
      rr(ptr(QNAME_OFFSET), T_A, C_IN, 300, Buffer.from([10, 20, 0, 6]))
    ]));

    return stream(packets);
  }

  static legalCaseMix() {
    const packets = [];
    // QNAME uses CORP.Example.COM (mixed case).
    const q4 = n('WWW.CORP.Example.COM');
    const p1 = Buffer.concat([
      hdr({ id: 0x2001, an: 1 }),
      question(q4, T_A),
      rr(ptr(QNAME_OFFSET), T_A, C_IN, 300, Buffer.from([10, 30, 0, 7]))
    ]);
    packets.push(p1);

    // Record name uses lowercase while question uses upper case; CNAME target
    // mixes case yet another way.
    const q5 = n('svc.corp.example.com');
    const p2 = Buffer.concat([
      hdr({ id: 0x2002, an: 2 }),
      question(q5, T_CNAME),
      rr(n('SVC.Corp.Example.Com'), T_CNAME, C_IN, 300, n('edge.CORP.EXAMPLE.COM')),
      rr(n('EDGE.corp.example.com'), T_AAAA, C_IN, 300, Buffer.from('20010db8000000000000000000000009', 'hex'))
    ]);
    packets.push(p2);
    return stream(packets);
  }

  static badTruncated() {
    // Frame 1 declares 40 bytes but only 20 follow (end of stream).
    const good = Buffer.concat([
      hdr({ id: 0x3001 }),
      question(n('ok.corp.example.com'), T_A)
    ]);
    const parts = [];
    const len = Buffer.alloc(2);
    len.writeUInt16BE(40, 0);
    parts.push(len, good.subarray(0, 20));
    return Buffer.concat(parts);
  }

  static badCount() {
    const packets = [];
    // #1 ANCOUNT=2 but the packet ends after a single record.
    const q1 = n('count.corp.example.com');
    packets.push(Buffer.concat([
      hdr({ id: 0x3101, an: 2 }),
      question(q1, T_A),
      rr(ptr(QNAME_OFFSET), T_A, C_IN, 300, Buffer.from([10, 40, 0, 8]))
    ]));
    // #2 ANCOUNT=1 but two records are present (trailing bytes).
    const q2 = n('extra.corp.example.com');
    packets.push(Buffer.concat([
      hdr({ id: 0x3102, an: 1 }),
      question(q2, T_A),
      rr(ptr(QNAME_OFFSET), T_A, C_IN, 300, Buffer.from([10, 40, 0, 9])),
      rr(ptr(QNAME_OFFSET), T_A, C_IN, 300, Buffer.from([10, 40, 0, 10]))
    ]));
    return stream(packets);
  }

  static badClassType() {
    const packets = [];
    // QCLASS = CH(3)
    const p1 = Buffer.concat([
      hdr({ id: 0x3201, qd: 1 }),
      question(n('cls.corp.example.com'), T_A, C_CH)
    ]);
    packets.push(p1);
    // MX record among answers (type 15 not allowed)
    const p2 = Buffer.concat([
      hdr({ id: 0x3202, an: 1 }),
      question(n('mx.corp.example.com'), T_A),
      rr(n('mx.corp.example.com'), T_MX, C_IN, 300, Buffer.concat([Buffer.from([0, 10]), n('mail.other.example')]))
    ]);
    packets.push(p2);
    return stream(packets);
  }

  static badLabel() {
    const packets = [];
    // reserved bits: label length byte 0x40 (top bits 01).
    const p1 = Buffer.concat([
      hdr({ id: 0x3301 }),
      Buffer.from([0x40]), Buffer.alloc(4, 0x61), Buffer.from([0]),
      Buffer.from([0x00, 0x01, 0x00, 0x01])
    ]);
    packets.push(p1);

    // 70-byte label followed by rest of a name.
    const p2 = Buffer.concat([
      hdr({ id: 0x3302 }),
      Buffer.from([70]), Buffer.alloc(70, 0x62), n('example.com'),
      Buffer.from([0x00, 0x01, 0x00, 0x01])
    ]);
    packets.push(p2);
    return stream(packets);
  }

  static badPointerOob() {
    const packets = [];
    // pointer to 0x3fff (well past end of this packet)
    const p1 = Buffer.concat([
      hdr({ id: 0x3401 }),
      ptr(0x3fff),
      Buffer.from([0x00, 0x01, 0x00, 0x01])
    ]);
    packets.push(p1);

    // forward pointer: QNAME pointer at offset 12 targets offset 20 (> 12).
    const p2 = Buffer.concat([
      hdr({ id: 0x3402 }),
      ptr(20),
      Buffer.from([0x00, 0x01, 0x00, 0x01]),
      Buffer.from([0x00]), // filler so offset 20 is inside packet
      n('tail.example')
    ]);
    packets.push(p2);
    return stream(packets);
  }

  static badPointerLoop() {
    // Two pointers referencing each other: at 12 -> 14, at 14 -> 12.
    const p = Buffer.concat([
      hdr({ id: 0x3501 }),
      ptr(14),
      ptr(12),
      Buffer.from([0x00, 0x01, 0x00, 0x01])
    ]);
    return stream([p]);
  }

  static badNameLong() {
    const labels = [];
    for (let i = 0; i < 5; i++) labels.push('a'.repeat(63));
    labels.push('corp.example.com'.split('.'));
    const flat = [];
    for (let i = 0; i < 5; i++) flat.push('a'.repeat(63));
    for (const l of ['corp', 'example', 'com']) flat.push(l);
    const longName = nameFromLabels(flat); // 5*(64)+4+4+8 = 336 wire bytes
    const p = Buffer.concat([
      hdr({ id: 0x3601 }),
      longName,
      Buffer.from([0x00, 0x01, 0x00, 0x01])
    ]);
    return stream([p]);
  }

  static badRdlength() {
    const packets = [];
    // A record with RDLENGTH=3
    const q1 = n('rd1.corp.example.com');
    const p1 = Buffer.concat([
      hdr({ id: 0x3701, an: 1 }),
      question(q1, T_A),
      rr(ptr(QNAME_OFFSET), T_A, C_IN, 300, Buffer.from([1, 2, 3]))
    ]);
    packets.push(p1);

    // CNAME RDLENGTH two bytes longer than the name.
    const q2 = n('rd2.corp.example.com');
    const target = n('target.corp.example.com');
    const p2 = Buffer.concat([
      hdr({ id: 0x3702, an: 1 }),
      question(q2, T_CNAME),
      rr(ptr(QNAME_OFFSET), T_CNAME, C_IN, 300, Buffer.concat([target, Buffer.from([0, 0])]))
    ]);
    packets.push(p2);

    // TXT string declares 10 bytes but RDLENGTH only leaves 4.
    const q3 = n('rd3.corp.example.com');
    const badTxt = Buffer.from([10, 0x61, 0x62, 0x63, 0x64]);
    const p3 = Buffer.concat([
      hdr({ id: 0x3703, an: 1 }),
      question(q3, T_TXT),
      rr(ptr(QNAME_OFFSET), T_TXT, C_IN, 300, badTxt)
    ]);
    packets.push(p3);
    return stream(packets);
  }
}
