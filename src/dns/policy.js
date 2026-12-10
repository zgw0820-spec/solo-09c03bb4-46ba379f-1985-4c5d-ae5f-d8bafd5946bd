import { asciiLower, nameWireLength, MAX_NAME_WIRE, MAX_PACKET_BYTES, encodeNameUncompressed } from './wire.js';

export class PolicyError extends Error {
  constructor(code, reason, detail = {}) {
    super(reason);
    this.name = 'PolicyError';
    this.code = code;
    this.reason = reason;
    this.detail = detail;
  }
}

// Parse a suffix expression from the UI/policy file. Accepts dotted names
// only (no wildcards); every label is validated like a DNS label would be.
export function parseSuffix(text, fieldName = 'suffix') {
  if (typeof text !== 'string') {
    throw new PolicyError('suffix-invalid', `${fieldName} 必须是字符串`, { field: fieldName });
  }
  const trimmed = text.trim();
  if (trimmed === '' || trimmed === '.') {
    throw new PolicyError('suffix-invalid', `${fieldName} 不能为空`, { field: fieldName });
  }
  if (trimmed.startsWith('.')) {
    throw new PolicyError('suffix-invalid', `${fieldName} "${trimmed}" 不能以点开头`, { field: fieldName, value: trimmed });
  }
  let labelsText = trimmed.endsWith('.') ? trimmed.slice(0, -1) : trimmed;
  if (labelsText === '') {
    throw new PolicyError('suffix-invalid', `${fieldName} 不能是根域`, { field: fieldName, value: trimmed });
  }
  // Support escaped dots? Keep it simple and explicit: no escapes, labels
  // split on '.', each label non-empty, <=63 bytes, ASCII printable.
  const labels = labelsText.split('.');
  for (const label of labels) {
    if (label.length === 0) {
      throw new PolicyError('suffix-invalid', `${fieldName} "${trimmed}" 含空标签（连续点或结尾点过多）`, { field: fieldName, value: trimmed });
    }
    if (label.length > 63) {
      throw new PolicyError('suffix-label-too-long', `${fieldName} "${trimmed}" 中标签 "${label}" 超过 63 字节`, {
        field: fieldName,
        value: trimmed,
        label
      });
    }
    for (let i = 0; i < label.length; i++) {
      if (label.charCodeAt(i) < 0x21 || label.charCodeAt(i) > 0x7e) {
        throw new PolicyError('suffix-invalid', `${fieldName} "${trimmed}" 中标签含非法字符`, { field: fieldName, value: trimmed, label });
      }
    }
  }
  if (nameWireLength(labels.map((l) => Buffer.from(l, 'ascii'))) > MAX_NAME_WIRE) {
    throw new PolicyError('suffix-too-long', `${fieldName} "${trimmed}" 展开后超过 ${MAX_NAME_WIRE} 字节`, { field: fieldName, value: trimmed });
  }
  return {
    text: labels.join('.'),
    labels,
    key: labels.map((l) => asciiLower(Buffer.from(l, 'ascii'))).join('\u0000'),
    length: labels.length
  };
}

// Build a policy from UI form values. Both suffixes are required; either the
// source or target may not equal each other (a rewrite to itself is a no-op
// and almost certainly a configuration error).
export function buildPolicy({ source, target, sourceSuffix, targetSuffix }) {
  const fromText = sourceSuffix !== undefined ? sourceSuffix : source;
  const toText = targetSuffix !== undefined ? targetSuffix : target;
  const from = parseSuffix(fromText, '源后缀');
  const to = parseSuffix(toText, '目标后缀');
  if (from.key === to.key) {
    throw new PolicyError('suffix-same', `源后缀与目标后缀相同（${from.text}），改写不会产生变化`, {
      source: from.text,
      target: to.text
    });
  }
  return {
    source: from.text,
    target: to.text,
    sourceLabels: from.labels,
    targetLabels: to.labels,
    sourceKey: from.key,
    targetKey: to.key
  };
}

export function policyToJSON(policy) {
  if (!policy) return null;
  return {
    source: policy.source,
    target: policy.target
  };
}

// Rewrite a decoded label array if its *whole trailing labels* match the
// source suffix, case-insensitively. Returns { labels, rewritten, before,
// after } without mutating the input.
export function rewriteLabels(labels, policy) {
  const n = labels.length;
  const m = policy.sourceLabels.length;
  const before = nameWireLength(labels);
  if (n < m) {
    return { labels, rewritten: false, before, after: before, reason: 'too-short' };
  }
  // Compare the trailing m labels byte-wise, ASCII case-insensitive.
  for (let i = 0; i < m; i++) {
    const actual = labels[n - m + i];
    const expected = policy.sourceLabels[i];
    if (actual.length !== expected.length) {
      return { labels, rewritten: false, before, after: before, reason: 'no-match' };
    }
    for (let j = 0; j < expected.length; j++) {
      let a = actual[j];
      if (a >= 0x41 && a <= 0x5a) a += 0x20;
      let e = expected.charCodeAt(j);
      if (e >= 0x41 && e <= 0x5a) e += 0x20;
      if (a !== e) {
        return { labels, rewritten: false, before, after: before, reason: 'no-match' };
      }
    }
  }
  const prefix = labels.slice(0, n - m);
  const newLabels = prefix.concat(policy.targetLabels.map((l) => Buffer.from(l, 'ascii')));
  const after = nameWireLength(newLabels);
  return { labels: newLabels, rewritten: true, before, after, reason: 'rewritten' };
}

// Rewrite every wire field that carries a domain object: QNAME, record name,
// CNAME target, SRV target. Must never mutate the input packet (old snapshots
// keep serving unchanged).
export function rewritePacket(packet, policy) {
  let nameRewrites = 0;
  const clonedQuestions = packet.questions.map((q) => {
    const r = rewriteLabels(q.name, policy);
    if (!r.rewritten) return { ...q };
    nameRewrites += 1;
    return { ...q, name: r.labels, rewritten: true, wireBefore: r.before, wireAfter: r.after };
  });

  const seenNames = new Set();
  const totalWire = { before: 0, after: 0 };

  function recordFingerprint(rec) {
    // Stable structural key for de-duplicating "same rewrite" diagnostics.
    return `${rec.section}:${nameKeyForDiag(rec.name)}:${rec.type}:${rec.ttl}:${rec.rdata.kind}`;
  }

  function nameKeyForDiag(labels) {
    return labels.map((l) => asciiLower(l)).join('.');
  }

  function rewriteRecord(rec) {
    const r = rewriteLabels(rec.name, policy);
    totalWire.before += r.before;
    totalWire.after += r.after;
    const out = { ...rec, name: r.labels, rewritten: r.rewritten };
    if (r.rewritten) nameRewrites += 1;
    let rdata = rec.rdata;
    if (rec.type === 5) {
      const tr = rewriteLabels(rec.rdata.target, policy);
      totalWire.before += tr.before;
      totalWire.after += tr.after;
      if (tr.rewritten) {
        nameRewrites += 1;
        rdata = { ...rdata, target: tr.labels, rewritten: true };
      }
    } else if (rec.type === 33) {
      const tr = rewriteLabels(rec.rdata.target, policy);
      totalWire.before += tr.before;
      totalWire.after += tr.after;
      if (tr.rewritten) {
        nameRewrites += 1;
        rdata = { ...rdata, target: tr.labels, rewritten: true };
      }
    } else if (rec.type === 6) {
      // SOA carries two domain objects in RDATA: MNAME and RNAME. Both must
      // follow the suffix change (RFC 2181-style, labels rewritten wholesale).
      const mr = rewriteLabels(rec.rdata.mname, policy);
      const rr = rewriteLabels(rec.rdata.rname, policy);
      totalWire.before += mr.before + rr.before;
      totalWire.after += mr.after + rr.after;
      const next = { ...rdata, mname: mr.labels, rname: rr.labels };
      if (mr.rewritten || rr.rewritten) {
        nameRewrites += (mr.rewritten ? 1 : 0) + (rr.rewritten ? 1 : 0);
        next.rewritten = true;
      }
      rdata = next;
    }
    const fp = recordFingerprint(rec);
    if (r.rewritten && !seenNames.has(fp)) seenNames.add(fp);
    return { ...out, rdata };
  }

  const answers = packet.answers.map(rewriteRecord);
  const authority = packet.authority.map(rewriteRecord);
  const additional = packet.additional.map(rewriteRecord);

  return {
    packet: {
      ...packet,
      id: packet.id,
      questions: clonedQuestions,
      answers,
      authority,
      additional,
      rewritten: nameRewrites > 0,
      rewriteCount: nameRewrites,
      wireBefore: totalWire.before,
      wireAfter: totalWire.after
    },
    nameRewrites,
    wireBefore: totalWire.before,
    wireAfter: totalWire.after
  };
}

// Validate the *rewritten* result before going live: any single domain object
// must stay <=255 wire bytes, and every encoded packet must stay <=65535.
// (Actual size checks happen during encoding.)
export function assertRewrittenLimits(rewrittenPackets, policy) {
  for (const rp of rewrittenPackets) {
    const p = rp.packet;
    for (const q of p.questions) {
      if (nameWireLength(q.name) > MAX_NAME_WIRE) {
        throw new PolicyError(
          'name-too-long',
          `改写后问题名 ${q.name.map((l) => l.toString('ascii')).join('.')} 线长 ${nameWireLength(q.name)} 超过 ${MAX_NAME_WIRE} 字节`,
          { packetIndex: p.index, field: 'QNAME', wireLength: nameWireLength(q.name) }
        );
      }
    }
    for (const sec of [p.answers, p.authority, p.additional]) {
      for (const rec of sec) {
        const n = nameWireLength(rec.name);
        if (n > MAX_NAME_WIRE) {
          throw new PolicyError('name-too-long', `改写后记录名线长 ${n} 超过 ${MAX_NAME_WIRE} 字节`, {
            packetIndex: p.index,
            field: 'RECORD_NAME',
            wireLength: n
          });
        }
        if (rec.type === 5 && nameWireLength(rec.rdata.target) > MAX_NAME_WIRE) {
          throw new PolicyError('name-too-long', `改写后 CNAME 目标线长超过 ${MAX_NAME_WIRE} 字节`, {
            packetIndex: p.index,
            field: 'CNAME_TARGET'
          });
        }
        if (rec.type === 33 && nameWireLength(rec.rdata.target) > MAX_NAME_WIRE) {
          throw new PolicyError('name-too-long', `改写后 SRV 目标线长超过 ${MAX_NAME_WIRE} 字节`, {
            packetIndex: p.index,
            field: 'SRV_TARGET'
          });
        }
        if (rec.type === 6) {
          if (nameWireLength(rec.rdata.mname) > MAX_NAME_WIRE) {
            throw new PolicyError('name-too-long', `改写后 SOA MNAME 线长超过 ${MAX_NAME_WIRE} 字节`, {
              packetIndex: p.index,
              field: 'SOA_MNAME'
            });
          }
          if (nameWireLength(rec.rdata.rname) > MAX_NAME_WIRE) {
            throw new PolicyError('name-too-long', `改写后 SOA RNAME 线长超过 ${MAX_NAME_WIRE} 字节`, {
              packetIndex: p.index,
              field: 'SOA_RNAME'
            });
          }
        }
      }
    }
  }
}

export function assertPacketSize(buffer, packetIndex) {
  if (buffer.length > MAX_PACKET_BYTES) {
    throw new PolicyError('packet-too-large', `改写后第 ${packetIndex} 个包长度 ${buffer.length} 超过 ${MAX_PACKET_BYTES} 字节，拒绝上线`, {
      packetIndex,
      length: buffer.length
    });
  }
}

export function suffixMatches(labels, policy) {
  return rewriteLabels(labels, policy).rewritten;
}
