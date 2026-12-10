import { encodePacket } from './encoder.js';
import { nameKey, nameText, TYPE_NAMES } from './wire.js';

function allRecords(packet) {
  return [...packet.answers, ...packet.authority, ...packet.additional];
}

function recordEntry(rec, packet, buffer, index) {
  return { record: rec, packet, buffer, packetIndex: index };
}

// Immutable published state. Replacing the active snapshot never mutates it,
// so in-flight downloads and queries keep seeing the version they started with.
export class Snapshot {
  constructor({ version, policy, packets, meta, createdAt }) {
    this.version = version;
    this.policy = policy;
    this.meta = meta || {};
    this.createdAt = createdAt || new Date().toISOString();
    this.buffers = [];
    this.byName = new Map();
    this.byQuestion = new Map();
    this.recordCount = 0;

    packets.forEach((packet, idx) => {
      const buffer = packet.compressedBuffer || encodePacket(packet);
      const entry = { packet, buffer, order: idx };
      this.buffers.push(entry);
      for (const q of packet.questions) {
        const key = nameKey(q.name);
        if (!this.byQuestion.has(key)) this.byQuestion.set(key, []);
        this.byQuestion.get(key).push({ ...entry, type: q.type });
      }
      for (const rec of allRecords(packet)) {
        this.recordCount += 1;
        const key = nameKey(rec.name);
        if (!this.byName.has(key)) this.byName.set(key, []);
        this.byName.get(key).push(recordEntry(rec, packet, buffer, idx));
      }
    });

    this.totalBytes = this.buffers.reduce((a, b) => a + b.buffer.length + 2, 0);
  }

  sampleRecords(limit = 25) {
    const out = [];
    outer: for (const entry of this.buffers) {
      for (const rec of allRecords(entry.packet)) {
        out.push(summary(rec, entry.packet.index));
        if (out.length >= limit) break outer;
      }
    }
    return out;
  }

  // Resolve a query against this snapshot only. Returns null for NXDOMAIN,
  // otherwise { rcode, answers, chain, packetIndexes }.
  resolve(nameLabels, qtype, qclass = 1) {
    if (qclass !== 1) return null;
    const answers = [];
    const chain = [];
    const packetIndexes = [];
    const visited = new Set();
    let current = nameLabels;
    let currentKey = nameKey(current);
    let foundAny = false;

    for (let hop = 0; hop < 32; hop++) {
      if (visited.has(currentKey)) break;
      visited.add(currentKey);
      const entries = this.byName.get(currentKey) || [];
      if (entries.length > 0) foundAny = true;

      // A record of the requested type at this name wins over a CNAME (a
      // CNAME owner legitimately has no other records, so this only triggers
      // for data the replay corpus actually contained).
      const typed = entries.filter((e) => e.record.type === qtype);
      if (typed.length > 0) {
        for (const e of typed) {
          answers.push(e.record);
          if (!packetIndexes.includes(e.packetIndex)) packetIndexes.push(e.packetIndex);
        }
        const qentries = this.byQuestion.get(currentKey) || [];
        for (const e of qentries) {
          if (!packetIndexes.includes(e.order)) packetIndexes.push(e.order);
        }
        return { rcode: 0, answers, chain, packetIndexes };
      }

      const cnames = entries.filter((e) => e.record.type === 5 && !visited.has(nameKey(e.record.rdata.target)));
      if (cnames.length > 0) {
        const e = cnames[0];
        answers.push(e.record);
        chain.push({ owner: current, target: e.record.rdata.target });
        if (!packetIndexes.includes(e.packetIndex)) packetIndexes.push(e.packetIndex);
        current = e.record.rdata.target;
        currentKey = nameKey(current);
        continue;
      }
      break;
    }

    if (answers.length > 0) {
      // CNAME chain exists but its tail has no record of the requested type:
      // NOERROR with the CNAMEs (a real resolver would also cache-miss here).
      return { rcode: 0, answers, chain, packetIndexes };
    }
    if (foundAny) {
      // Name exists but not with this type: NOERROR, empty answer.
      const qentries = this.byQuestion.get(currentKey) || [];
      const idx = qentries.map((e) => e.order);
      return { rcode: 0, answers: [], chain: [], packetIndexes: idx };
    }
    return null;
  }

  stats() {
    return {
      version: this.version,
      packetCount: this.buffers.length,
      recordCount: this.recordCount,
      nameCount: this.byName.size,
      bytes: this.totalBytes,
      policy: this.policy ? { source: this.policy.source, target: this.policy.target } : null,
      createdAt: this.createdAt,
      meta: this.meta
    };
  }
}

function summary(rec, packetIndex) {
  let value = '';
  if (rec.type === 1) value = rec.rdata.address;
  else if (rec.type === 28) value = rec.rdata.address;
  else if (rec.type === 5) value = nameText(rec.rdata.target);
  else if (rec.type === 33) value = `${rec.rdata.priority}/${rec.rdata.weight}/${rec.rdata.port} ${nameText(rec.rdata.target)}`;
  else if (rec.type === 16) value = rec.rdata.strings.map((s) => Buffer.from(s).toString()).join(' ');
  return {
    packetIndex,
    section: rec.section,
    name: nameText(rec.name),
    type: TYPE_NAMES[rec.type] || `TYPE${rec.type}`,
    typeCode: rec.type,
    ttl: rec.ttl,
    value
  };
}

export class PolicyRegistry {
  constructor() {
    this.active = null;
    this.version = 0;
    this.history = [];
    this.listeners = new Set();
  }

  publish(snapshot) {
    this.version += 1;
    snapshot.version = this.version;
    this.active = snapshot;
    this.history.push(snapshot);
    if (this.history.length > 8) this.history.shift();
    for (const fn of this.listeners) {
      try {
        fn(snapshot);
      } catch {
        /* listener failures must not affect publishing */
      }
    }
    return snapshot;
  }

  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  }
}
