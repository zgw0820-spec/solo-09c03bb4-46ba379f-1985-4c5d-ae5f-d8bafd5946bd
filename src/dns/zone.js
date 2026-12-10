// Zone data model and the RFC 1995 IXFR merge engine.
//
// A replay stream that carries SOA records describes an authoritative zone:
//   * a single-SOA baseline or an AXFR-style frame set materialises a whole
//     zone,
//   * an IXFR frame set is a sequence of SOA-delimited change blocks applied
//     on top of an already published zone.
// Every validation failure is a ZoneError carrying packet number, in-packet
// offset and a human reason; applying a transfer is all-or-nothing.

import { nameKey, nameText, TYPE_SOA, TYPE_CNAME } from './wire.js';
import { serialGt, serialEq } from './serial.js';

// Hard ceilings so a hostile transfer cannot exhaust the process. They are
// generous on purpose: real drill corpora are tiny, but the bounds must exist.
export const MAX_ZONE_RECORDS = 100_000;
export const MAX_TRANSFER_RECORDS = 200_000;
export const MAX_IXFR_FRAMES = 4096;
export const MAX_IXFR_BLOCKS = 1024;

export class ZoneError extends Error {
  constructor(code, packetIndex, offset, reason, detail = {}) {
    super(reason);
    this.name = 'ZoneError';
    this.code = code;
    this.packetIndex = packetIndex;
    this.offset = Math.max(0, offset | 0);
    this.reason = reason;
    this.detail = detail;
  }
}

// --- identity keys -----------------------------------------------------------

// Deterministic structural key of an RDATA set. TTL is deliberately absent:
// RFC 1995 deletions match name+type+RDATA regardless of TTL.
export function rdataKey(rec) {
  const r = rec.rdata;
  switch (rec.type) {
    case 1:
    case 28:
      return `addr:${r.bytes.toString('hex')}`;
    case 5:
      return `cname:${nameKey(r.target)}`;
    case 33:
      return `srv:${r.priority}/${r.weight}/${r.port}/${nameKey(r.target)}`;
    case 16:
      return `txt:${r.strings.map((s) => `${s.length}:${s.toString('hex')}`).join('|')}`;
    case 6:
      return [
        `soa:${nameKey(r.mname)}`,
        nameKey(r.rname),
        r.serial >>> 0,
        r.refresh >>> 0,
        r.retry >>> 0,
        r.expire >>> 0,
        r.minimum >>> 0
      ].join('/');
    default:
      return `type${rec.type}`;
  }
}

export function recordKey(rec) {
  return `${rec.type}|${rdataKey(rec)}`;
}

// Whole-label, case-insensitive zone membership: apex itself and any name
// below it ("a.example.net" is in "example.net"; "notexample.net" is not).
export function isNameInZone(labels, apexLabels) {
  const n = labels.length;
  const m = apexLabels.length;
  if (n < m) return false;
  const tail = labels.slice(n - m);
  return nameKey(tail) === nameKey(apexLabels);
}

function ctxOf(rec, packet) {
  return { packetIndex: packet.index, offset: rec.nameOffset ?? 0, packet };
}

// --- zone container ----------------------------------------------------------

export class Zone {
  constructor(apexLabels) {
    this.apexLabels = apexLabels.map((l) => Buffer.from(l));
    // nameKey -> Map(recordKey -> record)
    this.byName = new Map();
    this.soa = null;
    this.recordCount = 0;
  }

  apexKey() {
    return nameKey(this.apexLabels);
  }

  clone() {
    const z = new Zone(this.apexLabels);
    // Deep-copy both levels: mergeIxfr mutates inner record Maps (delete on
    // remove, set on add), and a shallow copy would corrupt the published
    // snapshot the work zone was cloned from.
    for (const [k, m] of this.byName) z.byName.set(k, new Map(m));
    z.soa = this.soa;
    z.recordCount = this.recordCount;
    return z;
  }

  entriesAt(labels) {
    return this.byName.get(nameKey(labels)) || null;
  }

  findRecord(rec) {
    const m = this.byName.get(nameKey(rec.name));
    return m ? m.get(recordKey(rec)) || null : null;
  }

  // Validate then insert. `ctx` is used for located error reporting.
  addRecord(rec, ctx) {
    if (!isNameInZone(rec.name, this.apexLabels)) {
      throw new ZoneError(
        'zone-out-of-zone',
        ctx.packetIndex,
        ctx.offset,
        `记录名 ${nameText(rec.name)} 不在区 ${nameText(this.apexLabels)} 之内（区外名）`,
        { name: nameText(rec.name), apex: nameText(this.apexLabels) }
      );
    }
    if (this.recordCount >= MAX_ZONE_RECORDS) {
      throw new ZoneError(
        'zone-limit-exceeded',
        ctx.packetIndex,
        ctx.offset,
        `区内记录数达到硬上限 ${MAX_ZONE_RECORDS}，拒绝继续合入`,
        { limit: MAX_ZONE_RECORDS }
      );
    }
    const key = nameKey(rec.name);
    const rk = recordKey(rec);
    let m = this.byName.get(key);
    if (m && m.has(rk)) {
      throw new ZoneError(
        'zone-duplicate-record',
        ctx.packetIndex,
        ctx.offset,
        `重项：${nameText(rec.name)} 的 ${rec.type} 记录与区内已有记录完全相同（忽略 TTL 与大小写）`,
        { name: nameText(rec.name), type: rec.type }
      );
    }
    if (m) {
      if (rec.type === TYPE_CNAME) {
        throw new ZoneError(
          'zone-cname-conflict',
          ctx.packetIndex,
          ctx.offset,
          `CNAME 冲突：${nameText(rec.name)} 已存在其他记录，不能再添加 CNAME`,
          { name: nameText(rec.name), existingTypes: [...m.keys()].map((k) => Number(k.split('|')[0])) }
        );
      }
      for (const existing of m.keys()) {
        if (Number(existing.split('|')[0]) === TYPE_CNAME) {
          throw new ZoneError(
            'zone-cname-conflict',
            ctx.packetIndex,
            ctx.offset,
            `CNAME 冲突：${nameText(rec.name)} 已有 CNAME，不能再添加类型 ${rec.type} 的记录`,
            { name: nameText(rec.name), type: rec.type }
          );
        }
      }
    }
    if (!m) {
      m = new Map();
      this.byName.set(key, m);
    }
    m.set(rk, rec);
    this.recordCount += 1;
  }

  removeRecord(rec, ctx) {
    const key = nameKey(rec.name);
    const rk = recordKey(rec);
    const m = this.byName.get(key);
    const existing = m && m.get(rk);
    if (!existing) {
      throw new ZoneError(
        'zone-delete-missing',
        ctx.packetIndex,
        ctx.offset,
        `删除失败：区内不存在 ${nameText(rec.name)} 的该条 ${rec.type} 记录（按名称+类型+RDATA、忽略 TTL 与大小写匹配）`,
        { name: nameText(rec.name), type: rec.type }
      );
    }
    m.delete(rk);
    this.recordCount -= 1;
    if (m.size === 0) this.byName.delete(key);
    return existing;
  }

  replaceSoa(nextSoa, ctx) {
    const apexKey = this.apexKey();
    if (nameKey(nextSoa.name) !== apexKey) {
      throw new ZoneError(
        'zone-out-of-zone',
        ctx.packetIndex,
        ctx.offset,
        `SOA 属主 ${nameText(nextSoa.name)} 不是区顶点 ${nameText(this.apexLabels)}`,
        { name: nameText(nextSoa.name), apex: nameText(this.apexLabels) }
      );
    }
    if (this.soa) {
      const m = this.byName.get(apexKey);
      if (m) m.delete(recordKey(this.soa));
      this.recordCount -= 1;
    }
    const m = this.byName.get(apexKey) || new Map();
    this.byName.set(apexKey, m);
    m.set(recordKey(nextSoa), nextSoa);
    this.soa = nextSoa;
    this.recordCount += 1;
  }

  // Canonical, deterministic ordering used to regenerate identical transfer
  // bytes on every download. SOA is excluded; callers emit it separately.
  dataRecords() {
    const out = [];
    for (const [name, m] of this.byName) {
      for (const [rk, rec] of m) {
        if (rec.type === TYPE_SOA && name === this.apexKey()) continue;
        out.push({ name, rk, rec });
      }
    }
    out.sort((a, b) => (a.name === b.name ? (a.rk < b.rk ? -1 : a.rk > b.rk ? 1 : 0) : a.name < b.name ? -1 : 1));
    return out.map((x) => x.rec);
  }

  stats() {
    return { apex: nameText(this.apexLabels), serial: this.soa ? this.soa.rdata.serial >>> 0 : null, recordCount: this.recordCount, nameCount: this.byName.size };
  }
}

// --- mode detection ----------------------------------------------------------

// Inspect parsed packets and decide how compile/publish should treat them.
//   ixfr        : a question asks QTYPE=IXFR
//   axfr        : a question asks QTYPE=AXFR
//   soa-baseline: ordinary questions but the stream carries SOA record(s)
//   legacy      : no SOA at all — original record-corpus behaviour
export function detectTransferMode(packets) {
  let hasIxfrQuestion = false;
  let hasAxfrQuestion = false;
  let soaRecords = 0;
  let totalRecords = 0;
  for (const p of packets) {
    for (const q of p.questions) {
      if (q.type === 251) hasIxfrQuestion = true;
      if (q.type === 252) hasAxfrQuestion = true;
    }
    for (const sec of [p.answers, p.authority, p.additional]) {
      for (const r of sec) {
        totalRecords += 1;
        if (r.type === TYPE_SOA) soaRecords += 1;
      }
    }
  }
  if (hasIxfrQuestion) return { mode: 'ixfr', soaRecords, totalRecords };
  if (hasAxfrQuestion) return { mode: 'axfr', soaRecords, totalRecords };
  if (soaRecords > 0) return { mode: 'soa-baseline', soaRecords, totalRecords };
  return { mode: 'legacy', soaRecords: 0, totalRecords };
}

function allAnswerRecords(packets) {
  const out = [];
  let total = 0;
  for (const p of packets) {
    for (const r of p.answers) out.push({ rec: r, packet: p });
    total += p.answers.length + p.authority.length + p.additional.length;
  }
  return { flat: out, total };
}

function firstAnswer(packets) {
  for (const p of packets) if (p.answers.length > 0) return { rec: p.answers[0], packet: p };
  return null;
}

function lastAnswer(packets) {
  for (let i = packets.length - 1; i >= 0; i--) {
    const p = packets[i];
    if (p.answers.length > 0) return { rec: p.answers[p.answers.length - 1], packet: p };
  }
  return null;
}

// --- baseline materialisation ------------------------------------------------

// Build a Zone from a single-SOA baseline or AXFR-style packet set.
export function buildBaselineZone(packets, { mode } = {}) {
  const first = firstAnswer(packets);
  if (!first || first.rec.type !== TYPE_SOA) {
    const ctx = first ? ctxOf(first.rec, first.packet) : { packetIndex: packets[0]?.index ?? 1, offset: 12 };
    throw new ZoneError('ixfr-structure', ctx.packetIndex, ctx.offset, '区传送基线的第一条 ANSWER 记录必须是 SOA', {});
  }
  const apexLabels = first.rec.name;
  const zone = new Zone(apexLabels);
  const { flat, total } = allAnswerRecords(packets);
  if (total > MAX_TRANSFER_RECORDS) {
    throw new ZoneError('zone-limit-exceeded', first.packet.index, first.rec.nameOffset ?? 0, `区传送记录总数 ${total} 超过上限 ${MAX_TRANSFER_RECORDS}`, { limit: MAX_TRANSFER_RECORDS });
  }

  let soaSeen = 0;
  const last = lastAnswer(packets);
  for (const { rec, packet } of flat) {
    const ctx = ctxOf(rec, packet);
    if (!isNameInZone(rec.name, apexLabels)) {
      throw new ZoneError(
        'zone-out-of-zone',
        ctx.packetIndex,
        ctx.offset,
        `记录名 ${nameText(rec.name)} 不在区 ${nameText(apexLabels)} 之内（区外名）`,
        { name: nameText(rec.name), apex: nameText(apexLabels) }
      );
    }
    if (rec.type === TYPE_SOA) {
      soaSeen += 1;
      if (nameKey(rec.name) !== zone.apexKey()) {
        throw new ZoneError('zone-out-of-zone', ctx.packetIndex, ctx.offset, `SOA 属主 ${nameText(rec.name)} 与区顶点 ${nameText(apexLabels)} 不一致`, {});
      }
      if (soaSeen === 1) {
        zone.replaceSoa(rec, ctx);
        continue;
      }
      // AXFR closes with a second SOA that must equal the opening one.
      if (mode === 'axfr') {
        if (rdataKey(rec) !== rdataKey(zone.soa)) {
          throw new ZoneError('ixfr-structure', ctx.packetIndex, ctx.offset, 'AXFR 收尾 SOA 与起始 SOA 内容不一致（RFC 5936 要求二者相同）', {});
        }
        continue;
      }
      throw new ZoneError('ixfr-structure', ctx.packetIndex, ctx.offset, `单 SOA 基线只能包含一条 SOA，实际出现第 ${soaSeen} 条`, {});
    }
    zone.addRecord(rec, ctx);
  }

  if (mode === 'axfr' && (!last || last.rec.type !== TYPE_SOA)) {
    const ctx = last ? ctxOf(last.rec, last.packet) : { packetIndex: packets.at(-1)?.index ?? 1, offset: 0 };
    throw new ZoneError('ixfr-structure', ctx.packetIndex, ctx.offset, 'AXFR 最后一条 ANSWER 记录必须是 SOA', {});
  }
  if (mode === 'axfr' && soaSeen < 2) {
    throw new ZoneError('ixfr-structure', first.packet.index, first.rec.nameOffset ?? 0, 'AXFR 必须以相同的 SOA 首尾闭合，流中只找到一条 SOA', {});
  }
  // Transfer questions must name the apex.
  for (const p of packets) {
    for (const q of p.questions) {
      if ((q.type === 252 || q.type === 251) && nameKey(q.name) !== zone.apexKey()) {
        throw new ZoneError('zone-out-of-zone', p.index, q.nameOffset ?? 12, `传送问题名 ${nameText(q.name)} 与区顶点 ${nameText(apexLabels)} 不一致`, {});
      }
    }
  }
  return zone;
}

// --- RFC 1995 IXFR merge -----------------------------------------------------

// Validate and apply an IXFR answer stream onto `previousZone`. Returns
// { zone, blocks, serials }. The input zone is never mutated.
export function mergeIxfr(previousZone, packets) {
  if (!previousZone || !previousZone.soa) {
    throw new ZoneError('ixfr-no-baseline', packets[0]?.index ?? 1, 12, 'IXFR 合入前必须已有含 SOA 的线上区基线', {});
  }
  if (packets.length > MAX_IXFR_FRAMES) {
    throw new ZoneError('zone-limit-exceeded', packets[0].index, 0, `IXFR 帧数 ${packets.length} 超过上限 ${MAX_IXFR_FRAMES}`, { frames: packets.length, limit: MAX_IXFR_FRAMES });
  }

  const apexLabels = previousZone.apexLabels;
  for (const p of packets) {
    for (const q of p.questions) {
      if (nameKey(q.name) !== previousZone.apexKey()) {
        throw new ZoneError('zone-out-of-zone', p.index, q.nameOffset ?? 12, `IXFR 问题名 ${nameText(q.name)} 与当前区顶点 ${nameText(apexLabels)} 不一致`, {});
      }
    }
  }

  const { flat, total } = allAnswerRecords(packets);
  if (total > MAX_TRANSFER_RECORDS) {
    const head = flat[0];
    throw new ZoneError('zone-limit-exceeded', head?.packet.index ?? 1, head?.rec.nameOffset ?? 0, `IXFR 记录总数 ${total} 超过上限 ${MAX_TRANSFER_RECORDS}`, { limit: MAX_TRANSFER_RECORDS });
  }
  if (flat.length < 2) {
    throw new ZoneError('ixfr-structure', packets[0]?.index ?? 1, 12, 'IXFR 应答至少需要首尾两条 SOA 记录', {});
  }
  if (flat[0].rec.type !== TYPE_SOA) {
    const ctx = ctxOf(flat[0].rec, flat[0].packet);
    throw new ZoneError('ixfr-structure', ctx.packetIndex, ctx.offset, 'IXFR 第一条记录必须是起始 SOA', {});
  }
  // RFC 1995: the response is a sequence of SOA-delimited blocks and the last
  // block's additions may run to the very end of the answer section, so the
  // final RR need not be a SOA. The walk below still requires every block to
  // be complete (each start SOA must be paired with a following end SOA).

  // Walk the flat answer sequence into SOA-delimited blocks:
  //   startSOA, deletes..., endSOA, adds..., [next startSOA ...]
  const blocks = [];
  let i = 0;
  let expectedSerial = previousZone.soa.rdata.serial >>> 0;
  while (i < flat.length) {
    const startEntry = flat[i];
    if (startEntry.rec.type !== TYPE_SOA) {
      const ctx = ctxOf(startEntry.rec, startEntry.packet);
      throw new ZoneError('ixfr-structure', ctx.packetIndex, ctx.offset, 'IXFR 每个段必须以 SOA 开始', {});
    }
    const startCtx = ctxOf(startEntry.rec, startEntry.packet);
    if (nameKey(startEntry.rec.name) !== previousZone.apexKey()) {
      throw new ZoneError('zone-out-of-zone', startCtx.packetIndex, startCtx.offset, `段起始 SOA 属主 ${nameText(startEntry.rec.name)} 不是区顶点 ${nameText(apexLabels)}`, {});
    }
    const startSerial = startEntry.rec.rdata.serial >>> 0;
    if (!serialEq(startSerial, expectedSerial)) {
      throw new ZoneError(
        'ixfr-serial-mismatch',
        startCtx.packetIndex,
        startEntry.rec.rdataOffset ?? startCtx.offset,
        `序号失配：段起始 SOA 序号 ${startSerial} 不等于当前区序号 ${expectedSerial}（首段须接续线上序号）`,
        { expected: expectedSerial, actual: startSerial }
      );
    }
    i += 1;

    const deletes = [];
    while (i < flat.length && flat[i].rec.type !== TYPE_SOA) {
      deletes.push(flat[i]);
      i += 1;
    }
    if (i >= flat.length) {
      throw new ZoneError('ixfr-structure', startCtx.packetIndex, startCtx.offset, 'IXFR 段缺少“下一 SOA”：删除项之后没有结束 SOA', {});
    }
    const endEntry = flat[i];
    const endCtx = ctxOf(endEntry.rec, endEntry.packet);
    if (endEntry.rec.type !== TYPE_SOA || nameKey(endEntry.rec.name) !== previousZone.apexKey()) {
      throw new ZoneError('ixfr-structure', endCtx.packetIndex, endCtx.offset, '段结束位置的记录必须是属主为区顶点的 SOA', {});
    }
    const endSerial = endEntry.rec.rdata.serial >>> 0;
    if (!serialGt(endSerial, startSerial)) {
      throw new ZoneError(
        'ixfr-serial-not-incremented',
        endCtx.packetIndex,
        endEntry.rec.rdataOffset ?? endCtx.offset,
        `段结束 SOA 序号 ${endSerial} 未按 RFC 1982 严格递增（起始序号 ${startSerial}）`,
        { from: startSerial, to: endSerial }
      );
    }
    i += 1;

    const adds = [];
    while (i < flat.length && flat[i].rec.type !== TYPE_SOA) {
      adds.push(flat[i]);
      i += 1;
    }
    blocks.push({ start: startEntry, end: endEntry, deletes, adds });
    expectedSerial = endSerial;
    if (blocks.length > MAX_IXFR_BLOCKS) {
      throw new ZoneError('zone-limit-exceeded', endCtx.packetIndex, endCtx.offset, `IXFR 段数超过上限 ${MAX_IXFR_BLOCKS}`, { limit: MAX_IXFR_BLOCKS });
    }
  }

  // All structure checks passed; apply on a clone so failure leaves the live
  // snapshot untouched.
  const work = previousZone.clone();
  const serials = [previousZone.soa.rdata.serial >>> 0];
  for (const block of blocks) {
    for (const { rec, packet } of block.deletes) {
      if (rec.type === TYPE_SOA) {
        const ctx = ctxOf(rec, packet);
        throw new ZoneError('ixfr-structure', ctx.packetIndex, ctx.offset, 'SOA 只能作为 IXFR 段标记，不能出现在删除项中', {});
      }
      if (!isNameInZone(rec.name, apexLabels)) {
        const ctx = ctxOf(rec, packet);
        throw new ZoneError('zone-out-of-zone', ctx.packetIndex, ctx.offset, `删除项 ${nameText(rec.name)} 是区外名`, {});
      }
      work.removeRecord(rec, ctxOf(rec, packet));
    }
    for (const { rec, packet } of block.adds) {
      if (rec.type === TYPE_SOA) {
        const ctx = ctxOf(rec, packet);
        throw new ZoneError('ixfr-structure', ctx.packetIndex, ctx.offset, 'SOA 只能作为 IXFR 段标记，不能出现在新增项中', {});
      }
      work.addRecord(rec, ctxOf(rec, packet));
    }
    work.replaceSoa(block.end.rec, ctxOf(block.end.rec, block.end.packet));
    serials.push(block.end.rec.rdata.serial >>> 0);
  }

  return { zone: work, blocks, serials };
}
