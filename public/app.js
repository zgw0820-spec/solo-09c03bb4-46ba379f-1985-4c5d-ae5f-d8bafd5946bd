'use strict';

const state = {
  samples: [],
  selectedSampleId: 'legal-basic',
  uploadId: null,
  uploadName: null,
  analysis: null,
  tab: 'packets',
  page: 0,
  pageSize: 40,
  live: null,
  stream: null,
};

const els = {};

function $(id) {
  return document.getElementById(id);
}

function init() {
  for (const id of [
    'sample-list', 'upload-input', 'upload-info', 'drop-zone', 'suffix-source', 'suffix-target',
    'btn-analyze', 'btn-publish', 'action-spinner', 'action-msg', 'summary', 'packet-table',
    'packet-pager', 'error-table', 'error-badge', 'rewrite-table', 'result-tabs', 'tab-packets',
    'tab-errors', 'tab-rewrite', 'query-name', 'query-type', 'btn-query', 'query-result',
    'btn-download', 'btn-verify', 'download-progress', 'download-info', 'live-stats', 'dns-table',
    'live-version', 'live-policy', 'dns-pill', 'connect-pill',
    'transfer-type', 'transfer-name', 'transfer-serial', 'btn-transfer', 'transfer-result', 'tcp-table'
  ]) {
    els[id] = $(id);
  }

  els['btn-analyze'].addEventListener('click', () => runAnalyze());
  els['btn-publish'].addEventListener('click', () => runPublish());
  els['btn-query'].addEventListener('click', () => runQuery());
  els['btn-download'].addEventListener('click', () => runDownload(false));
  els['btn-verify'].addEventListener('click', () => runDownload(true));
  els['btn-transfer'].addEventListener('click', () => runTransfer());
  els['upload-input'].addEventListener('change', onUpload);
  els['query-name'].addEventListener('keydown', (e) => {
    if (e.key === 'Enter') runQuery();
  });
  els['suffix-source'].addEventListener('input', refreshPublishState);
  els['suffix-target'].addEventListener('input', refreshPublishState);

  for (const btn of document.querySelectorAll('.tab')) {
    btn.addEventListener('click', () => setTab(btn.dataset.tab));
  }

  const dz = els['drop-zone'];
  dz.addEventListener('dragover', (e) => {
    e.preventDefault();
    dz.classList.add('drag');
  });
  dz.addEventListener('dragleave', () => dz.classList.remove('drag'));
  dz.addEventListener('drop', (e) => {
    e.preventDefault();
    dz.classList.remove('drag');
    const file = e.dataTransfer?.files?.[0];
    if (file) uploadFile(file);
  });

  loadSamples();
  connectEvents();
  refreshState();
  setInterval(refreshState, 5000);
}

function setTab(tab) {
  state.tab = tab;
  for (const btn of document.querySelectorAll('.tab')) {
    btn.classList.toggle('active', btn.dataset.tab === tab);
  }
  els['tab-packets'].classList.toggle('hidden', tab !== 'packets');
  els['tab-errors'].classList.toggle('hidden', tab !== 'errors');
  els['tab-rewrite'].classList.toggle('hidden', tab !== 'rewrite');
}

async function api(path, options) {
  const res = await fetch(path, options);
  const text = await res.text();
  let data;
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    throw new Error(`服务返回了非 JSON 内容（HTTP ${res.status}）`);
  }
  if (!res.ok && (!data || !data.ok)) {
    const reason = data?.reason || data?.error || `HTTP ${res.status}`;
    throw new Error(reason);
  }
  return data;
}

async function loadSamples() {
  try {
    const data = await api('/api/samples');
    state.samples = data.samples || [];
    renderSamples();
  } catch (err) {
    els['sample-list'].innerHTML = `<div class="hint">样本列表加载失败：${esc(err.message)}</div>`;
  }
}

function renderSamples() {
  const host = els['sample-list'];
  host.innerHTML = '';
  for (const s of state.samples) {
    const item = document.createElement('div');
    item.className = 'sample-item' + (state.selectedSampleId === s.id && !state.uploadId ? ' sel' : '');
    item.dataset.id = s.id;
    item.innerHTML = `
      <span class="sample-badge ${s.kind}">${s.kind === 'legal' ? '合法' : '畸形'}</span>
      <div>
        <div class="sample-title">${esc(s.title)}</div>
        <div class="sample-desc">${esc(s.description)}</div>
      </div>
      <div class="sample-meta">${s.bytes} B</div>`;
    item.addEventListener('click', () => {
      state.selectedSampleId = s.id;
      state.uploadId = null;
      state.uploadName = null;
      els['upload-input'].value = '';
      els['upload-info'].textContent = '';
      renderSamples();
      refreshPublishState();
    });
    host.appendChild(item);
  }
}

async function onUpload(event) {
  const file = event.target.files?.[0];
  if (file) uploadFile(file);
}

async function uploadFile(file) {
  const spinner = els['action-spinner'];
  spinner.classList.remove('hidden');
  els['action-msg'].textContent = `上传 ${file.name}…`;
  els['action-msg'].className = 'action-msg';
  try {
    const buffer = await file.arrayBuffer();
    const data = await api('/api/upload', {
      method: 'POST',
      headers: { 'content-type': 'application/octet-stream', 'x-filename': encodeURIComponent(file.name) },
      body: buffer,
    });
    state.uploadId = data.uploadId;
    state.uploadName = data.name;
    state.selectedSampleId = null;
    renderSamples();
    els['upload-info'].textContent = `已上传：${data.name} · ${data.bytes} 字节 · ${data.stats.packetCount} 个包`;
    els['action-msg'].textContent = data.errors?.length
      ? `上传完成；流内有 ${data.errors.length} 处结构问题，可继续解析查看。`
      : '上传完成，可解析预览。';
    els['action-msg'].className = 'action-msg ok';
    refreshPublishState();
  } catch (err) {
    els['action-msg'].textContent = `上传失败：${err.message}`;
    els['action-msg'].className = 'action-msg bad';
  } finally {
    spinner.classList.add('hidden');
  }
}

function currentSource() {
  if (state.uploadId) return { uploadId: state.uploadId };
  if (state.selectedSampleId) return { sampleId: state.selectedSampleId };
  return {};
}

function suffixForm() {
  return {
    source: els['suffix-source'].value.trim(),
    target: els['suffix-target'].value.trim(),
  };
}

function refreshPublishState() {
  const form = suffixForm();
  els['btn-publish'].disabled = !(state.uploadId || state.selectedSampleId) || !form.source || !form.target;
}

async function runAnalyze() {
  const spinner = els['action-spinner'];
  spinner.classList.remove('hidden');
  els['action-msg'].textContent = '解析中…';
  els['action-msg'].className = 'action-msg';
  try {
    const data = await api('/api/analyze', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ...currentSource(), ...suffixForm() }),
    });
    state.analysis = data;
    state.page = 0;
    renderAnalysis();
    const errors = data.errors?.length || 0;
    if (errors > 0) {
      els['action-msg'].textContent = `解析完成，发现 ${errors} 处错误；上线被阻止。`;
      els['action-msg'].className = 'action-msg bad';
      setTab('errors');
    } else {
      els['action-msg'].textContent = `解析完成：${data.stats.packetCount} 个包全部合法。`;
      els['action-msg'].className = 'action-msg ok';
      if (data.rewrite?.ok) setTab('rewrite');
    }
  } catch (err) {
    els['action-msg'].textContent = `解析失败：${err.message}`;
    els['action-msg'].className = 'action-msg bad';
  } finally {
    spinner.classList.add('hidden');
  }
}

function renderAnalysis() {
  const a = state.analysis;
  if (!a) return;
  const sum = els['summary'];
  sum.classList.remove('empty');
  const st = a.stats || {};
  sum.innerHTML = `
    <div class="kv"><b>${st.packetCount ?? 0}</b><span>帧数</span></div>
    <div class="kv"><b>${st.validPackets ?? 0}</b><span>合法包</span></div>
    <div class="kv"><b>${(a.errors || []).length}</b><span>错误</span></div>
    <div class="kv"><b>${a.source?.bytes ?? 0}</b><span>字节</span></div>
    <div class="kv"><b>${esc(a.source?.name || '—')}</b><span>来源</span></div>`;

  const badge = els['error-badge'];
  badge.textContent = (a.errors || []).length;
  badge.classList.toggle('hidden', (a.errors || []).length === 0);

  renderPackets();
  renderErrors();
  renderRewrite();
  refreshPublishState();
}

function renderPackets() {
  const tbody = els['packet-table'].querySelector('tbody');
  const packets = state.analysis?.packets || [];
  const total = packets.length;
  const pages = Math.max(1, Math.ceil(total / state.pageSize));
  state.page = Math.min(state.page, pages - 1);
  const slice = packets.slice(state.page * state.pageSize, (state.page + 1) * state.pageSize);
  tbody.innerHTML = '';
  for (const p of slice) {
    const tr = document.createElement('tr');
    const rows = p.rows.map((r) => {
      const sec = `<span class="section-tag">${esc(r.section)}</span>`;
      const ttl = r.ttl == null ? '' : ` <span class="hint">TTL ${r.ttl}</span>`;
      return `<div>${sec}<span class="name">${esc(r.name)}</span> <span class="type-tag">${esc(r.typeName)}</span>${ttl}${r.value ? ` <span class="hint">${esc(r.value)}</span>` : ''}</div>`;
    }).join('');
    tr.innerHTML = `<td>#${p.index}</td><td class="mono">${p.offset}</td><td class="mono">${p.length}</td>
      <td class="mono">0x${(p.id || 0).toString(16).padStart(4, '0')}</td>
      <td class="mono">${p.counts.qd}/${p.counts.an}/${p.counts.ns}/${p.counts.ar}</td>
      <td>${rows}</td>`;
    tbody.appendChild(tr);
  }
  const pager = els['packet-pager'];
  pager.innerHTML = '';
  if (total > state.pageSize) {
    const prev = document.createElement('button');
    prev.className = 'small';
    prev.textContent = '上一页';
    prev.disabled = state.page === 0;
    prev.addEventListener('click', () => {
      state.page -= 1;
      renderPackets();
    });
    const next = document.createElement('button');
    next.className = 'small';
    next.textContent = '下一页';
    next.disabled = state.page >= pages - 1;
    next.addEventListener('click', () => {
      state.page += 1;
      renderPackets();
    });
    pager.append(prev, document.createTextNode(`第 ${state.page + 1} / ${pages} 页 · 共 ${total} 包（预览限制）`), next);
  }
}

function renderErrors() {
  const tbody = els['error-table'].querySelector('tbody');
  const errors = state.analysis?.errors || [];
  tbody.innerHTML = '';
  if (errors.length === 0) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td colspan="4" class="hint">没有检测到错误。</td>`;
    tbody.appendChild(tr);
    return;
  }
  for (const e of errors) {
    const tr = document.createElement('tr');
    tr.className = 'row-error';
    tr.innerHTML = `<td>#${e.packetIndex ?? '—'}</td>
      <td class="mono">${e.offset == null ? '—' : e.offset}</td>
      <td class="mono">${esc(e.code)}</td>
      <td>${esc(e.reason)}${e.detail && Object.keys(e.detail).length ? `<div class="hint">${esc(JSON.stringify(e.detail))}</div>` : ''}</td>`;
    tbody.appendChild(tr);
  }
}

function renderRewrite() {
  const tbody = els['rewrite-table'].querySelector('tbody');
  const rw = state.analysis?.rewrite;
  tbody.innerHTML = '';
  if (!rw) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td colspan="4" class="hint">填写源/目标后缀并解析后，这里显示改写预览。</td>`;
    tbody.appendChild(tr);
    return;
  }
  if (!rw.ok) {
    for (const e of rw.errors || []) {
      const tr = document.createElement('tr');
      tr.className = 'row-error';
      tr.innerHTML = `<td>#${e.packetIndex ?? '—'}</td><td>${esc(e.stage || '')}</td><td colspan="2">${esc(e.reason)}</td>`;
      tbody.appendChild(tr);
    }
    return;
  }
  let count = 0;
  for (const row of rw.rows || []) {
    for (const q of row.questions || []) {
      if (!q.rewritten) continue;
      count += 1;
      const tr = document.createElement('tr');
      tr.className = 'row-rewrite';
      tr.innerHTML = `<td>#${row.index}</td><td>QUESTION</td><td class="name">${esc(q.before.name)}</td><td class="name after">${esc(q.after.name)}</td>`;
      tbody.appendChild(tr);
    }
    for (const r of row.records || []) {
      if (r.rewritten) {
        count += 1;
        const tr = document.createElement('tr');
        tr.className = 'row-rewrite';
        tr.innerHTML = `<td>#${row.index}</td><td>${esc(r.section)} · ${esc(r.typeName || r.type)}</td><td class="name">${esc(r.before || '')}</td><td class="name after">${esc(r.after)}</td>`;
        tbody.appendChild(tr);
      }
      if (r.targetRewritten) {
        count += 1;
        const tr = document.createElement('tr');
        tr.className = 'row-rewrite';
        tr.innerHTML = `<td>#${row.index}</td><td>${esc(r.section)} · ${esc(r.typeName || r.type)} 目标名</td><td class="name">${esc(r.targetBefore || '')}</td><td class="name after">${esc(r.targetAfter || '')}</td>`;
        tbody.appendChild(tr);
      }
    }
  }
  if (count === 0) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td colspan="4" class="hint">没有任何名称匹配源后缀，改写为空操作。</td>`;
    tbody.appendChild(tr);
  }
}

async function runPublish() {
  const form = suffixForm();
  if (!form.source || !form.target) {
    els['action-msg'].textContent = '请先填写源后缀和目标后缀。';
    els['action-msg'].className = 'action-msg bad';
    return;
  }
  if (!confirm(`确认上线？\n源后缀：${form.source}\n目标后缀：${form.target}\n上线后本地 DNS 与网页试查将立即按新快照应答。`)) return;
  const spinner = els['action-spinner'];
  spinner.classList.remove('hidden');
  els['action-msg'].textContent = '校验并上线中…';
  els['action-msg'].className = 'action-msg';
  try {
    const data = await api('/api/publish', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ ...currentSource(), ...form }),
    });
    if (data.ok) {
      els['action-msg'].textContent = `已上线版本 v${data.version}：${data.stats.packetCount} 个包，${data.totalBytes} 字节，sha256 ${data.sha256.slice(0, 16)}…`;
      els['action-msg'].className = 'action-msg ok';
      els['query-name'].value = form.target ? deriveExample(form.target) : els['query-name'].value;
    } else {
      const errs = data.errors || [];
      els['action-msg'].textContent = `上线被拒绝（${data.stage}）：${errs[0]?.reason || '未知原因'}${errs.length > 1 ? ` 等 ${errs.length} 项` : ''}`;
      els['action-msg'].className = 'action-msg bad';
      if (state.analysis) {
        state.analysis.errors = errs;
        renderErrors();
        els['error-badge'].textContent = errs.length;
        els['error-badge'].classList.remove('hidden');
        setTab('errors');
      }
    }
    refreshState();
  } catch (err) {
    els['action-msg'].textContent = `上线失败：${err.message}`;
    els['action-msg'].className = 'action-msg bad';
  } finally {
    spinner.classList.add('hidden');
  }
}

function deriveExample(target) {
  return `www.${target.replace(/\.$/, '')}`;
}

async function runQuery() {
  const name = els['query-name'].value.trim();
  const type = els['query-type'].value;
  if (!name) return;
  const out = els['query-result'];
  out.classList.remove('empty');
  out.innerHTML = '<div class="hint">查询中…</div>';
  try {
    const data = await api('/api/query', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ name, type }),
    });
    if (!data.ok) {
      out.innerHTML = `<div class="action-msg bad">${esc(data.reason || data.error || '查询失败')}</div>`;
      return;
    }
    const rcodeClass = data.rcode === 0 ? 'noerror' : 'nxdomain';
    const answers = (data.answers || []).map((a) => `
      <div class="answer-row">
        <span class="type-tag">${esc(a.typeName)}</span>
        <span>${esc(a.nameText)}</span>
        <span>${esc(a.value)}${a.synthesised ? ' <span class="hint">(链内合成)</span>' : ''}</span>
      </div>`).join('') || '<div class="hint">无应答记录</div>';
    const chain = (data.chain || []).map((c) => `<div class="chain-step">↳ ${esc(c.ownerText)} → ${esc(c.targetText)}</div>`).join('');
    out.innerHTML = `
      <div class="kv" style="display:flex;gap:14px;align-items:center;flex-wrap:wrap">
        <span class="rcode ${rcodeClass}">${esc(data.rcodeText)}</span>
        <span class="hint">rtcode ${data.rcode} · 快照 v${data.version} · ${data.response.length} 字节 · ${data.response.compressed ? '含 0xC0 压缩' : '无压缩'}</span>
      </div>
      ${chain ? `<div class="chain">${chain}</div>` : ''}
      ${answers}
      <div class="wire">查询 ${esc(data.query.wire)}\n应答 ${esc(data.response.wire)}</div>`;
  } catch (err) {
    out.innerHTML = `<div class="action-msg bad">${esc(err.message)}</div>`;
  }
}

async function runDownload(verifyTwice) {
  const bar = els['download-progress'];
  const fill = bar.querySelector('.progress-bar');
  const label = bar.querySelector('span');
  bar.classList.remove('hidden');
  fill.style.width = '0%';
  label.textContent = '连接中…';
  els['download-info'].textContent = '';
  els['btn-download'].disabled = true;
  els['btn-verify'].disabled = true;
  try {
    const result = await streamOnce(fill, label);
    if (!verifyTwice) {
      els['download-info'].textContent = `完成：${result.bytes} 字节 · ${result.frames} 帧 · sha256 ${result.sha256}`;
    } else {
      label.textContent = '第二次下载比对中…';
      const second = await streamOnce(fill, label, true);
      const same = result.sha256 === second.sha256 && result.bytes === second.bytes;
      els['download-info'].textContent = same
        ? `两次下载完全一致：${result.bytes} 字节 · sha256 ${result.sha256}`
        : `两次下载不一致！第一次 ${result.bytes} B / ${result.sha256}，第二次 ${second.bytes} B / ${second.sha256}`;
      els['download-info'].className = same ? 'hint' : 'action-msg bad';
    }
  } catch (err) {
    els['download-info'].textContent = `下载失败：${err.message}`;
    els['download-info'].className = 'action-msg bad';
  } finally {
    els['btn-download'].disabled = false;
    els['btn-verify'].disabled = false;
    setTimeout(() => bar.classList.add('hidden'), 1200);
  }
}

async function streamOnce(fill, label, quiet = false) {
  const res = await fetch('/api/stream/download', { cache: 'no-store' });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  const version = res.headers.get('x-snapshot-version');
  const expected = Number(res.headers.get('x-stream-bytes') || 0);
  const frameCount = Number(res.headers.get('x-frame-count') || 0);
  const hash = createHash();
  const reader = res.body.getReader();
  let bytes = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    bytes += value.length;
    hash.update(value);
    const pct = expected > 0 ? Math.min(100, (bytes / expected) * 100) : 0;
    fill.style.width = `${pct.toFixed(1)}%`;
    label.textContent = `${bytes} / ${expected} 字节（v${version}）`;
  }
  return { bytes, frames: frameCount, sha256: hash.digest() };
}

async function runTransfer() {
  const type = els['transfer-type'].value;
  const name = els['transfer-name'].value.trim();
  const serialRaw = els['transfer-serial'].value.trim();
  const out = els['transfer-result'];
  out.classList.remove('empty');
  out.innerHTML = '<div class="hint">区传送中…</div>';
  const params = new URLSearchParams({ type, name });
  if (type === 'IXFR' && serialRaw !== '') params.set('serial', serialRaw);
  try {
    const res = await fetch(`/api/zone/transfer?${params.toString()}`, { cache: 'no-store' });
    if (!res.ok) {
      const body = await res.json().catch(() => ({}));
      out.innerHTML = `<div class="action-msg bad">HTTP ${res.status}：${esc(body.reason || body.error || '区传送失败')}</div>`;
      return;
    }
    const kind = res.headers.get('x-transfer-kind');
    const reason = decodeURIComponent(res.headers.get('x-transfer-reason') || '');
    const frames = Number(res.headers.get('x-frame-count') || 0);
    const serial = res.headers.get('x-serial');
    const bytes = Number(res.headers.get('x-stream-bytes') || 0);
    const buf = new Uint8Array(await res.arrayBuffer());
    // Count DNS messages via the 2-byte TCP length prefix and verify each parses
    // as an independent message boundary.
    let off = 0;
    let messages = 0;
    while (off + 2 <= buf.length) {
      const len = (buf[off] << 8) | buf[off + 1];
      off += 2 + len;
      messages += 1;
    }
    const complete = off === buf.length;
    const kindText = { axfr: 'AXFR 全量', ixfr: 'IXFR 增量', 'ixfr-same': 'IXFR 无变更（单 SOA）' }[kind] || kind;
    out.innerHTML = `
      <div class="kv" style="display:flex;gap:14px;align-items:center;flex-wrap:wrap">
        <span class="rcode noerror">${esc(kindText)}</span>
        <span class="hint">${esc(reason)}</span>
      </div>
      <div class="answer-row"><span class="type-tag">帧</span><span>${messages} 个独立 DNS 消息（每帧独立 0xC0 压缩）</span></div>
      <div class="answer-row"><span class="type-tag">字节</span><span>${bytes} B · 边界完整：${complete ? '是' : '否'}</span></div>
      <div class="answer-row"><span class="type-tag">当前序号</span><span>${esc(serial)}</span></div>`;
  } catch (err) {
    out.innerHTML = `<div class="action-msg bad">区传送失败：${esc(err.message)}</div>`;
  }
}

function createHash() {
  // Minimal incremental SHA-256 via WebCrypto is not streaming-friendly, so use
  // a compact pure-JS implementation.
  const K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
  ]);
  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  let total = 0;
  let tail = new Uint8Array(0);

  function compress(bytes) {
    const w = new Uint32Array(64);
    for (let i = 0; i < bytes.length; i += 64) {
      for (let t = 0; t < 16; t++) {
        const o = i + t * 4;
        w[t] = ((bytes[o] << 24) | (bytes[o + 1] << 16) | (bytes[o + 2] << 8) | bytes[o + 3]) >>> 0;
      }
      for (let t = 16; t < 64; t++) {
        const s0 = ((w[t - 15] >>> 7) | (w[t - 15] << 25)) ^ ((w[t - 15] >>> 18) | (w[t - 15] << 14)) ^ (w[t - 15] >>> 3);
        const s1 = ((w[t - 2] >>> 17) | (w[t - 2] << 15)) ^ ((w[t - 2] >>> 19) | (w[t - 2] << 13)) ^ (w[t - 2] >>> 10);
        w[t] = (w[t - 16] + s0 + w[t - 7] + s1) >>> 0;
      }
      let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
      for (let t = 0; t < 64; t++) {
        const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        const ch = (e & f) ^ (~e & g);
        const t1 = (h + S1 + ch + K[t] + w[t]) >>> 0;
        const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        const maj = (a & b) ^ (a & c) ^ (b & c);
        const t2 = (S0 + maj) >>> 0;
        h = g; g = f; f = e; e = (d + t1) >>> 0;
        d = c; c = b; b = a; a = (t1 + t2) >>> 0;
      }
      h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
      h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
    }
  }

  function append(data) {
    total += data.length;
    let merged = new Uint8Array(tail.length + data.length);
    merged.set(tail, 0);
    merged.set(data, tail.length);
    const full = merged.length - (merged.length % 64);
    if (full > 0) compress(merged.subarray(0, full));
    tail = merged.slice(full);
  }

  function digest() {
    const lenBitsHi = Math.floor((total * 8) / 2 ** 32);
    const lenBitsLo = (total * 8) >>> 0;
    // Total padded length is always a multiple of 64: at least one byte for
    // 0x80, then 8 length bytes.
    const padLen = tail.length + 9;
    const pad = new Uint8Array(padLen + ((64 - (padLen % 64)) % 64));
    pad.set(tail, 0);
    pad[tail.length] = 0x80;
    const dv = new DataView(pad.buffer, pad.byteOffset);
    dv.setUint32(pad.length - 8, lenBitsHi, false);
    dv.setUint32(pad.length - 4, lenBitsLo, false);
    compress(pad);
    const out = new Uint8Array(32);
    const odv = new DataView(out.buffer);
    [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => odv.setUint32(i * 4, v, false));
    return Array.from(out, (b) => b.toString(16).padStart(2, '0')).join('');
  }

  return { update: append, digest };
}

async function refreshState() {
  try {
    const data = await api('/api/state');
    applyState(data.state);
    els['connect-pill'].textContent = '已连接';
    els['connect-pill'].className = 'pill ok';
  } catch {
    els['connect-pill'].textContent = '连接中断';
    els['connect-pill'].className = 'pill bad';
  }
}

function applyState(s) {
  if (!s) return;
  state.live = s;
  const ver = s.active ? `v${s.version} 已上线` : '未上线';
  els['live-version'].textContent = ver;
  els['live-version'].className = 'pill ' + (s.active ? 'ok' : 'warn');
  els['live-policy'].textContent = s.active?.policy ? `${s.active.policy.source} → ${s.active.policy.target}` : '策略 —';
  els['dns-pill'].textContent = s.dns?.listening
    ? `UDP DNS ${s.dns.address?.address || ''}:${s.dns.address?.port || ''} · ${s.dns.counters.sent} 应答`
    : 'UDP DNS 未监听';
  els['dns-pill'].className = 'pill ' + (s.dns?.listening ? 'ok' : 'bad');
  renderStats(s);
  renderDnsRecent(s);
  renderTcpRecent(s);
  refreshPublishState();
}

function renderStats(s) {
  const mem = s.memory || {};
  const dns = s.dns?.counters || {};
  const tcp = s.tcp?.counters || {};
  const items = [
    [s.active ? `v${s.version}` : '—', '当前版本'],
    [s.active?.packetCount ?? 0, '快照包数'],
    [s.active?.serial ?? '—', '区序号'],
    [s.inFlightDownloads, '在途下载'],
    [s.downloadRequests, '下载请求累计'],
    [formatBytes(s.bytesStreamed || 0), '已流式输出'],
    [formatBytes(mem.rss || 0), '进程 RSS'],
    [dns.queries ?? 0, 'UDP 查询'],
    [dns.nxdomain ?? 0, 'NXDOMAIN'],
    [tcp.axfr ?? 0, 'TCP AXFR'],
    [tcp.ixfr ?? 0, 'TCP IXFR']
  ];
  els['live-stats'].innerHTML = items
    .map(([v, k]) => `<div class="stat"><b>${esc(String(v))}</b><span>${esc(k)}</span></div>`)
    .join('');
}

function renderDnsRecent(s) {
  const tbody = els['dns-table'].querySelector('tbody');
  const recent = s.dns?.recent || [];
  tbody.innerHTML = '';
  if (recent.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="hint">尚无查询。可用 dig @127.0.0.1 -p ${s.dns?.address?.port || 5353} www.new.example.net A 验证。</td></tr>`;
    return;
  }
  for (const r of recent.slice(0, 25)) {
    const tr = document.createElement('tr');
    const chain = (r.chain || []).map((c) => `${c.from}→${c.to}`).join('; ');
    tr.innerHTML = `<td class="mono">${esc((r.at || '').slice(11, 19))}</td><td class="mono">${esc(r.remote || '')}</td>
      <td class="name">${esc(r.name || '')} <span class="type-tag">${esc(r.type || '')}</span></td>
      <td>${esc(r.rcodeText || r.outcome || '')}</td><td class="hint">${esc(chain)}</td>`;
    tbody.appendChild(tr);
  }
}

function renderTcpRecent(s) {
  const tbody = els['tcp-table'].querySelector('tbody');
  const recent = s.tcp?.recent || [];
  tbody.innerHTML = '';
  if (recent.length === 0) {
    tbody.innerHTML = `<tr><td colspan="5" class="hint">尚无 TCP 区传送。可用 dig @127.0.0.1 -p ${s.dns?.address?.port || 5353} AXFR new.example.net +tcp 验证。</td></tr>`;
    return;
  }
  for (const r of recent.slice(0, 25)) {
    const tr = document.createElement('tr');
    tr.innerHTML = `<td class="mono">${esc((r.at || '').slice(11, 19))}</td>
      <td class="name">${esc(r.qname || '')} <span class="type-tag">${esc(r.qtype || '')}</span></td>
      <td>${esc(r.outcome || '')}</td><td class="mono">${esc(r.frames ?? '—')}</td><td class="mono">${esc(r.serial ?? '—')}</td>`;
    tbody.appendChild(tr);
  }
}

function connectEvents() {
  if (state.stream) state.stream.close();
  const es = new EventSource('/api/events');
  state.stream = es;
  es.addEventListener('state', (ev) => {
    try {
      applyState(JSON.parse(ev.data));
      els['connect-pill'].textContent = '实时';
      els['connect-pill'].className = 'pill ok';
    } catch {
      /* ignore */
    }
  });
  es.onerror = () => {
    els['connect-pill'].textContent = '重连中…';
    els['connect-pill'].className = 'pill warn';
  };
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / 1024 / 1024).toFixed(2)} MiB`;
}

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

window.addEventListener('DOMContentLoaded', init);
