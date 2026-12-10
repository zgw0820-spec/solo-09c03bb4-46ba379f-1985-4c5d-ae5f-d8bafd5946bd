import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash as nodeSha256 } from 'node:crypto';
import { readFile } from 'node:fs/promises';

// The page verifies repeated downloads by hashing the byte stream in the
// browser. Validate the in-page implementation against node:crypto.
async function loadBrowserHash() {
  const src = await readFile(new URL('../public/app.js', import.meta.url), 'utf8');
  const start = src.indexOf('function createHash() {');
  const end = src.indexOf('\nasync function refreshState', start);
  assert.ok(start > 0 && end > start, 'createHash implementation not found in app.js');
  return new Function(src.slice(start, end) + '\nreturn createHash;')();
}

test('browser SHA-256 matches node for assorted sizes', async () => {
  const createHash = await loadBrowserHash();
  for (const text of ['', 'abc', 'x'.repeat(55), 'y'.repeat(64), 'z'.repeat(119), 'w'.repeat(1000), 'v'.repeat(4097)]) {
    const h = createHash();
    h.update(new Uint8Array(Buffer.from(text)));
    assert.equal(h.digest(), nodeSha256('sha256').update(text).digest('hex'), `len=${text.length}`);
  }
});

test('browser SHA-256 matches node across arbitrary chunk splits', async () => {
  const createHash = await loadBrowserHash();
  const data = Buffer.from('abcdef'.repeat(5000)); // 30000 bytes
  const want = nodeSha256('sha256').update(data).digest('hex');
  for (const sizes of [[30000], [63, 1, 29936], [64, 29936], [65, 29935], [17, 60, 29923], [100, 100, 29800]]) {
    const h = createHash();
    let off = 0;
    for (const n of sizes) {
      h.update(new Uint8Array(data.subarray(off, off + n)));
      off += n;
    }
    assert.equal(off, data.length);
    assert.equal(h.digest(), want, `split=${sizes.join('+')}`);
  }
});
