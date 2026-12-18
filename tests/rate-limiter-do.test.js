'use strict';
// Unit tests for the Durable Object classes themselves (do/rate-limiter/src/index.js).
// The main suite (tests/rate-limit-hardening.test.js, tests/link-preview.test.js)
// exercises these through fake stand-ins from the CALLING side; these tests run
// the actual class code, with a minimal in-memory stand-in for DO storage.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const esbuild = require('esbuild');

const root = path.join(__dirname, '..');

async function loadMod() {
  const out = esbuild.buildSync({
    entryPoints: [path.join(root, 'do/rate-limiter/src/index.js')],
    bundle: true, format: 'esm', write: false, platform: 'node', target: 'es2020',
  });
  const f = path.join(os.tmpdir(), 'miut-do-' + process.pid + '-' + Math.random().toString(36).slice(2) + '.mjs');
  fs.writeFileSync(f, out.outputFiles[0].text);
  return import('file://' + f);
}

function req(body) {
  return new Request('https://do/x', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
}

function fakeState() {
  const store = new Map();
  return { storage: { get: async k => store.get(k), put: async (k, v) => { store.set(k, v); } } };
}

test('RateLimiter: window mode allows up to maxCount then blocks within the window', async () => {
  const { RateLimiter } = await loadMod();
  const rl = new RateLimiter();
  let last;
  for (let i = 0; i < 4; i++) {
    const res = await rl.fetch(req({ mode: 'window', action: 'x', maxCount: 3, windowMs: 60000 }));
    last = await res.json();
  }
  assert.equal(last.allowed, false);
  assert.equal(last.count, 4);
  assert.ok(last.retryAfter > 0);
});

test('RateLimiter: bucket mode allows a burst then throttles', async () => {
  const { RateLimiter } = await loadMod();
  const rl = new RateLimiter();
  let results = [];
  for (let i = 0; i < 5; i++) {
    const res = await rl.fetch(req({ mode: 'bucket', action: 'y', burst: 3, perMin: 60 }));
    results.push((await res.json()).allowed);
  }
  assert.deepEqual(results, [true, true, true, false, false]);
});

test('RateLimiter: rejects bad params instead of throwing', async () => {
  const { RateLimiter } = await loadMod();
  const rl = new RateLimiter();
  const res = await rl.fetch(req({ mode: 'window', action: 'z', maxCount: 0, windowMs: 1000 }));
  assert.equal(res.status, 400);
});

test('LinkPreviewCache: a miss reports hit:false', async () => {
  const { LinkPreviewCache } = await loadMod();
  const cache = new LinkPreviewCache(fakeState());
  const res = await cache.fetch(req({ op: 'get' }));
  const body = await res.json();
  assert.equal(body.hit, false);
});

test('LinkPreviewCache: set then get round-trips the exact data', async () => {
  const { LinkPreviewCache } = await loadMod();
  const cache = new LinkPreviewCache(fakeState());
  const data = { ok: true, title: 'Hello', description: 'World', image: '', siteName: 'Example' };
  const setRes = await cache.fetch(req({ op: 'set', data }));
  assert.equal((await setRes.json()).ok, true);
  const getRes = await cache.fetch(req({ op: 'get' }));
  const got = await getRes.json();
  assert.equal(got.hit, true);
  assert.deepEqual(got.data, data);
});

test('LinkPreviewCache: a negative (ok:false) result is still cached, just retrievable', async () => {
  const { LinkPreviewCache } = await loadMod();
  const cache = new LinkPreviewCache(fakeState());
  const data = { ok: false, reason: 'blocked_host' };
  await cache.fetch(req({ op: 'set', data }));
  const getRes = await cache.fetch(req({ op: 'get' }));
  const got = await getRes.json();
  assert.equal(got.hit, true);
  assert.deepEqual(got.data, data);
});

test('LinkPreviewCache: rejects bad params/method instead of throwing', async () => {
  const { LinkPreviewCache } = await loadMod();
  const cache = new LinkPreviewCache(fakeState());
  const bad = await cache.fetch(req({ op: 'nonsense' }));
  assert.equal(bad.status, 400);
  const getReq = new Request('https://do/x', { method: 'GET' });
  const notAllowed = await cache.fetch(getReq);
  assert.equal(notAllowed.status, 405);
});
