'use strict';
// Covers the "Also check this" server-side security items from the room-code
// security plan that weren't already covered by tests/privacy.test.js's
// existing safety-strike coverage: a true GLOBAL (cross-IP) cap on top of the
// existing per-IP one, and that the strike counter is now routed through the
// Durable Object (atomic) when it's available, falling back to the previous
// KV behavior when it isn't (exercised already by privacy.test.js, unchanged).
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const os = require('node:os');
const esbuild = require('esbuild');

const root = path.join(__dirname, '..');

async function loadFn(file) {
  const out = esbuild.buildSync({
    entryPoints: [path.join(root, 'functions', 'api', file)],
    bundle: true, format: 'esm', write: false, platform: 'node', target: 'es2020',
  });
  const f = path.join(os.tmpdir(), 'miut-fn-' + file.replace('.js', '') + '-' + process.pid + '-' + Math.random().toString(36).slice(2) + '.mjs');
  fs.writeFileSync(f, out.outputFiles[0].text);
  return import('file://' + f);
}

function fakeKv() {
  const m = new Map();
  return { m, get: async k => (m.has(k) ? m.get(k) : null), put: async (k, v) => { m.set(k, v); }, delete: async k => { m.delete(k); } };
}

const post = (ip, body) => new Request('https://x.test/api/x', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip },
  body: JSON.stringify(body),
});

// A fake DO that tracks window-mode calls per (id, action) and enforces maxCount
// itself, mirroring the real Durable Object's contract closely enough for these tests.
function fakeRlDo() {
  const state = new Map();
  return {
    idFromName: n => n,
    get: id => ({
      fetch: async (_url, init) => {
        const body = JSON.parse(init.body);
        const key = id + ':' + body.action;
        const now = Date.now();
        let s = state.get(key);
        if (!s || now - s.windowStart >= body.windowMs) s = { count: 0, windowStart: now };
        s.count++;
        state.set(key, s);
        const allowed = s.count <= body.maxCount;
        const retryAfter = allowed ? 0 : Math.ceil((s.windowStart + body.windowMs - now) / 1000);
        return new Response(JSON.stringify({ allowed, count: s.count, retryAfter }));
      },
    }),
  };
}

test('a true global cap blocks once the combined load across many DIFFERENT ips is excessive', async () => {
  const mod = await loadFn('rate-limit.js');
  const env = { MIUT_RL: fakeKv(), MIUT_BAN: fakeKv(), MIUT_RL_DO: fakeRlDo(), MIUT_ALLOWED_ORIGINS: '' };
  let lastStatus, lastBody;
  for (let i = 0; i < 301; i++) {
    const res = await mod.onRequestPost({ request: post(`198.51.100.${i % 250}`, { action: 'create' }), env });
    lastStatus = res.status; lastBody = await res.json();
  }
  assert.strictEqual(lastStatus, 429);
  assert.strictEqual(lastBody.reason, 'global_rate_limited');
  assert.ok(lastBody.retryAfter >= 1);
});

test('the global cap never fires on a single well-behaved ip (per-ip limit still governs that case)', async () => {
  const mod = await loadFn('rate-limit.js');
  const env = { MIUT_RL: fakeKv(), MIUT_BAN: fakeKv(), MIUT_RL_DO: fakeRlDo(), MIUT_ALLOWED_ORIGINS: '' };
  const res = await mod.onRequestPost({ request: post('203.0.113.9', { action: 'create' }), env });
  const body = await res.json();
  assert.strictEqual(body.allowed, true);
});

test('global limiter fails open (never blocks) if the Durable Object errors', async () => {
  const mod = await loadFn('rate-limit.js');
  const env = { MIUT_RL: fakeKv(), MIUT_BAN: fakeKv(), MIUT_ALLOWED_ORIGINS: '', MIUT_RL_DO: { idFromName: n => n, get: () => ({ fetch: async () => { throw new Error('DO down'); } }) } };
  const res = await mod.onRequestPost({ request: post('203.0.113.10', { action: 'create' }), env });
  const body = await res.json();
  assert.strictEqual(body.allowed, true, 'a failing global check must not itself block a request');
});

test('strike counting is routed through the Durable Object (atomic) when available, and still escalates correctly', async () => {
  const mod = await loadFn('rate-limit.js');
  const env = { MIUT_RL: fakeKv(), MIUT_BAN: fakeKv(), MIUT_RL_DO: fakeRlDo() };
  const r1 = await (await mod.onRequestPost({ request: post('203.0.113.60', { action: 'strike' }), env })).json();
  const r2 = await (await mod.onRequestPost({ request: post('203.0.113.60', { action: 'strike' }), env })).json();
  const r3 = await (await mod.onRequestPost({ request: post('203.0.113.60', { action: 'strike' }), env })).json();
  assert.strictEqual(r1.cooldown, 0);
  assert.strictEqual(r2.cooldown, 0);
  assert.strictEqual(r3.cooldown, 60, 'third strike within the window escalates into a cooldown, same as the KV-only path');
});

test('concurrent simultaneous strikes for the same token are not under-counted (the race the DO fixes)', async () => {
  const mod = await loadFn('rate-limit.js');
  const env = { MIUT_RL: fakeKv(), MIUT_BAN: fakeKv(), MIUT_RL_DO: fakeRlDo() };
  // Fire 3 strikes concurrently (not awaited one at a time) — a naive KV
  // get-then-put would have all three read count=0 and all write count=1.
  const results = await Promise.all([
    mod.onRequestPost({ request: post('203.0.113.61', { action: 'strike' }), env }).then(r => r.json()),
    mod.onRequestPost({ request: post('203.0.113.61', { action: 'strike' }), env }).then(r => r.json()),
    mod.onRequestPost({ request: post('203.0.113.61', { action: 'strike' }), env }).then(r => r.json()),
  ]);
  assert.ok(results.some(r => r.cooldown > 0), 'at least one of 3 concurrent strikes must see the escalation, proving none were lost to the race');
});
