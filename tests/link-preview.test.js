'use strict';
// functions/api/link-preview.js — server-side link preview fetcher. Covers the
// SSRF hardening (the whole reason this exists as a server endpoint rather than
// a client-side fetch): blocked hostnames/IP ranges, redirect-chain re-checking,
// redirect caps, content-type gating, metadata extraction, and that it shares
// the same DO-backed per-IP rate limiting as room create/enter.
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

function post(body, originHeader = 'https://miutchat.pages.dev') {
  return new Request('https://miutchat.pages.dev/api/link-preview', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'Origin': originHeader, 'CF-Connecting-IP': '203.0.113.50' },
    body: JSON.stringify(body),
  });
}

function withFetch(fn, run) {
  const real = globalThis.fetch;
  globalThis.fetch = fn;
  return run().finally(() => { globalThis.fetch = real; });
}

const htmlPage = ({ title = 'A Title', description = 'A description', image = 'https://good.example/pic.png', siteName = 'Good Site' } = {}) => `<!doctype html><html><head>
  <title>Plain Title</title>
  <meta property="og:title" content="${title}">
  <meta property="og:description" content="${description}">
  <meta property="og:image" content="${image}">
  <meta property="og:site_name" content="${siteName}">
</head><body>hello</body></html>`;

test('blocks disallowed protocols (ftp:, data:, javascript:)', async () => {
  const mod = await loadFn('link-preview.js');
  for (const url of ['ftp://good.example/x', 'data:text/html,hi', 'javascript:alert(1)']) {
    const res = await mod.onRequestPost({ request: post({ url }), env: {} });
    const body = await res.json();
    assert.equal(body.ok, false);
  }
});

test('blocks private/loopback/link-local IPv4 literals', async () => {
  const mod = await loadFn('link-preview.js');
  for (const host of ['127.0.0.1', '10.1.2.3', '192.168.1.5', '169.254.169.254', '172.16.0.1', '0.0.0.0']) {
    const res = await mod.onRequestPost({ request: post({ url: `http://${host}/` }), env: {} });
    const body = await res.json();
    assert.equal(body.ok, false, host);
    assert.equal(body.reason, 'blocked_host', host);
  }
});

test('blocks loopback/unique-local/link-local IPv6 literals and localhost-style hostnames', async () => {
  const mod = await loadFn('link-preview.js');
  for (const url of ['http://[::1]/', 'http://[fc00::1]/', 'http://[fe80::1]/', 'http://localhost/', 'http://my-box.local/', 'http://svc.internal/']) {
    const res = await mod.onRequestPost({ request: post({ url }), env: {} });
    const body = await res.json();
    assert.equal(body.ok, false, url);
  }
});

test('a safe public URL returns extracted og:title/description/image/site_name', async () => {
  const mod = await loadFn('link-preview.js');
  await withFetch(
    async () => new Response(htmlPage(), { status: 200, headers: { 'Content-Type': 'text/html; charset=utf-8' } }),
    async () => {
      const res = await mod.onRequestPost({ request: post({ url: 'https://good.example/article' }), env: {} });
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(body.title, 'A Title');
      assert.equal(body.description, 'A description');
      assert.equal(body.image, 'https://good.example/pic.png');
      assert.equal(body.siteName, 'Good Site');
    },
  );
});

test('falls back to <title> when there is no og:title', async () => {
  const mod = await loadFn('link-preview.js');
  const html = '<!doctype html><html><head><title>Fallback Title</title></head><body>hi</body></html>';
  await withFetch(
    async () => new Response(html, { status: 200, headers: { 'Content-Type': 'text/html' } }),
    async () => {
      const res = await mod.onRequestPost({ request: post({ url: 'https://good.example/' }), env: {} });
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(body.title, 'Fallback Title');
    },
  );
});

test('follows a safe redirect chain and extracts metadata from the final page', async () => {
  const mod = await loadFn('link-preview.js');
  let calls = 0;
  await withFetch(
    async (url) => {
      calls++;
      if (String(url).includes('/start')) {
        return new Response(null, { status: 302, headers: { Location: 'https://good.example/final' } });
      }
      return new Response(htmlPage({ title: 'Final Page' }), { status: 200, headers: { 'Content-Type': 'text/html' } });
    },
    async () => {
      const res = await mod.onRequestPost({ request: post({ url: 'https://good.example/start' }), env: {} });
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(body.title, 'Final Page');
      assert.equal(calls, 2);
    },
  );
});

test('a redirect into a blocked host is refused — SSRF cannot hide behind a safe first hop', async () => {
  const mod = await loadFn('link-preview.js');
  await withFetch(
    async () => new Response(null, { status: 302, headers: { Location: 'http://169.254.169.254/latest/meta-data/' } }),
    async () => {
      const res = await mod.onRequestPost({ request: post({ url: 'https://good.example/redirect-me' }), env: {} });
      const body = await res.json();
      assert.equal(body.ok, false);
      assert.equal(body.reason, 'blocked_host');
    },
  );
});

test('a redirect chain longer than the cap is refused', async () => {
  const mod = await loadFn('link-preview.js');
  let n = 0;
  await withFetch(
    async () => { n++; return new Response(null, { status: 302, headers: { Location: `https://good.example/hop${n}` } }); },
    async () => {
      const res = await mod.onRequestPost({ request: post({ url: 'https://good.example/start' }), env: {} });
      const body = await res.json();
      assert.equal(body.ok, false);
      assert.equal(body.reason, 'too_many_redirects');
    },
  );
});

test('non-HTML responses are rejected', async () => {
  const mod = await loadFn('link-preview.js');
  await withFetch(
    async () => new Response('{"not":"html"}', { status: 200, headers: { 'Content-Type': 'application/json' } }),
    async () => {
      const res = await mod.onRequestPost({ request: post({ url: 'https://good.example/api.json' }), env: {} });
      const body = await res.json();
      assert.equal(body.ok, false);
      assert.equal(body.reason, 'not_html');
    },
  );
});

test('a 404/upstream error is reported without a 5xx from this endpoint itself', async () => {
  const mod = await loadFn('link-preview.js');
  await withFetch(
    async () => new Response('nope', { status: 404, headers: { 'Content-Type': 'text/html' } }),
    async () => {
      const res = await mod.onRequestPost({ request: post({ url: 'https://good.example/missing' }), env: {} });
      assert.notEqual(res.status, 500);
      const body = await res.json();
      assert.equal(body.ok, false);
    },
  );
});

test('an og:image on a blocked host is stripped rather than passed through', async () => {
  const mod = await loadFn('link-preview.js');
  await withFetch(
    async () => new Response(htmlPage({ image: 'http://169.254.169.254/evil.png' }), { status: 200, headers: { 'Content-Type': 'text/html' } }),
    async () => {
      const res = await mod.onRequestPost({ request: post({ url: 'https://good.example/' }), env: {} });
      const body = await res.json();
      assert.equal(body.ok, true);
      assert.equal(body.image, '');
    },
  );
});

test('rate limiting is enforced per-IP via the Durable Object, same as room create/enter', async () => {
  const mod = await loadFn('link-preview.js');
  const state = new Map();
  const fakeRlDo = {
    idFromName: n => n,
    get: id => ({
      fetch: async (_url, init) => {
        const body = JSON.parse(init.body);
        const key = id + ':' + body.action;
        let s = state.get(key) || { count: 0 };
        s.count++;
        state.set(key, s);
        return new Response(JSON.stringify({ allowed: s.count <= body.maxCount, count: s.count, retryAfter: s.count <= body.maxCount ? 0 : 30 }));
      },
    }),
  };
  await withFetch(
    async () => new Response(htmlPage(), { status: 200, headers: { 'Content-Type': 'text/html' } }),
    async () => {
      let lastBody, lastStatus;
      for (let i = 0; i < 21; i++) {
        const res = await mod.onRequestPost({ request: post({ url: 'https://good.example/' }), env: { MIUT_RL_DO: fakeRlDo } });
        lastStatus = res.status; lastBody = await res.json();
      }
      assert.equal(lastStatus, 429);
      assert.equal(lastBody.reason, 'rate_limited');
    },
  );
});

test('OPTIONS preflight responds 204 with CORS headers', async () => {
  const mod = await loadFn('link-preview.js');
  const res = await mod.onRequestOptions({ request: post({}), env: {} });
  assert.equal(res.status, 204);
  assert.ok(res.headers.get('Access-Control-Allow-Methods').includes('POST'));
});

test('malformed JSON body and missing url are rejected cleanly, not with a 5xx', async () => {
  const mod = await loadFn('link-preview.js');
  const badJson = new Request('https://miutchat.pages.dev/api/link-preview', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{not json' });
  const r1 = await mod.onRequestPost({ request: badJson, env: {} });
  assert.equal((await r1.json()).ok, false);
  const r2 = await mod.onRequestPost({ request: post({}), env: {} });
  assert.equal((await r2.json()).ok, false);
});
