'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = p => fs.readFileSync(path.join(__dirname, '..', p), 'utf8');
const lib = p => import(path.join(__dirname, '..', p));
const esbuild = require('esbuild');
const os = require('node:os');
async function loadMiddleware() {
  const out = esbuild.buildSync({ entryPoints: [path.join(__dirname, '..', 'functions', '_middleware.js')],
    bundle: true, format: 'esm', write: false, platform: 'node', target: 'es2020' });
  const f = path.join(os.tmpdir(), 'miut-origin-mw-' + process.pid + '.mjs');
  fs.writeFileSync(f, out.outputFiles[0].text);
  return import('file://' + f);
}

const URL_ = 'https://miutchat.pages.dev';
const req = (p, { method = 'GET', headers = {} } = {}) => new Request(URL_ + p, { method, headers });

test('the real site is allowed; look-alikes, previews, wrong scheme/port and null are not', async () => {
  const { originVerdict } = await lib('functions/_lib/origin-guard.js');
  const post = o => originVerdict(req('/api/analytics', { method: 'POST', headers: { Origin: o } }), {});
  assert.equal(post('https://miutchat.pages.dev').ok, true);
  assert.equal(post('HTTPS://MIUTCHAT.PAGES.DEV').ok, true, 'host is case-insensitive');
  for (const bad of [
    'https://evil.example', 'null', 'http://miutchat.pages.dev', 'https://miutchat.pages.dev:8443',
    'https://miutchat.pages.dev.evil.com', 'https://evilmiutchat.pages.dev', 'https://abc.miutchat.pages.dev',
    'https://miutchat.pages.dev@evil.com', 'chrome-extension://abcdef', 'not a url', '',
  ]) assert.equal(post(bad).ok, false, 'must reject Origin: ' + bad);
});

test('cross-origin preflights and cross-site subresource loads are rejected', async () => {
  const { originVerdict } = await lib('functions/_lib/origin-guard.js');
  assert.equal(originVerdict(req('/api/canary', { method: 'OPTIONS', headers: { Origin: 'https://evil.example' } }), {}).ok, false);
  assert.equal(originVerdict(req('/api/canary', { headers: { 'Sec-Fetch-Site': 'cross-site', 'Sec-Fetch-Dest': 'image' } }), {}).ok, false);
  assert.equal(originVerdict(req('/api/canary', { headers: { 'Sec-Fetch-Site': 'same-site' } }), {}).ok, false);
});

test('legitimate callers keep working: the app, a typed URL, the cleanup Action, uptime monitors, CSP reports', async () => {
  const { originVerdict } = await lib('functions/_lib/origin-guard.js');
  assert.equal(originVerdict(req('/api/config', { headers: { 'Sec-Fetch-Site': 'same-origin' } }), {}).ok, true, 'app GET');
  assert.equal(originVerdict(req('/api/config', { headers: { 'Sec-Fetch-Site': 'none' } }), {}).ok, true, 'typed URL (GET)');
  assert.equal(originVerdict(req('/api/cleanup', { method: 'POST', headers: { Authorization: 'Bearer x' } }), {}).ok, true, 'GitHub Action');
  assert.equal(originVerdict(req('/api/health'), {}).ok, true, 'uptime monitor (no headers, GET)');
  assert.equal(originVerdict(req('/api/csp-report', { method: 'POST' }), {}).ok, true, 'browser CSP report');
});

test('a write with no browser metadata and no credentials is refused; a typed-URL POST is refused', async () => {
  const { originVerdict } = await lib('functions/_lib/origin-guard.js');
  assert.equal(originVerdict(req('/api/analytics', { method: 'POST' }), {}).ok, false);
  assert.equal(originVerdict(req('/api/analytics', { method: 'POST', headers: { 'Sec-Fetch-Site': 'none' } }), {}).ok, false);
});

test('MIUT_ALLOWED_ORIGINS replaces the default (origins or bare hosts); localhost only in development', async () => {
  const { originVerdict } = await lib('functions/_lib/origin-guard.js');
  const p = (o, env) => originVerdict(req('/api/x', { method: 'POST', headers: { Origin: o } }), env).ok;
  assert.equal(p('https://chat.example.com', { MIUT_ALLOWED_ORIGINS: 'https://chat.example.com' }), true);
  assert.equal(p('https://chat.example.com', { MIUT_ALLOWED_ORIGINS: 'chat.example.com, other.example' }), true);
  assert.equal(p('https://miutchat.pages.dev', { MIUT_ALLOWED_ORIGINS: 'https://chat.example.com' }), false, 'explicit list replaces the default');
  assert.equal(p('http://localhost:8788', {}), false, 'no localhost in production');
  assert.equal(p('http://localhost:8788', { MIUT_ENV: 'production' }), false);
  assert.equal(p('http://localhost:8788', { MIUT_ENV: 'development' }), true);
  assert.equal(p('https://evil.example', { MIUT_ENV: 'development' }), false);
});

test('originGuard: enforce returns an uncacheable 403 with NO CORS headers; report/off let it through', async () => {
  const { originGuard } = await lib('functions/_lib/origin-guard.js');
  const bad = () => req('/api/analytics', { method: 'POST', headers: { Origin: 'https://evil.example' } });
  const res = originGuard(bad(), {});
  assert.equal(res.status, 403);
  assert.equal(res.headers.get('Cache-Control'), 'no-store');
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), null);
  assert.deepEqual(await res.json(), { error: 'forbidden_origin' });
  assert.equal(originGuard(bad(), { MIUT_ORIGIN_MODE: 'report' }), null);
  assert.equal(originGuard(bad(), { MIUT_ORIGIN_MODE: 'off' }), null);
  assert.equal(originGuard(req('/api/config', { headers: { 'Sec-Fetch-Site': 'same-origin' } }), {}), null);
});

test('the guard runs FIRST in the middleware, and API responses get hardened headers', () => {
  const mw = read('functions/_middleware.js');
  const iGuard = mw.indexOf('originGuard(request, env)');
  const iLimit = mw.indexOf('await apiRateLimit(request, path, env)');   // the call, not the function definition
  assert.ok(iGuard > -1 && iLimit > -1 && iGuard < iLimit, 'origin check must precede the rate limiter');
  assert.match(mw, /Cross-Origin-Resource-Policy/);
  assert.match(mw, /X-Content-Type-Options/);
});

test('no endpoint answers with a wildcard CORS header any more', () => {
  const dir = path.join(__dirname, '..', 'functions');
  const walk = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]);
  for (const f of walk(dir).filter(f => f.endsWith('.js'))) {
    assert.doesNotMatch(fs.readFileSync(f, 'utf8'), /Access-Control-Allow-Origin'?\s*:\s*'\*'/, f + ' must not allow every origin');
  }
});

test('canary: a cross-site request can never ban the visitor', () => {
  const src = read('functions/api/canary.js');
  assert.match(src, /Sec-Fetch-Site/);
  assert.match(src, /site === 'cross-site'/);
});

test('push: only real browser push services are ever POSTed to (SSRF guard)', async () => {
  const { isAllowedPushEndpoint: ok } = await lib('functions/_lib/push-endpoint.js');
  for (const good of [
    'https://fcm.googleapis.com/fcm/send/abc', 'https://updates.push.services.mozilla.com/wpush/v2/xyz',
    'https://web.push.apple.com/QGx', 'https://wns2-par02p.notify.windows.com/w/?token=abc',
    'https://android.googleapis.com/gcm/send/abc',
  ]) assert.equal(ok(good), true, good);
  for (const bad of [
    'http://fcm.googleapis.com/fcm/send/abc', 'https://evil.example/hook', 'https://fcm.googleapis.com.evil.com/x',
    'https://evilfcm.googleapis.com/x', 'https://notify.windows.com/x', 'https://127.0.0.1/x', 'https://localhost/x',
    'https://169.254.169.254/latest/meta-data', 'https://fcm.googleapis.com:8443/x', 'https://user:pw@fcm.googleapis.com/x',
    'file:///etc/passwd', 'javascript:alert(1)', '', null, undefined,
  ]) assert.equal(ok(bad), false, String(bad));
  const n = read('functions/api/notify.js');
  assert.match(n, /isAllowedPushEndpoint\(endpoint\)/, 'sendWebPush must check the endpoint');
  assert.match(n, /isAllowedPushEndpoint\(fields\.pushSubscription\.endpoint\)/, 'readMember must drop disallowed subscriptions');
});

test('MIDDLEWARE: a foreign page never reaches the endpoint; the real app, the cleanup Action and monitors do', async () => {
  const mw = await loadMiddleware();
  let reached = 0;
  const run = (path_, init) => mw.onRequest({
    request: new Request('https://miutchat.pages.dev' + path_, init), env: {},
    next: async () => { reached++; return new Response('ok', { status: 200 }); },
  });

  // 1) another website's JS POSTs to the analytics endpoint / pokes the canary → refused, handler never runs
  let r = await run('/api/analytics', { method: 'POST', headers: { Origin: 'https://evil.example', 'Sec-Fetch-Site': 'cross-site' }, body: '{}' });
  assert.equal(r.status, 403); assert.equal(reached, 0);
  r = await run('/api/canary', { headers: { 'Sec-Fetch-Site': 'cross-site', 'Sec-Fetch-Dest': 'empty' } });
  assert.equal(r.status, 403); assert.equal(reached, 0, 'a foreign fetch() must not be able to trigger the IP-ban canary');
  r = await run('/api/analytics', { method: 'OPTIONS', headers: { Origin: 'https://evil.example', 'Access-Control-Request-Method': 'POST' } });
  assert.equal(r.status, 403, 'cross-origin preflight refused');
  assert.equal(r.headers.get('Access-Control-Allow-Origin'), null);

  // 2) an anonymous scripted POST with no browser metadata and no credentials → refused
  r = await run('/api/analytics', { method: 'POST', body: '{}' });
  assert.equal(r.status, 403); assert.equal(reached, 0);

  // 3) the app itself, the GitHub cleanup Action (Bearer), and a monitor (GET, no headers) pass through
  r = await run('/api/analytics', { method: 'POST', headers: { Origin: 'https://miutchat.pages.dev', 'Sec-Fetch-Site': 'same-origin' }, body: '{}' });
  assert.equal(r.status, 200); assert.equal(reached, 1);
  r = await run('/api/cleanup', { method: 'POST', headers: { Authorization: 'Bearer secret' } });
  assert.equal(r.status, 200); assert.equal(reached, 2);
  r = await run('/api/health');
  assert.equal(r.status, 200); assert.equal(reached, 3);

  // 4) API responses are hardened (Pages _headers never applies to Functions)
  assert.equal(r.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(r.headers.get('Cross-Origin-Resource-Policy'), 'same-origin');
  assert.equal(r.headers.get('Referrer-Policy'), 'no-referrer');
});

test('MIDDLEWARE: MIUT_ORIGIN_MODE=report lets everything through (the safety valve), =off too', async () => {
  const mw = await loadMiddleware();
  for (const mode of ['report', 'off']) {
    let reached = 0;
    const r = await mw.onRequest({
      request: new Request('https://miutchat.pages.dev/api/analytics', { method: 'POST', headers: { Origin: 'https://evil.example' }, body: '{}' }),
      env: { MIUT_ORIGIN_MODE: mode }, next: async () => { reached++; return new Response('ok'); },
    });
    assert.equal(r.status, 200, mode); assert.equal(reached, 1, mode);
  }
});

test('static pages are never origin-checked (only /api/*)', async () => {
  const mw = await loadMiddleware();
  let reached = 0;
  const r = await mw.onRequest({ request: new Request('https://miutchat.pages.dev/landing.html', { headers: { Origin: 'https://evil.example' } }), env: {},
    next: async () => { reached++; return new Response('page'); } });
  assert.equal(reached, 1); assert.equal(r.status, 200);
});

/* ── Extra middleware attack variants (the loader and the core cases are defined above) ─────────────── */
const ctx = (reqInit, env = {}, nextRes = () => new Response('reached-handler', { status: 200 })) => {
  const state = { reached: false };
  return { state, c: { request: new Request(URL_ + (reqInit.path || '/api/analytics'), reqInit), env, next: async () => { state.reached = true; return nextRes(); } } };
};

test('middleware: a foreign website can never reach an API endpoint (the endpoint code does not run)', async () => {
  const mw = await loadMiddleware();
  for (const init of [
    { method: 'POST', headers: { Origin: 'https://evil.example', 'Sec-Fetch-Site': 'cross-site' }, body: '{}' },
    { method: 'POST', headers: { 'Content-Type': 'text/plain', Origin: 'null' }, body: '{}' },       // preflight-free "simple" POST
    { method: 'GET', path: '/api/canary', headers: { 'Sec-Fetch-Site': 'cross-site', 'Sec-Fetch-Dest': 'empty' } }, // fetch()-based ban attack
    { method: 'GET', path: '/api/config', headers: { 'Sec-Fetch-Site': 'cross-site' } },
    { method: 'OPTIONS', headers: { Origin: 'https://evil.example', 'Access-Control-Request-Method': 'POST' } },
  ]) {
    const { state, c } = ctx(init);
    const res = await mw.onRequest(c);
    assert.equal(res.status, 403, JSON.stringify(init.headers));
    assert.equal(state.reached, false, 'endpoint must not run for a foreign origin');
    assert.equal(res.headers.get('Access-Control-Allow-Origin'), null);
    assert.equal(res.headers.get('Cross-Origin-Resource-Policy'), 'same-origin');
  }
});

test('middleware: the real site gets through, and API responses carry the hardened headers', async () => {
  const mw = await loadMiddleware();
  const { state, c } = ctx({ method: 'POST', headers: { Origin: URL_, 'Sec-Fetch-Site': 'same-origin' }, body: '{}' });
  const res = await mw.onRequest(c);
  assert.equal(state.reached, true);
  assert.equal(await res.text(), 'reached-handler');
  assert.equal(res.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(res.headers.get('Cross-Origin-Resource-Policy'), 'same-origin');
  assert.equal(res.headers.get('Referrer-Policy'), 'no-referrer');
});

