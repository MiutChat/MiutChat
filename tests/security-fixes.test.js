'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const esbuild = require('esbuild');
const read = p => fs.readFileSync(path.join(__dirname, '..', p), 'utf8');
const imp = p => import(path.join(__dirname, '..', p));

/* ───────────────────────── CSP report endpoint ───────────────────────── */
async function postReport(body, { contentType = 'application/csp-report', headers = {}, env = {} } = {}) {
  const mod = await imp('functions/api/csp-report.js');
  const logs = []; const orig = console.log; console.log = (...a) => logs.push(a);
  try {
    const res = await mod.onRequestPost({ request: new Request('https://miutchat.pages.dev/api/csp-report', { method: 'POST', headers: { 'Content-Type': contentType, ...headers }, body: typeof body === 'string' ? body : JSON.stringify(body) }), env });
    return { res, logs: logs.filter(l => l[0] === '[CSP-REPORT]').map(l => JSON.parse(l[1])) };
  } finally { console.log = orig; }
}
const legacy = (o = {}) => ({ 'csp-report': { 'document-uri': 'https://miutchat.pages.dev/', 'blocked-uri': 'https://evil.example/x.js', 'effective-directive': 'script-src-elem', 'violated-directive': 'script-src', 'original-policy': 'default-src \'self\'; …', disposition: 'report', 'line-number': 12, 'source-file': 'https://miutchat.pages.dev/app.min.js', ...o } });

test('CSP report: a normal violation becomes ONE compact log line and a 204', async () => {
  const { res, logs } = await postReport(legacy({ 'blocked-uri': 'https://a-unique-host-1.example/x.js' }));
  assert.equal(res.status, 204);
  assert.equal(logs.length, 1);
  assert.deepEqual(Object.keys(logs[0]).sort(), ['blocked', 'country', 'directive', 'disposition', 'document', 'line', 'referrer', 'source', 'ts']);
  assert.equal(logs[0].directive, 'script-src-elem');
  assert.equal(logs[0].blocked, 'https://a-unique-host-1.example/x.js');
});

test('CSP report privacy: query strings and fragments (e.g. an invite #j=…) never reach the log; policy text is dropped', async () => {
  const { logs } = await postReport(legacy({ 'document-uri': 'https://miutchat.pages.dev/?room=SECRET#j=INVITETAG', 'referrer': 'https://other.example/a?token=abc#frag', 'blocked-uri': 'https://a-unique-host-2.example/p?x=1&y=2#z' }));
  const text = JSON.stringify(logs);
  assert.doesNotMatch(text, /SECRET|INVITETAG|token=abc|frag|x=1|original-policy|default-src/);
  assert.equal(logs[0].document, 'https://miutchat.pages.dev/');
  assert.equal(logs[0].blocked, 'https://a-unique-host-2.example/p');
});

test('CSP report: the modern Reporting API format (array) is understood too', async () => {
  const body = [{ type: 'csp-violation', url: 'https://miutchat.pages.dev/', body: { blockedURL: 'https://a-unique-host-3.example/s.js', effectiveDirective: 'script-src-elem', documentURL: 'https://miutchat.pages.dev/x?y=1', disposition: 'report', lineNumber: 7 } },
                { type: 'deprecation', body: { id: 'x' } }];
  const { logs } = await postReport(body, { contentType: 'application/reports+json' });
  assert.equal(logs.length, 1);
  assert.equal(logs[0].blocked, 'https://a-unique-host-3.example/s.js');
  assert.equal(logs[0].document, 'https://miutchat.pages.dev/x');
});

test('CSP report: browser-extension noise is dropped, but inline/eval violations (real signals) are kept', async () => {
  assert.equal((await postReport(legacy({ 'blocked-uri': 'chrome-extension://abc/inject.js' }))).logs.length, 0);
  assert.equal((await postReport(legacy({ 'blocked-uri': 'inline', 'source-file': 'moz-extension://abc/x.js' }))).logs.length, 0);
  assert.equal((await postReport(legacy({ 'blocked-uri': 'inline', 'effective-directive': 'script-src-elem', 'document-uri': 'https://miutchat.pages.dev/inline-test' }))).logs.length, 1, 'inline script on OUR page must be reported');
  assert.equal((await postReport(legacy({ 'blocked-uri': 'eval', 'effective-directive': 'script-src', 'document-uri': 'https://miutchat.pages.dev/eval-test' }))).logs.length, 1);
});

test('CSP report: repeats are logged once a minute; garbage, oversize and empty reports never throw and always answer 204', async () => {
  const same = legacy({ 'blocked-uri': 'https://a-unique-host-4.example/r.js' });
  assert.equal((await postReport(same)).logs.length, 1);
  assert.equal((await postReport(same)).logs.length, 0, 'same violation again within a minute is suppressed');
  for (const bad of ['{not json', '', 'null', '[]', '{}', '"str"', '[1,2,3]']) {
    const r = await postReport(bad); assert.equal(r.res.status, 204, JSON.stringify(bad)); assert.equal(r.logs.length, 0);
  }
  const big = await postReport(legacy(), { headers: { 'Content-Length': '999999' } });
  assert.equal(big.res.status, 204); assert.equal(big.logs.length, 0);
  const many = await postReport(Array.from({ length: 20 }, (_, i) => legacy({ 'blocked-uri': `https://a-unique-host-5-${i}.example/` })));
  assert.ok(many.logs.length <= 5, 'at most 5 entries per report');
});

test('CSP report: the alert webhook gets only the sanitised summary', async () => {
  const sent = []; const f = globalThis.fetch; globalThis.fetch = async (u, o) => { sent.push({ u, o }); return new Response('ok'); };
  try {
    await postReport(legacy({ 'blocked-uri': 'https://a-unique-host-6.example/w.js?secret=1#h' }), { env: { CANARY_ALERT_URL: 'https://hooks.example/x' } });
  } finally { globalThis.fetch = f; }
  assert.equal(sent.length, 1);
  assert.doesNotMatch(sent[0].o.body, /secret=1|#h/);
});

test('the CSP header really points browsers at this endpoint, and the origin guard lets browser reports through', async () => {
  assert.match(read('public/_headers'), /report-uri \/api\/csp-report/);
  const { originVerdict } = await imp('functions/_lib/origin-guard.js');
  assert.equal(originVerdict(new Request('https://miutchat.pages.dev/api/csp-report', { method: 'POST' }), {}).ok, true);
});

/* ───────────────────────── /api/flag: reporters cannot outnumber IPs ───────────────────────── */
function fakeKv() { const m = new Map(); return { get: async k => m.has(k) ? m.get(k) : null, put: async (k, v) => { m.set(k, v); } }; }
async function flag(env, { ip, from, category = 'threat', room = 'rAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA1', doc = 'doc12345' }) {
  const mod = await imp('functions/api/flag.js');
  const res = await mod.onRequest({ env, request: new Request('https://miutchat.pages.dev/api/flag', { method: 'POST', headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': ip }, body: JSON.stringify({ roomId: room, docId: doc, category, from }) }) });
  return res.json();
}

test('flag: ONE person with ONE IP and two invented identities can no longer hide a message (sensitive category)', async () => {
  const env = { MIUT_KV: fakeKv() };
  assert.equal((await flag(env, { ip: '203.0.113.5', from: 'fake-user-1' })).hidden, false);
  assert.equal((await flag(env, { ip: '203.0.113.5', from: 'fake-user-2' })).hidden, false, 'a second invented identity from the same IP must add nothing');
  assert.equal((await flag(env, { ip: '203.0.113.5', from: 'fake-user-3' })).hidden, false);
});

test('flag: two genuinely different IPs still hide a sensitive message; non-sensitive needs three', async () => {
  const env = { MIUT_KV: fakeKv() };
  assert.equal((await flag(env, { ip: '203.0.113.5', from: 'a' })).hidden, false);
  assert.equal((await flag(env, { ip: '198.51.100.7', from: 'b' })).hidden, true);
  const env2 = { MIUT_KV: fakeKv() };
  const h = o => flag(env2, { category: 'hate', room: 'rBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB2', doc: 'doc22222', ...o });
  assert.equal((await h({ ip: '203.0.113.5', from: 'a' })).hidden, false);
  assert.equal((await h({ ip: '198.51.100.7', from: 'b' })).hidden, false);
  assert.equal((await h({ ip: '198.51.100.7', from: 'c' })).hidden, false, 'same IP twice is still two votes at most');
  assert.equal((await h({ ip: '192.0.2.44', from: 'd' })).hidden, true);
});

test('flag: replaying the same report does not count twice', async () => {
  const env = { MIUT_KV: fakeKv() };
  for (let i = 0; i < 4; i++) assert.equal((await flag(env, { ip: '203.0.113.9', from: 'same' })).hidden, false);
});

/* ───────────────────────── /access brute force + endpoint coverage ───────────────────────── */
async function loadMiddleware() {
  const out = esbuild.buildSync({ entryPoints: [path.join(__dirname, '..', 'functions', '_middleware.js')], bundle: true, format: 'esm', write: false, platform: 'node', target: 'es2020' });
  const f = path.join(os.tmpdir(), 'miut-sec-mw-' + process.pid + '.mjs');
  fs.writeFileSync(f, out.outputFiles[0].text);
  return import('file://' + f);
}
test('/access (the admin-secret endpoint) is rate limited: guessing is slowed per IP, a correct key still works within the limit', async () => {
  const mw = await loadMiddleware();
  const env = { ADMIN_ACCESS: 'correct-horse-battery-staple-123', MIUT_KV: fakeKv() };
  const hit = key => mw.onRequest({ env, next: async () => new Response('app'), request: new Request('https://miutchat.pages.dev/access?key=' + key, { headers: { 'CF-Connecting-IP': '203.0.113.77' } }) });
  const statuses = [];
  for (let i = 0; i < 8; i++) statuses.push((await hit('wrong' + i)).status);
  assert.deepEqual(statuses.slice(0, 5), [401, 401, 401, 401, 401]);
  assert.ok(statuses.slice(5).every(s => s === 429), 'after the burst, guesses are refused: ' + statuses);
  // a different client is unaffected, and the right key still logs in
  const ok = await mw.onRequest({ env, next: async () => new Response('app'), request: new Request('https://miutchat.pages.dev/access?key=' + env.ADMIN_ACCESS, { headers: { 'CF-Connecting-IP': '198.51.100.99' } }) });
  assert.equal(ok.status, 302);
  assert.match(ok.headers.get('Set-Cookie'), /HttpOnly; Secure; SameSite=Strict/);
});

test('every /api endpoint has an EXPLICIT rate-limit rule (a new endpoint cannot ship unlimited by accident)', () => {
  const mw = read('functions/_middleware.js');
  const files = fs.readdirSync(path.join(__dirname, '..', 'functions/api')).filter(f => f.endsWith('.js')).map(f => f.replace(/\.js$/, ''));
  assert.ok(files.length >= 10);
  for (const f of files) assert.match(mw, new RegExp(`p: '/api/${f}'`), `/api/${f} has no explicit rate-limit rule`);
  assert.match(mw, /p: '\/access'/);
  assert.doesNotMatch(mw, /validate-room/);
});

test('every endpoint is actually used: by the client, or by a documented external caller that is really wired up', () => {
  const walk = d => fs.readdirSync(d, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walk(path.join(d, e.name)) : [path.join(d, e.name)]);
  const clientSrc = walk(path.join(__dirname, '..', 'src')).filter(f => f.endsWith('.js') || f.endsWith('.html')).map(f => fs.readFileSync(f, 'utf8')).join('\n');
  const external = {
    canary:       () => /\/api\/canary\s+302/.test(read('public/_redirects')),             // scanner honeypot (redirects)
    'csp-report': () => /report-uri \/api\/csp-report/.test(read('public/_headers')),      // browsers, via the CSP header
    cleanup:      () => /CLEANUP_URL/.test(read('.github/workflows/cleanup.yml')),          // GitHub scheduled workflow
    health:       () => /api\/health/.test(read('README.md')),                              // external uptime monitors (documented)
  };
  for (const f of fs.readdirSync(path.join(__dirname, '..', 'functions/api')).filter(f => f.endsWith('.js')).map(f => f.replace(/\.js$/, ''))) {
    const byClient = clientSrc.includes('api/' + f);
    const byExternal = external[f] && external[f]();
    assert.ok(byClient || byExternal, `/api/${f} is not called by anything — dead endpoint (or its external wiring is missing)`);
  }
});

/* ───────────────────────── honeypot redirects ───────────────────────── */
test('_redirects only sends scanner-only paths to the canary, and never touches a real route', () => {
  const lines = read('public/_redirects').split('\n').filter(l => l.trim() && !l.startsWith('#'));
  assert.ok(lines.length >= 5 && lines.length <= 100, 'Pages allows at most 100 static redirects');
  const real = ['/', '/index.html', '/privacy', '/terms', '/about', '/landing', '/404', '/access', '/robots.txt', '/sitemap.xml', '/manifest.webmanifest', '/sw.js', '/offline.html'];
  // Clean-URL aliases (200 = a REWRITE, serving an existing dist/ file's bytes
  // while the address bar keeps the clean path) are the one legitimate kind of
  // non-honeypot rule here; everything else must still be an honeypot line.
  const CLEAN_URL_ALIASES = { '/create': '/create.html', '/enter': '/enter.html' };
  for (const l of lines) {
    const [src, dst, status] = l.trim().split(/\s+/);
    assert.ok(src.startsWith('/') && !src.includes('**'));
    assert.ok(!src.slice(0, -1).includes('*') , 'a splat may only be at the end');
    if (Object.prototype.hasOwnProperty.call(CLEAN_URL_ALIASES, src)) {
      assert.equal(dst, CLEAN_URL_ALIASES[src]);
      assert.equal(status, '200', `${src} must be a rewrite (200), not a redirect, so the address bar stays clean`);
      continue;
    }
    assert.equal(dst, '/api/canary'); assert.equal(status, '302');
    assert.ok(!real.includes(src) && !src.startsWith('/api/') && !src.startsWith('/privacy') && !src.startsWith('/assets'), src);
  }
});

/* ───────────────────────── rules ───────────────────────── */
test('rules: the room-create cooldown now REQUIRES the same batch to write quota/{uid} (cannot be skipped via direct SDK/REST)', () => {
  const rules = read('config/firestore.rules');
  const i = rules.indexOf('match /rooms/{roomCode}');
  const create = rules.slice(rules.indexOf('allow create', i), rules.indexOf('allow update', i));
  assert.match(create, /getAfter\(\/databases\/\$\(database\)\/documents\/quota\/\$\(request\.auth\.uid\)\)\.data\.lastRoomCreatedAt == request\.time/);
  assert.match(create, /!exists\(\/databases\/\$\(database\)\/documents\/quota/);
  assert.match(create, /duration\.value\(60, 's'\)/);
  assert.match(rules, /match \/quota\/\{uid\}/, 'the quota block the batch writes to must stay');
  const open = (rules.match(/\{/g) || []).length, close = (rules.match(/\}/g) || []).length;
  assert.equal(open, close, 'rules braces must balance');
});

/* ───────────────────────── dead code is gone and stays gone ───────────────────────── */
test('removed dead mechanisms stay removed', () => {
  const app = read('src/app/app.js'), sec = read('src/core/security.js');
  for (const n of ['_signSession', '_verifySession', '_initSessionHmac', '_sessionHmacKey', '_seenDocIds', '_lastEpochRotate']) assert.doesNotMatch(app, new RegExp('(?<![\\w$.])' + n + '(?![\\w$])'), n);
  assert.doesNotMatch(sec, /_spDevtoolsSize/);
  assert.doesNotMatch(read('functions/_lib/usage-ledger.js'), /shiftDay/);
  assert.equal(fs.existsSync(path.join(__dirname, '..', 'functions/api/validate-room.js')), false);
  assert.doesNotMatch(read('scripts/build.js'), /screen-guard|validate-room/);
  assert.match(app, /_registerCanary/, 'the live canary-injection detector must remain');
});

test('every script the build is told to minify actually exists', () => {
  const b = read('scripts/build.js');
  const names = [...b.matchAll(/\['([A-Za-z0-9_.\/-]+\.js)',\s*'[^']+\.js',/g)].map(m => m[1]);
  const have = new Set(); (function w(d) { for (const e of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, e.name); e.isDirectory() ? w(p) : have.add(e.name); } })(path.join(__dirname, '..', 'src'));
  assert.ok(names.length >= 10);
  for (const n of names) assert.ok(have.has(path.basename(n)), `build.js lists ${n} but no such source file exists`);
});

/* ───────────────────────── idempotent send ───────────────────────── */
const app = read('src/app/app.js');
const sfn = app.slice(app.indexOf('async function _setOnce'), app.indexOf('function _retrySendFailed'));
const setOnce = new Function(sfn + '\nreturn _setOnce;')();
function fakeRef({ exists = false, getThrows = false } = {}) {
  const calls = { get: 0, set: 0 };
  return { calls, id: 'abc', get: async () => { calls.get++; if (getThrows) throw new Error('offline'); return { exists }; }, set: async () => { calls.set++; } };
}
test('send: the first attempt writes once; a retry whose earlier attempt actually reached the server writes NOTHING (no duplicate)', async () => {
  const first = fakeRef(); await setOnce(first, {}, false);
  assert.deepEqual(first.calls, { get: 0, set: 1 });
  const already = fakeRef({ exists: true }); assert.equal(await setOnce(already, {}, true), already);
  assert.deepEqual(already.calls, { get: 1, set: 0 }, 'the message exists already — a second write would be a duplicate');
  const missing = fakeRef({ exists: false }); await setOnce(missing, {}, true);
  assert.deepEqual(missing.calls, { get: 1, set: 1 });
  const offline = fakeRef({ getThrows: true }); await setOnce(offline, {}, true);
  assert.deepEqual(offline.calls, { get: 1, set: 1 }, 'if existence cannot be checked, still try to send');
});
test('send: the document id is chosen once at first send and reused by every retry (never add())', () => {
  const body = app.slice(app.indexOf('async function sendMessage'), app.indexOf('/** Common failure path'));
  assert.match(body, /\.collection\('messages'\)\.doc\(\);/);
  assert.match(body, /_pendingMsgRefs\.set\(_localId, _msgRef\)/);
  assert.match(body, /_setOnce\(_msgRef, msgData, false\)/);
  assert.doesNotMatch(body, /\.collection\('messages'\)\.add\(msgData\)/);
  const retry = app.slice(app.indexOf('function _retrySendFailed'), app.indexOf('async function sendSys'));
  assert.match(retry, /_pendingMsgRefs\.get\(localId\)/);
  assert.match(retry, /_setOnce\(_ref, msgData, true\)/);
  assert.doesNotMatch(retry, /\.add\(/);
});
