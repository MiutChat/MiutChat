'use strict';
// Firebase App Check is OPT-IN and OFF by default. These tests run the real activation code from db-manager.js against a fake
// Firebase SDK, and the real /api/config handler, so "nothing happens unless you configure it" is proven, not assumed.
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const read = p => fs.readFileSync(path.join(__dirname, '..', p), 'utf8');
const db = read('src/core/db-manager.js');

const a = db.indexOf('const _appCheckDone = new Set();');
const b = db.indexOf('const _DB_CONFIGS = window.__MIUT_DB_CONFIGS__');
assert.ok(a > -1 && b > a, 'App Check block not found');
const block = db.slice(a, b);

function sandbox({ appcheck, hostname = 'miutchat.pages.dev', hasSdk = true, throwOnActivate = false } = {}) {
  const calls = { activate: [], providers: [], warns: [], appCheckFor: [] };
  class V3 { constructor(k) { this.kind = 'v3'; this.key = k; calls.providers.push(this); } }
  class Ent { constructor(k) { this.kind = 'enterprise'; this.key = k; calls.providers.push(this); } }
  const firebase = hasSdk ? Object.assign(
    app => { calls.appCheckFor.push(app.name); return { activate: (p, auto) => { if (throwOnActivate) throw new Error('boom'); calls.activate.push({ app: app.name, provider: p, auto }); } }; },
    { appCheck: undefined }) : undefined;
  if (firebase) { firebase.appCheck = firebase; firebase.appCheck.ReCaptchaV3Provider = V3; firebase.appCheck.ReCaptchaEnterpriseProvider = Ent; }
  const self_ = {};
  const ctx = { window: { __MIUT_APPCHECK__: appcheck }, firebase, location: { hostname }, self: self_, _sysConsole: { warn: (...a) => calls.warns.push(a.join(' ')) } };
  vm.createContext(ctx);
  vm.runInContext(block + '\n;this.__fn = _activateAppCheck;', ctx);
  return { run: app => ctx.__fn(app), calls, self: self_ };
}

test('OFF by default: nothing configured → no provider is created, no token requested, no SDK call at all', () => {
  const s = sandbox({ appcheck: undefined });
  s.run({ name: 'miut-db0' }); s.run({ name: 'miut-db1' });
  assert.equal(s.calls.activate.length, 0);
  assert.equal(s.calls.providers.length, 0);
  assert.equal(s.calls.appCheckFor.length, 0, 'firebase.appCheck() must not even be called');
  assert.equal(s.calls.warns.length, 0, 'and it must be silent');
});

test('a malformed or empty config also stays OFF', () => {
  for (const cfg of [null, {}, { siteKey: '' }, { provider: 'v3' }]) {
    const s = sandbox({ appcheck: cfg }); s.run({ name: 'x' });
    assert.equal(s.calls.activate.length, 0, JSON.stringify(cfg));
  }
});

test('configured → activates the ENTERPRISE (Fraud Defense) provider by default, once per shard app, with auto-refresh', () => {
  const s = sandbox({ appcheck: { siteKey: 'K'.repeat(40) } });
  s.run({ name: 'miut-db0' }); s.run({ name: 'miut-db1' }); s.run({ name: 'miut-db0' });   // db0 twice
  assert.deepEqual(s.calls.activate.map(c => c.app), ['miut-db0', 'miut-db1']);
  assert.ok(s.calls.activate.every(c => c.provider.kind === 'enterprise' && c.provider.key === 'K'.repeat(40) && c.auto === true));
});

test('provider "v3" selects the (deprecated) reCAPTCHA Classic provider only when explicitly asked', () => {
  const s = sandbox({ appcheck: { siteKey: 'K'.repeat(40), provider: 'v3' } }); s.run({ name: 'a' });
  assert.equal(s.calls.activate[0].provider.kind, 'v3');
});

test('it can never break the app: SDK missing, provider missing, or activate() throwing are all swallowed', () => {
  const noSdk = sandbox({ appcheck: { siteKey: 'K'.repeat(40) }, hasSdk: false });
  assert.doesNotThrow(() => noSdk.run({ name: 'a' }));
  const boom = sandbox({ appcheck: { siteKey: 'K'.repeat(40) }, throwOnActivate: true });
  assert.doesNotThrow(() => boom.run({ name: 'a' }));
  assert.match(boom.calls.warns[0], /App Check init skipped for a/);
});

test('debug-token mode is for localhost only, never on the real host', () => {
  const prod = sandbox({ appcheck: { siteKey: 'K'.repeat(40) } }); prod.run({ name: 'a' });
  assert.equal(prod.self.FIREBASE_APPCHECK_DEBUG_TOKEN, undefined);
  const local = sandbox({ appcheck: { siteKey: 'K'.repeat(40) }, hostname: 'localhost' }); local.run({ name: 'a' });
  assert.equal(local.self.FIREBASE_APPCHECK_DEBUG_TOKEN, true);
});

test('no reCAPTCHA site key is hard-coded in the client any more', () => {
  assert.doesNotMatch(db, /6L[0-9A-Za-z_-]{30,}/);
  assert.doesNotMatch(db, /const RECAPTCHA_SITE_KEY/);
});

test('/api/config only mentions App Check when APPCHECK_SITE_KEY is set (and sanitises the provider)', async () => {
  const mod = await import(path.join(__dirname, '..', 'functions/api/config.js'));
  const call = async env => (await (await mod.onRequest({ request: new Request('https://miutchat.pages.dev/api/config'), env })).json());
  const base = { FIREBASE_API_KEY: 'A'.repeat(39), FIREBASE_PROJECT_ID: 'p', FIREBASE_AUTH_DOMAIN: 'p.firebaseapp.com', FIREBASE_APP_ID: '1:2:web:3' };
  assert.equal('appCheck' in await call(base), false, 'unset → field absent');
  assert.equal('appCheck' in await call({ ...base, APPCHECK_SITE_KEY: 'short' }), false, 'malformed → absent');
  assert.deepEqual((await call({ ...base, APPCHECK_SITE_KEY: 'K'.repeat(40) })).appCheck, { siteKey: 'K'.repeat(40), provider: 'enterprise' });
  assert.equal((await call({ ...base, APPCHECK_SITE_KEY: 'K'.repeat(40), APPCHECK_PROVIDER: 'V3' })).appCheck.provider, 'v3');
  assert.equal((await call({ ...base, APPCHECK_SITE_KEY: 'K'.repeat(40), APPCHECK_PROVIDER: 'anything' })).appCheck.provider, 'enterprise');
});

test('client reads it only from /api/config, only when it carries a real-looking site key', () => {
  assert.match(db, /data\.appCheck && typeof data\.appCheck\.siteKey === 'string' && data\.appCheck\.siteKey\.length >= 20/);
  assert.match(db, /_activateAppCheck\(app\);/);
});
