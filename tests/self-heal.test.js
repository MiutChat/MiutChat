'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const H = require('../src/core/self-heal.js');

const fb  = (code, message) => Object.assign(new Error(message || code), { code });
const dom = (name, message) => { const e = new Error(message || name); e.name = name; return e; };

test('every classification is human-readable and never exposes raw SDK text', () => {
  const samples = [
    fb('unavailable', 'Could not reach Cloud Firestore backend. Connection failed 1 times.'),
    fb('auth/network-request-failed', 'A network error (such as timeout) has occurred'),
    fb('permission-denied', 'Missing or insufficient permissions.'),
    fb('resource-exhausted', 'Quota exceeded.'),
    fb('auth/too-many-requests'), fb('auth/unauthorized-domain'), fb('auth/operation-not-allowed'),
    fb('auth/invalid-api-key'), fb('auth/id-token-expired'), fb('unauthenticated'),
    fb('not-found'), fb('already-exists'), fb('aborted'), fb('failed-precondition', 'The query requires an index'),
    fb('invalid-argument', 'Document exceeds the maximum size'), fb('internal'), fb('deadline-exceeded'),
    dom('QuotaExceededError'), dom('SecurityError', 'The operation is insecure.'), dom('VersionError'),
    dom('OperationError', 'The operation failed for an operation-specific reason'),
    dom('NotAllowedError'), dom('NotReadableError'), dom('TimeoutError'),
    new TypeError('Cannot read properties of null (reading \'x\')'),
    new ReferenceError('firebase is not defined'),
    new SyntaxError('Unexpected token \'<\', "<!DOCTYPE "... is not valid JSON'),
    new Error('Failed to fetch'), new Error('Load failed'), new Error('weird thing nobody mapped'),
    'a bare string', { status: 503 }, { status: 429 }, { status: 413 }, {}, null, undefined,
  ];
  for (const s of samples) {
    const i = H.classify(s);
    assert.ok(i.title && i.title.length > 3, 'title for ' + JSON.stringify(s));
    assert.ok(i.detail && i.detail.length > 20, 'detail for ' + JSON.stringify(s));
    assert.ok(Array.isArray(i.steps));
    assert.ok(i.id && i.ref);
    assert.doesNotMatch(i.title + i.detail, /\[object|undefined|null|firestore\/|TypeError|Exception/i);
  }
});

test('firebase and browser errors land in the right bucket', () => {
  const id = e => H.classify(e).id;
  assert.equal(id(fb('unavailable')), 'offline');
  assert.equal(id(fb('auth/network-request-failed')), 'offline');
  assert.equal(id(fb('permission-denied')), 'blocked-by-rules');
  assert.equal(id(fb('resource-exhausted')), 'server-quota');
  assert.equal(id(fb('unauthenticated')), 'auth-expired');
  assert.equal(id(fb('auth/too-many-requests')), 'auth-throttled');
  assert.equal(id(fb('auth/unauthorized-domain')), 'auth-setup');
  assert.equal(id(fb('not-found')), 'not-found');
  assert.equal(id(fb('already-exists')), 'already-exists');
  assert.equal(id(fb('deadline-exceeded')), 'timeout');
  assert.equal(id(fb('internal')), 'server-hiccup');
  assert.equal(id(fb('failed-precondition')), 'not-ready');
  assert.equal(id(fb('aborted')), 'contention');
  assert.equal(id(dom('QuotaExceededError')), 'storage-full');
  assert.equal(id(dom('NotAllowedError')), 'permission-browser');
  assert.equal(id(dom('NotReadableError')), 'file-unreadable');
  assert.equal(id(dom('OperationError')), 'decrypt-failed');
  assert.equal(id({ status: 429 }), 'rate-limited');
  assert.equal(id({ status: 503 }), 'server-hiccup');
  assert.equal(id({ status: 413 }), 'too-large');
});

test('a Firestore QuotaExceeded-style server error is not confused with device storage', () => {
  assert.equal(H.classify(fb('resource-exhausted', 'Quota exceeded.')).id, 'server-quota');
  assert.equal(H.classify(dom('QuotaExceededError', 'The quota has been exceeded.')).id, 'storage-full');
});

test('HTML-instead-of-JSON (captive portal) is not mistaken for a stale bundle, and vice versa', () => {
  const json = new SyntaxError('Unexpected token \'<\', "<!DOCTYPE "... is not valid JSON');
  assert.equal(H.classify(json).id, 'captive-portal');
  const chunk = new Error('Failed to fetch dynamically imported module: https://x/lz-file-transfer-1.js');
  assert.equal(H.classify(chunk).id, 'stale-bundle');
  const js = new SyntaxError('Unexpected token \'<\'');
  assert.equal(H.classify(js).id, 'stale-bundle');
});

test('programming errors recover quietly and are not blamed on the user', () => {
  const i = H.classify(new TypeError('x is not a function'));
  assert.equal(i.type, 'bug');
  assert.match(i.detail, /not affected/);
  // a substring "internal" inside a TypeError must not become a server error
  assert.equal(H.classify(new TypeError('Cannot read properties of undefined (reading \'internalState\')')).id, 'internal-glitch');
});

test('unknown errors get the helpful fallback, never a dead end', () => {
  const i = H.classify(new Error('something nobody has seen before'));
  assert.equal(i.id, 'unexpected');
  assert.ok(i.auto && i.steps.length >= 2);
  assert.match(i.detail, /safe/);
});

test('context tailors the message to what the person was doing', () => {
  assert.match(H.classify(fb('unavailable'), { kind: 'send' }).detail, /send it automatically/);
  assert.match(H.classify(fb('unavailable'), { kind: 'upload' }).detail, /upload/);
  const c = H.classify(fb('auth/network-request-failed'), { kind: 'create' });
  assert.match(c.detail, /nothing was created/);
});

test('a hung button gets an honest "taking longer" message, not a fake error or fake retry claim', () => {
  const i = H.classify({ code: 'heal/timeout', message: 'timed out' }, { kind: 'wait' });
  assert.match(i.title, /longer than usual/);
  assert.equal(i.auto, null);
  assert.doesNotMatch(i.detail, /retrying automatically/);
});

test('listener watchdog stays silent for a room the person already left', async () => {
  let restarts = 0;
  const on = H.listenerErrorHandler('messages', async () => { restarts++; }, { quiet: true, base: 5, cap: 10, isActive: () => false });
  on(fb('unavailable'));
  await H.sleep(60);
  assert.equal(restarts, 0);
});

test('noise that should never reach the user is filtered', () => {
  assert.ok(H.isNoise('ResizeObserver loop completed with undelivered notifications.'));
  assert.ok(H.isNoise('Script error.'));
  assert.ok(H.isNoise(undefined));
  assert.ok(H.isNoise(dom('AbortError', 'The user aborted a request.')));
  assert.ok(!H.isNoise(fb('unavailable')));
});

test('diagnostics never contain message text, room codes or uids', () => {
  H.handle(fb('permission-denied', 'Missing permission on rooms/SecretRoom#42/messages for uid AbC123'), { kind: 'send', silent: true });
  const r = H.report();
  assert.doesNotMatch(r, /SecretRoom|AbC123|rooms\//);
  assert.match(r, /blocked-by-rules/);
});

test('retry: transient failures are retried and eventually succeed', async () => {
  let calls = 0;
  const out = await H.retry(async () => { if (++calls < 3) throw fb('unavailable'); return 'ok'; }, { retries: 3, base: 1, cap: 2, onlineWaitMs: 5 });
  assert.equal(out, 'ok'); assert.equal(calls, 3);
});

test('retry: non-transient failures fail fast (no pointless retries)', async () => {
  let calls = 0;
  await assert.rejects(() => H.retry(async () => { calls++; throw fb('invalid-argument', 'bad'); }, { retries: 5, base: 1 }));
  assert.equal(calls, 1);
  calls = 0;
  await assert.rejects(() => H.retry(async () => { calls++; throw fb('not-found'); }, { retries: 5, base: 1 }));
  assert.equal(calls, 1);
});

test('retry: permission-denied gets exactly one re-auth retry, then stops', async () => {
  let calls = 0;
  await assert.rejects(() => H.retry(async () => { calls++; throw fb('permission-denied'); }, { retries: 5, base: 1, cap: 2 }));
  assert.equal(calls, 2);
});

test('retry: gives up after the cap and rethrows the original error', async () => {
  let calls = 0; const err = fb('unavailable');
  await assert.rejects(() => H.retry(async () => { calls++; throw err; }, { retries: 2, base: 1, cap: 2 }), e => e === err);
  assert.equal(calls, 3);
});

test('guard: a hung operation rejects with a classifiable timeout instead of hanging forever', async () => {
  await assert.rejects(() => H.guard(new Promise(() => {}), 20, 'joining'), e => {
    assert.equal(e.code, 'heal/timeout');
    assert.equal(H.classify(e).id, 'timeout');
    return true;
  });
  assert.equal(await H.guard(Promise.resolve(7), 50), 7);
  assert.equal(await H.guard(() => 9, 50), 9);
});

test('listener watchdog restarts a dead listener after a transient failure', async () => {
  let restarts = 0;
  const on = H.listenerErrorHandler('messages', async () => { restarts++; }, { quiet: true, base: 5, cap: 10 });
  on(fb('unavailable'));
  on(fb('unavailable')); // duplicate callback for the same failure must not double-restart
  await H.sleep(120);
  assert.equal(restarts, 1);
});

test('listener watchdog stops retrying once permission is really gone (no endless loop)', async () => {
  let restarts = 0;
  const on = H.listenerErrorHandler('messages', async () => { restarts++; }, { quiet: true, base: 5, cap: 10 });
  for (let i = 0; i < 5; i++) { on(fb('permission-denied')); await H.sleep(120); }
  assert.equal(restarts, 2); // two re-auth + restart attempts, then it gives up instead of looping forever
});

test('the shipped rules have unique ids and every auto-fix key is implemented', () => {
  const ids = H._rules.map(r => r.id);
  assert.equal(new Set(ids).size, ids.length);
  for (const r of H._rules) {
    if (r.info.auto) assert.ok(r.info.auto === 'retry' || typeof H.fix[r.info.auto] === 'function', 'missing fix: ' + r.info.auto);
    assert.ok(r.info.title && r.info.detail && r.info.type && r.info.severity, r.id);
  }
  assert.ok(typeof H.fix.softreset === 'function');
});

/* ── Wiring guards (source-level, same style as tests/privacy.test.js) ───────
 * These stop the two failure modes this feature exists to remove from creeping
 * back in: listeners that die silently, and raw SDK text shown to people. */
const fs = require('node:fs');
const path = require('node:path');
const read = p => fs.readFileSync(path.join(__dirname, '..', p), 'utf8');

test('every Firestore listener in app.js reports errors to the watchdog (none die silently)', () => {
  const src = read('src/app/app.js');
  const listeners = (src.match(/\.onSnapshot\(/g) || []).length;
  const healed = (src.match(/_healListener\('/g) || []).length;
  assert.ok(listeners > 0);
  assert.equal(healed, listeners, 'each onSnapshot needs a _healListener(...) error callback');
  assert.doesNotMatch(src, /\}, \(\) => \{\}\);\s*\n\s*\/\/ Typing/, 'messages listener must not have a no-op error callback');
});

test('no toast ever prints a raw error message to the person', () => {
  for (const f of ['src/app/app.js', 'src/app/lazy/file-transfer.js', 'src/app/lazy/announcement.js', 'src/app/lazy/feedback.js', 'src/app/lazy/report.js']) {
    const src = read(f);
    assert.doesNotMatch(src, /toast\([^\n]*\b(e|err|error)\??\.message[^\n]*'err'\)/, f + ' leaks e.message into a toast — use errToast()');
    assert.doesNotMatch(src, /check (the )?console/i, f + ' tells a phone user to check the console');
  }
});

test('self-heal loads first (before Firebase) and is built, hashed and precached', () => {
  const html = read('src/index.html');
  const iHeal = html.indexOf('self-heal.min.js');
  const iFb = html.indexOf('firebase-app-compat.js');
  assert.ok(iHeal > -1 && iFb > -1 && iHeal < iFb, 'self-heal must load before the Firebase SDK so it can report SDK load failures');
  const build = read('scripts/build.js');
  assert.match(build, /\['self-heal\.js',\s*'self-heal\.min\.js'/);
  assert.match(build, /SRI_FILES[\s\S]*'self-heal\.min\.js'/);
  assert.match(read('src/sw/sw.js'), /BASE \+ 'self-heal\.min\.js'/);
});

test('failed-send retry binds once per bubble (no stacked handlers → no duplicate sends)', () => {
  const src = read('src/app/app.js');
  const body = src.slice(src.indexOf('function _markMessageFailed'), src.indexOf('function _retrySendFailed'));
  assert.match(body, /dataset\.retryBound/);
  assert.doesNotMatch(body, /\{ once: true \}/);
});
