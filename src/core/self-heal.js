'use strict';

/* ── MiutHeal — friendly errors + self-healing ───────────────────────────────
 * Goals
 *   1. A person NEVER sees a raw/generic error. Every failure is turned into a
 *      plain-language title, what happened, and what to do about it.
 *   2. Whatever can be fixed automatically IS fixed automatically (re-auth,
 *      reconnect, retry with backoff, wait-for-online, stale-cache purge,
 *      listener restart, un-sticking a frozen button) — the notice only asks
 *      the person to act when automation has genuinely run out of options.
 *   3. Failure storms never spam the screen (dedupe + circuit breaker), and
 *      reload loops are impossible (hard cap on automatic reloads).
 *
 * Privacy: this is an anonymous E2EE chat app. Diagnostics here carry ONLY an
 * error code/name, a context label and a timestamp — never message text, room
 * codes, user ids or raw error messages (Firestore messages can embed paths).
 *
 * This file is a plain classic script (no imports) so it loads before
 * everything else and can catch failures of the other scripts. The pure parts
 * (classify / retry / guard) also export for node tests.
 * ─────────────────────────────────────────────────────────────────────────── */
(function (root) {
  const IS_BROWSER = typeof window !== 'undefined' && typeof document !== 'undefined';
  const SUPPORT_URL = ''; // intentionally empty — no external support links in a no-trace app

  /* ═════════════ 1. Error classification ═════════════ */

  // Normalise anything thrown (Error, DOMException, Firebase error, string,
  // Response-like {status}, PromiseRejectionEvent.reason) into one shape.
  function parts(e) {
    if (e == null) return { code: '', name: '', msg: '', status: 0, raw: '' };
    if (typeof e === 'string') return { code: '', name: '', msg: e, status: 0, raw: e.toLowerCase() };
    const code   = String(e.code ?? '').toLowerCase();
    const name   = String(e.name ?? '');
    const msg    = String(e.message ?? e.reason ?? '');
    const status = Number(e.status ?? e.statusCode ?? 0) || 0;
    return { code, name, msg, status, raw: (code + ' ' + name + ' ' + msg).toLowerCase() };
  }

  const has = (p, ...needles) => needles.some(n => p.raw.includes(n));

  // Each rule: { id, test(p, ctx), info }. First match wins, so order matters:
  // specific/rare conditions first, broad network/timeout buckets after.
  // info: { type, severity, title, detail, steps[], auto, retry, operatorHint }
  //   auto  — key of an automatic fix in FIXES (run without being asked)
  //   retry — true when simply re-running the same operation is expected to work
  const RULES = [
    // ── Device storage ────────────────────────────────────────────────────
    { id: 'storage-full',
      test: p => p.name === 'QuotaExceededError' || has(p, 'quotaexceedederror', 'disk is full', 'no space left', 'storage quota') && !has(p, 'resource-exhausted'),
      info: { type: 'storage', severity: 'warn', title: 'Your device is low on storage',
        detail: 'MIUT couldn\u2019t save its temporary offline cache. Chatting still works \u2014 it\u2019s being cleaned up automatically.',
        steps: ['Free up some space on your device.', 'Close other tabs that use a lot of storage.'],
        auto: 'trimcache', retry: true } },
    { id: 'storage-blocked',
      test: p => has(p, 'access is denied for this document', 'the operation is insecure', 'storage is not allowed', 'web-storage-unsupported', 'localstorage', 'sessionstorage', 'indexeddb is not defined', 'indexeddb is not available') || (p.name === 'SecurityError' && has(p, 'storage', 'cookie')),
      info: { type: 'storage', severity: 'warn', title: 'Browser storage is blocked',
        detail: 'Your browser is blocking site storage (common in strict private mode). MIUT will keep working for this visit, but offline history and settings won\u2019t be remembered.',
        steps: ['Allow cookies / site data for this site in your browser settings.', 'Or open MIUT in a normal (non-private) window.'],
        auto: null, retry: false } },
    { id: 'idb-broken',
      test: p => p.name === 'VersionError' || has(p, 'backing store', 'database connection is closing', 'idb ', 'indexeddb', 'transactioninactiveerror') || (p.name === 'InvalidStateError' && has(p, 'database', 'transaction', 'object store')) || (p.name === 'UnknownError' && has(p, 'database', 'indexed')),
      info: { type: 'storage', severity: 'info', title: 'Offline cache hiccup',
        detail: 'MIUT\u2019s local cache had a problem. Your chat is not affected \u2014 the cache is being rebuilt automatically.',
        steps: ['If this keeps happening, close other MIUT tabs and reload.'],
        auto: 'trimcache', retry: true } },

    // ── Secure-context / crypto ───────────────────────────────────────────
    { id: 'insecure-context',
      test: p => has(p, 'crypto.subtle', 'subtle is undefined', 'cannot read properties of undefined (reading \'importkey\'', 'cannot read properties of undefined (reading \'digest\'', 'cannot read properties of undefined (reading \'encrypt\'') || has(p, 'not a secure context'),
      info: { type: 'compat', severity: 'error', title: 'Secure features are unavailable',
        detail: 'Your browser isn\u2019t allowing encryption on this page. MIUT only works over a secure (https) connection in an up-to-date browser.',
        steps: ['Open MIUT using its https:// address.', 'Update your browser, or try Chrome, Edge, Firefox or Safari.'],
        auto: null, retry: false } },
    { id: 'decrypt-failed',
      test: p => (p.name === 'OperationError') || has(p, 'decrypt', 'operation-specific reason', 'cipher job failed'),
      info: { type: 'crypto', severity: 'info', title: 'A message couldn\u2019t be unlocked',
        detail: 'It may have been sent before you joined, or the room\u2019s key was rotated. Newer messages are not affected.',
        steps: ['Ask the sender to send it again.', 'If every message fails, leave and re-enter the room with the exact code.'],
        auto: null, retry: false } },

    // ── App scripts failed to load (stale deploy, ad-blocker, flaky CDN) ──
    { id: 'stale-bundle',
      test: p => !has(p, 'json') && has(p, 'loading chunk', 'failed to fetch dynamically imported', 'error loading dynamically imported', 'importing a module script failed', 'unexpected token \'<\'', 'unexpected token <', 'is not valid javascript', 'module script failed'),
      info: { type: 'load', severity: 'warn', title: 'Updating MIUT\u2026',
        detail: 'A part of the app didn\u2019t load \u2014 usually because a new version was just released. MIUT is refreshing itself.',
        steps: ['If it doesn\u2019t recover in a few seconds, reload the page.'],
        auto: 'clearcache', retry: false } },
    { id: 'sdk-missing',
      test: p => has(p, 'firebase sdk unavailable', 'firebase is not defined', 'firebase.firestore is not a function', 'firebase.auth is not a function', 'database module not loaded'),
      info: { type: 'load', severity: 'error', title: 'Core components didn\u2019t load',
        detail: 'MIUT couldn\u2019t load a required component. This is usually a flaky connection or an ad/privacy blocker stopping it.',
        steps: ['Check your connection and reload.', 'Pause your ad or tracker blocker for this site.', 'Try a different network.'],
        auto: 'reload', retry: false } },

    // ── Auth setup problems — not user-fixable; say so honestly ───────────
    { id: 'auth-setup',
      test: p => has(p, 'auth/operation-not-allowed', 'auth/invalid-api-key', 'auth/app-not-authorized', 'auth/unauthorized-domain', 'auth/invalid-app-id', 'auth/app-deleted', 'auth/auth-domain-config-required', 'app-check', 'appcheck', 'app check token') || p.code.endsWith('no-app'),
      info: { type: 'setup', severity: 'error', title: 'This server isn\u2019t reachable right now',
        detail: 'MIUT couldn\u2019t sign you in on this server. That\u2019s a configuration problem on our side \u2014 nothing you did.',
        steps: ['Try again in a minute \u2014 other servers may be used automatically.', 'If you keep seeing this, the app\u2019s owner needs to check the Firebase setup (Authentication \u2192 Sign-in method / Authorized domains / App Check).'],
        operatorHint: 'Firebase Auth/App Check configuration error',
        auto: 'reconnect', retry: true } },
    { id: 'auth-throttled',
      test: p => has(p, 'auth/too-many-requests'),
      info: { type: 'quota', severity: 'warn', title: 'Please wait a moment',
        detail: 'Too many sign-in attempts in a short time. MIUT will try again automatically shortly; if it still fails, wait a minute.',
        steps: ['Avoid tapping repeatedly \u2014 one attempt is enough.'],
        auto: 'cooldown', retry: true } },
    { id: 'auth-expired',
      test: p => has(p, 'unauthenticated', 'auth/user-token-expired', 'auth/id-token-expired', 'auth/requires-recent-login', 'auth/user-disabled', 'auth/user-not-found', 'auth/invalid-user-token', 'token has expired', 'token expired'),
      info: { type: 'auth', severity: 'warn', title: 'Re-checking your session',
        detail: 'Your anonymous session expired while the app was idle. MIUT is signing you back in automatically.',
        steps: ['If it doesn\u2019t recover, reload the page.'],
        auto: 'reauth', retry: true } },
    { id: 'blocked-by-rules',
      test: p => has(p, 'permission-denied', 'missing or insufficient permissions', 'insufficient permissions'),
      info: { type: 'permission', severity: 'warn', title: 'Couldn\u2019t verify your access',
        detail: 'This is usually a stale session and MIUT is refreshing it now. If it keeps happening, the room may have been closed, the code may be wrong, or you may have been removed or are waiting for approval.',
        steps: ['Double-check the room code.', 'Ask the room admin whether you\u2019ve been approved.', 'If the room was closed, create a new one.'],
        auto: 'reauth', retry: true } },

    // ── Capacity / rate limits ────────────────────────────────────────────
    { id: 'server-quota',
      test: p => has(p, 'resource-exhausted', 'quota exceeded', 'quota-exceeded', 'out of capacity'),
      info: { type: 'quota', severity: 'warn', title: 'This server is full for today',
        detail: 'This server hit its daily limit. Rooms are spread across several servers, so a new room is placed on a different one automatically. Existing rooms recover after the daily reset.',
        steps: ['Create a new room \u2014 it will use a server with space.', 'Or try again after the daily reset.'],
        auto: null, retry: false } },
    { id: 'rate-limited',
      test: p => p.status === 429 || has(p, 'too many requests', 'rate limit', 'rate-limit', 'ratelimit'),
      info: { type: 'quota', severity: 'warn', title: 'You\u2019re going a little fast',
        detail: 'MIUT slows rapid actions down to keep things fair for everyone. It will continue automatically in a moment.',
        steps: ['Wait a few seconds before trying again.'],
        auto: 'cooldown', retry: true } },

    // ── Size / validity ───────────────────────────────────────────────────
    { id: 'too-large',
      test: p => has(p, 'exceeds the maximum', 'maximum allowed size', 'too large', 'request entity too large', 'payload too large', 'invalid array length', 'array buffer allocation failed', 'out of memory', 'allocation failed') || p.status === 413 || (p.name === 'RangeError' && has(p, 'array', 'buffer', 'memory')),
      info: { type: 'size', severity: 'warn', title: 'That\u2019s too big to send',
        detail: 'The message or file is larger than this device or the server can handle in one go.',
        steps: ['Send a smaller file (images are compressed best as JPEG/WebP).', 'Split long text into shorter messages.', 'Close other tabs to free memory and try again.'],
        auto: null, retry: false } },
    { id: 'bad-request',
      test: p => has(p, 'invalid-argument', 'invalid argument', 'out-of-range', 'invalid data', 'unsupported field value', 'function documentreference'),
      info: { type: 'input', severity: 'warn', title: 'Something in that wasn\u2019t valid',
        detail: 'The server rejected the request because part of it wasn\u2019t in a form it accepts.',
        steps: ['Check what you entered and try again.', 'If it keeps happening, reload the page.'],
        auto: null, retry: false } },

    // ── Room state ────────────────────────────────────────────────────────
    { id: 'not-found',
      test: p => has(p, 'not-found', 'no document to update', 'requested entity was not found') || p.status === 404,
      info: { type: 'notfound', severity: 'warn', title: 'We couldn\u2019t find that',
        detail: 'The room (or item) doesn\u2019t exist anymore \u2014 rooms are deleted automatically when they expire or the admin cleans them up.',
        steps: ['Check the room code for typos.', 'Create a new room if this one is gone.'],
        auto: null, retry: false } },
    { id: 'already-exists',
      test: p => has(p, 'already-exists', 'already exists'),
      info: { type: 'notfound', severity: 'warn', title: 'That room code is taken',
        detail: 'A room with this code already exists.',
        steps: ['Pick a different code, or use \u201cEnter room\u201d to join the existing one.'],
        auto: null, retry: false } },
    { id: 'contention',
      test: p => has(p, 'aborted', 'transaction failed', 'too much contention', 'cancelled', 'canceled'),
      info: { type: 'transient', severity: 'info', title: 'Busy for a moment',
        detail: 'Several changes hit the same place at once. MIUT is retrying automatically.',
        steps: [],
        auto: 'retry', retry: true } },

    { id: 'not-ready',
      test: p => has(p, 'failed-precondition', 'requires an index', 'the query requires'),
      info: { type: 'setup', severity: 'warn', title: 'The server isn\u2019t ready for that yet',
        detail: 'A setup step on the server side is still pending, so this request can\u2019t be completed right now. It\u2019s not caused by anything you did.',
        steps: ['Try again in a minute.', 'If you run this app yourself, check the Firestore indexes/rules in the Firebase console.'],
        operatorHint: 'Firestore failed-precondition (missing index or multi-tab persistence)',
        auto: null, retry: false } },

    // ── Device / user-permission ──────────────────────────────────────────
    { id: 'file-unreadable',
      test: p => p.name === 'NotReadableError' || has(p, 'could not be read', 'notreadableerror', 'the requested file could not be read'),
      info: { type: 'file', severity: 'warn', title: 'That file couldn\u2019t be read',
        detail: 'The file may have been moved, edited, or is stored in the cloud and not downloaded to this device.',
        steps: ['Make sure the file is fully downloaded on your device.', 'Pick the file again.'],
        auto: null, retry: false } },
    { id: 'permission-browser',
      test: p => p.name === 'NotAllowedError' || has(p, 'notallowederror', 'permission denied by user', 'user denied', 'write permission denied'),
      info: { type: 'device', severity: 'info', title: 'Your browser blocked that',
        detail: 'The action needs a permission (clipboard, notifications or similar) that is currently turned off.',
        steps: ['Allow the permission from the lock icon next to the address bar, then try again.'],
        auto: null, retry: false } },
    { id: 'device-missing',
      test: p => (p.name === 'NotFoundError' && has(p, 'device', 'camera', 'microphone', 'media')) || has(p, 'requested device not found'),
      info: { type: 'device', severity: 'info', title: 'Required device not found',
        detail: 'MIUT couldn\u2019t find the camera, microphone or file it was trying to use.',
        steps: ['Check that the device is connected and not used by another app.'],
        auto: null, retry: false } },
    { id: 'service-worker',
      test: p => has(p, 'serviceworker', 'service worker', 'sw.min.js', 'failed to register'),
      info: { type: 'compat', severity: 'info', title: 'Offline mode isn\u2019t available here',
        detail: 'Your browser couldn\u2019t start MIUT\u2019s offline helper. Chat works normally \u2014 you just can\u2019t open the app without a connection.',
        steps: [],
        auto: null, retry: false } },

    // ── Network (broad buckets last) ──────────────────────────────────────
    { id: 'captive-portal',
      test: p => p.name === 'SyntaxError' && has(p, 'json'),
      info: { type: 'network', severity: 'warn', title: 'The network sent an unexpected reply',
        detail: 'This often happens on public Wi-Fi that needs a sign-in page, or behind a proxy that blocks the app. MIUT will retry automatically.',
        steps: ['If you\u2019re on public Wi-Fi, open any website and finish the Wi-Fi sign-in.', 'Or switch to mobile data.'],
        auto: 'retry', retry: true } },
    { id: 'timeout',
      test: p => has(p, 'deadline-exceeded', 'timeout', 'timed out', 'heal/timeout', 'etimedout') || p.name === 'TimeoutError' || p.status === 408 || p.status === 504,
      info: { type: 'network', severity: 'warn', title: 'That\u2019s taking too long',
        detail: 'The server didn\u2019t answer in time \u2014 usually a slow or unstable connection. MIUT is retrying automatically.',
        steps: ['Move to a spot with a better signal, or switch between Wi-Fi and mobile data.'],
        auto: 'retry', retry: true } },
    { id: 'server-hiccup',
      test: p => (p.status >= 500 && p.status < 600) || ['internal', 'data-loss', 'unknown'].some(c => p.code === c || p.code.endsWith('/' + c)) || has(p, 'internal server error', 'bad gateway', 'service unavailable'),
      info: { type: 'server', severity: 'warn', title: 'The server is having a moment',
        detail: 'It\u2019s a temporary problem on the server side, not on your device. MIUT is retrying automatically.',
        steps: ['If it doesn\u2019t clear up in a minute, try again later.'],
        auto: 'retry', retry: true } },
    { id: 'offline',
      test: (p) => (IS_BROWSER && typeof navigator !== 'undefined' && navigator.onLine === false) || has(p, 'network-request-failed', 'unavailable', 'failed to fetch', 'load failed', 'networkerror', 'network error', 'err_internet_disconnected', 'err_network', 'offline', 'could not reach cloud firestore', 'net::', 'fetch failed', 'the internet connection appears to be offline'),
      info: { type: 'network', severity: 'warn', title: 'You seem to be offline',
        detail: 'MIUT can\u2019t reach the server. It will reconnect on its own as soon as your connection is back.',
        steps: ['Check Wi-Fi or mobile data, and airplane mode.', 'If you use a VPN, try turning it off.'],
        auto: 'waitOnline', retry: true } },

    // ── Programming errors: recover silently, don't blame the user ────────
    { id: 'internal-glitch',
      test: p => ['TypeError', 'ReferenceError', 'RangeError', 'EvalError', 'URIError'].includes(p.name) || has(p, 'cannot read properties', 'is not a function', 'is not defined', 'is not iterable', 'null is not an object', 'undefined is not an object'),
      info: { type: 'bug', severity: 'info', title: 'Small hiccup \u2014 recovering',
        detail: 'MIUT ran into a small internal problem and is resetting that part automatically. Your room and messages are not affected.',
        steps: ['If something looks stuck, tap \u201cFix now\u201d or reload the page.'],
        auto: 'softreset', retry: true } },
  ];

  // A catch-all that is still helpful: names the likely causes, starts
  // recovery, and always offers a next step. There is no "unknown error" UI.
  const FALLBACK = {
    id: 'unexpected', type: 'unknown', severity: 'warn',
    title: 'Something didn\u2019t go as planned',
    detail: 'MIUT hit an unexpected problem and is trying to recover on its own. Your room and the messages already sent are safe.',
    steps: ['Tap \u201cTry again\u201d.', 'If it keeps happening, reload the page.', 'As a last resort, use \u201cReset local data\u201d (this only clears this device\u2019s cache).'],
    auto: 'softreset', retry: true,
  };

  const NOISE = [
    'resizeobserver loop', 'script error.', 'non-error promise rejection',
    'the user aborted a request', 'the operation was aborted', 'aborterror',
    'cancelled by the user', 'extension context invalidated',
  ];

  function isNoise(e) {
    const p = parts(e);
    if (!p.raw.trim()) return true; // empty/undefined rejections carry nothing actionable
    return NOISE.some(n => p.raw.includes(n));
  }

  function classify(e, ctx) {
    const p = parts(e);
    let hit = null;
    for (const r of RULES) {
      let ok = false;
      try { ok = r.test(p, ctx); } catch { ok = false; }
      if (ok) { hit = r; break; }
    }
    const base = hit ? Object.assign({ id: hit.id }, hit.info) : Object.assign({}, FALLBACK);
    // Context tailoring: say the thing the person was actually trying to do.
    const kind = ctx && ctx.kind;
    if (kind === 'send' && (base.type === 'network' || base.type === 'server' || base.type === 'transient')) {
      base.detail = 'Your message wasn\u2019t sent yet. MIUT will send it automatically as soon as the connection is back \u2014 or tap the message to retry.';
    } else if (kind === 'upload' && (base.type === 'network' || base.type === 'server')) {
      base.detail = 'The file upload was interrupted. MIUT will retry it automatically; you can also tap the file to try again.';
    } else if (kind === 'wait') {
      // A button/screen has been "loading" for too long with no error at all.
      base.title = 'This is taking longer than usual';
      base.detail = 'The connection may be slow. MIUT is still working on it \u2014 if nothing happens soon, the button unlocks so you can try again.';
      base.auto = null; base.severity = 'info';
    } else if ((kind === 'create' || kind === 'enter') && base.id === 'offline') {
      base.detail = 'MIUT can\u2019t reach the server to ' + (kind === 'create' ? 'create' : 'enter') + ' the room. Reconnect and tap the button again \u2014 nothing was created or changed.';
    }
    base.steps = (base.steps || []).slice();
    base.ref = (p.code || p.name || (p.status ? 'http-' + p.status : '') || 'n/a').replace(/[^a-z0-9/_\-.]/gi, '').slice(0, 48);
    return base;
  }

  /* ═════════════ 2. Timing helpers: sleep / backoff / retry / guard ═════════════ */

  const sleep = ms => new Promise(r => setTimeout(r, ms));
  // Exponential backoff + jitter (jitter capped at 250 ms so many tabs/clients
  // that fail together don't all retry in the same instant).
  const backoff = (attempt, base = 700, cap = 8000) =>
    Math.min(cap, base * Math.pow(2, attempt - 1)) + Math.floor(Math.random() * Math.min(250, base));

  function waitForOnline(maxMs) {
    if (!IS_BROWSER || navigator.onLine !== false) return Promise.resolve(true);
    return new Promise(res => {
      let done = false;
      const fin = v => { if (done) return; done = true; clearTimeout(t); window.removeEventListener('online', on); res(v); };
      const on = () => fin(true);
      const t = setTimeout(() => fin(false), maxMs || 60000);
      window.addEventListener('online', on);
    });
  }

  // Re-run an operation while its failure is transient. Never retries things a
  // retry can't fix (bad input, no permission, not found) — those fail fast.
  async function retry(fn, o) {
    o = o || {};
    const max = o.retries == null ? 3 : o.retries;
    for (let attempt = 0; ; ) {
      try { return await fn(attempt); }
      catch (e) {
        const info = classify(e, o.ctx);
        const can = o.shouldRetry ? o.shouldRetry(e, info) : info.retry;
        if (!can || attempt >= max) throw e;
        if (info.id === 'blocked-by-rules' && attempt >= 1) throw e; // one re-auth, then it's a real "no"
        attempt++;
        try { o.onRetry && o.onRetry(e, attempt, info); } catch { /* observer must not break retry */ }
        if (info.auto === 'reauth') { try { await FIXES.reauth(); } catch { /* fall through to retry anyway */ } }
        if (info.auto === 'waitOnline' || (IS_BROWSER && navigator.onLine === false)) await waitForOnline(o.onlineWaitMs || 60000);
        else await sleep(backoff(attempt, o.base, o.cap));
      }
    }
  }

  // Make sure no await can hang forever: rejects with a classifiable timeout.
  function guard(work, ms, label) {
    const p = typeof work === 'function' ? Promise.resolve().then(work) : Promise.resolve(work);
    let timer;
    const timeout = new Promise((_, rej) => {
      timer = setTimeout(() => {
        const err = new Error((label || 'operation') + ' timed out');
        err.code = 'heal/timeout';
        rej(err);
      }, ms || 20000);
    });
    return Promise.race([p, timeout]).finally(() => clearTimeout(timer));
  }

  /* ═════════════ 3. State: hooks, history, dedupe, circuit breaker ═════════════ */

  const hooks = Object.create(null);          // app-registered capabilities
  const history = [];                          // sanitized ring buffer
  const HISTORY_MAX = 40;
  const lastShown = new Map();                 // id → ts
  const fixAttempts = new Map();               // id → { n, t }
  const recentNotices = [];                    // timestamps for storm detection
  let stormActive = false;

  function register(name, fn) { if (typeof fn === 'function') hooks[name] = fn; }
  function callHook(name, ...args) {
    try { return hooks[name] ? hooks[name](...args) : undefined; } catch { return undefined; }
  }

  function record(info, ctx) {
    history.push({ t: Date.now(), id: info.id, ref: info.ref, kind: (ctx && ctx.kind) || '' });
    if (history.length > HISTORY_MAX) history.shift();
  }

  function shouldShow(id, ctx) {
    const now = Date.now();
    const gap = (ctx && ctx.dedupeMs) || 8000;
    if (now - (lastShown.get(id) || 0) < gap) return false;
    lastShown.set(id, now);
    while (recentNotices.length && now - recentNotices[0] > 30000) recentNotices.shift();
    recentNotices.push(now);
    // >6 different notices in 30s = something systemic; collapse into one calm message.
    if (recentNotices.length > 6) {
      if (!stormActive) { stormActive = true; showStorm(); setTimeout(() => { stormActive = false; }, 30000); }
      return false;
    }
    return true;
  }

  // sessionStorage-backed (falls back to memory) so an automatic reload can
  // never loop: at most 2 automatic reloads per 2 minutes.
  const memReload = { n: 0, t: 0 };
  function reloadAllowed() {
    const now = Date.now();
    let st = memReload;
    try { st = JSON.parse(sessionStorage.getItem('miut_heal_reload') || 'null') || st; } catch { /* storage blocked */ }
    if (now - (st.t || 0) > 120000) st = { n: 0, t: now };
    if (st.n >= 2) return false;
    st.n++;
    memReload.n = st.n; memReload.t = st.t;
    try { sessionStorage.setItem('miut_heal_reload', JSON.stringify(st)); } catch { /* ignore */ }
    return true;
  }

  function attemptsLeft(id, max) {
    const now = Date.now();
    const s = fixAttempts.get(id);
    if (!s || now - s.t > 300000) { fixAttempts.set(id, { n: 1, t: now }); return true; }
    if (s.n >= (max || 3)) return false;
    s.n++;
    return true;
  }

  /* ═════════════ 4. Automatic fixes ═════════════ */
  // Each returns a Promise<boolean>: true = "I changed something that may have
  // solved it". Never throws.
  const FIXES = {
    async waitOnline() { return waitForOnline(90000); },

    async cooldown() { await sleep(IS_BROWSER ? 6000 : 0); return true; },

    async retry() { await sleep(IS_BROWSER ? 800 : 0); return true; },

    // Anonymous Firebase sessions can expire or be revoked while a tab idles.
    async reauth() {
      if (hooks.reauth) { try { await hooks.reauth(); return true; } catch { /* fall back to generic */ } }
      try {
        if (typeof firebase === 'undefined' || !firebase.apps) return false;
        let any = false;
        await Promise.all(firebase.apps.map(async app => {
          try {
            const auth = firebase.auth(app);
            if (auth.currentUser) { await auth.currentUser.getIdToken(true); any = true; }
            else { await auth.signInAnonymously(); any = true; }
          } catch { /* a single shard failing must not stop the others */ }
        }));
        return any;
      } catch { return false; }
    },

    // Bounce Firestore's network layer — un-sticks a half-open WebSocket/long-poll.
    async reconnect() {
      if (hooks.reconnect) { try { await hooks.reconnect(); return true; } catch { /* fall back */ } }
      try {
        if (typeof firebase === 'undefined' || !firebase.apps) return false;
        let any = false;
        for (const app of firebase.apps) {
          try { const fs = firebase.firestore(app); await fs.disableNetwork(); await fs.enableNetwork(); any = true; } catch { /* next shard */ }
        }
        return any;
      } catch { return false; }
    },

    // Purges stale caches + service worker so a new deploy is picked up. Loop-guarded.
    async clearcache() {
      if (!IS_BROWSER) return false;
      try {
        if (!reloadAllowed()) return false;
        if ('caches' in window) { const keys = await caches.keys(); await Promise.all(keys.map(k => caches.delete(k))); }
        if (navigator.serviceWorker && navigator.serviceWorker.getRegistrations) {
          const regs = await navigator.serviceWorker.getRegistrations();
          await Promise.all(regs.map(r => r.unregister().catch(() => false)));
        }
        setTimeout(() => location.reload(), 400);
        return true;
      } catch { return false; }
    },

    // Plain loop-guarded reload (for failed critical scripts).
    async reload() {
      if (!IS_BROWSER || !reloadAllowed()) return false;
      setTimeout(() => location.reload(), 1500);
      return true;
    },

    // Drop caches only (no reload): frees device storage and lets IDB reopen cleanly.
    async trimcache() {
      let did = false;
      try { if (hooks.trimCache) { await hooks.trimCache(); did = true; } } catch { /* optional */ }
      try {
        if (IS_BROWSER && 'caches' in window) {
          const keys = await caches.keys();
          await Promise.all(keys.map(k => caches.delete(k)));
          did = true;
        }
      } catch { /* optional */ }
      return did;
    },

    // Reset the parts of the UI/state that most often wedge after an
    // exception: stuck loading buttons, dead listeners.
    async softreset() {
      let did = unstickUI();
      try { if (hooks.restartListeners) { await hooks.restartListeners(); did = true; } } catch { /* ignore */ }
      return did;
    },

    // Last-resort, user-initiated only (never automatic): wipes THIS device's
    // local caches/session, then reloads. Never touches the server.
    async reset() {
      if (!IS_BROWSER) return false;
      try {
        if (hooks.resetLocal) await hooks.resetLocal();
        try { localStorage.clear(); } catch { /* blocked */ }
        try { sessionStorage.clear(); } catch { /* blocked */ }
        if ('caches' in window) { const k = await caches.keys(); await Promise.all(k.map(x => caches.delete(x))); }
        if (indexedDB && indexedDB.databases) {
          const dbs = await indexedDB.databases();
          await Promise.all((dbs || []).map(d => d && d.name ? new Promise(r => { const q = indexedDB.deleteDatabase(d.name); q.onsuccess = q.onerror = q.onblocked = () => r(); }) : null));
        }
        if (navigator.serviceWorker && navigator.serviceWorker.getRegistrations) {
          const regs = await navigator.serviceWorker.getRegistrations();
          await Promise.all(regs.map(r => r.unregister().catch(() => false)));
        }
      } catch { /* continue to reload regardless */ }
      location.reload();
      return true;
    },
  };

  // Re-enable any button left in a "Creating… / Connecting…" state by an
  // exception that skipped its cleanup (matches setLoading()'s data-orig convention).
  function unstickUI() {
    if (!IS_BROWSER) return false;
    let did = false;
    const now = Date.now();
    document.querySelectorAll('button[disabled][data-orig]').forEach(btn => {
      // Only buttons that have been "loading" a long time (set by setLoading's
      // watchdog) — a healthy in-flight action must never be re-enabled early.
      const since = Number(btn.dataset.healSince || 0);
      if (!since || now - since < 20000) return;
      const span = btn.querySelector('span');
      if (span && btn.dataset.orig) span.textContent = btn.dataset.orig;
      btn.disabled = false; did = true;
    });
    return did;
  }

  /* ═════════════ 5. Notices (self-contained UI, no CSS/CSP dependency) ═════════════ */

  let host = null;
  const noticeById = new Map();

  function ensureHost() {
    if (!IS_BROWSER || !document.body) return null;
    if (host && host.isConnected) return host;
    host = document.createElement('div');
    host.id = 'miut-heal';
    host.setAttribute('aria-live', 'polite');
    host.style.cssText = 'position:fixed;left:50%;transform:translateX(-50%);z-index:100000;width:min(440px,calc(100% - 20px));display:flex;flex-direction:column;gap:8px;pointer-events:none;top:calc(env(safe-area-inset-top,0px) + 36px)';
    document.body.appendChild(host);
    return host;
  }

  function el(tag, css, text) {
    const n = document.createElement(tag);
    if (css) n.style.cssText = css;
    if (text != null) n.textContent = text;
    return n;
  }

  const ACCENT = { error: '#ff5f5f', warn: '#f7c430', info: '#4ecdc4', ok: '#51cf66' };

  function btnEl(label, primary, onClick) {
    const b = el('button', 'cursor:pointer;border-radius:8px;padding:7px 12px;font-size:.68rem;font-weight:700;letter-spacing:1px;font-family:var(--fui,system-ui,sans-serif);border:1px solid ' + (primary ? 'var(--teal,#4ecdc4)' : 'var(--border,rgba(78,205,196,.25))') + ';background:' + (primary ? 'var(--teal,#4ecdc4)' : 'transparent') + ';color:' + (primary ? '#04201e' : 'var(--text,#cdeae7)'), label);
    b.type = 'button';
    b.addEventListener('click', ev => { ev.stopPropagation(); onClick(b); });
    return b;
  }

  /** show(info, ctx) → controller { status(state,msg), close() } */
  function show(info, ctx) {
    ctx = ctx || {};
    const h = ensureHost();
    if (!h) return { status() {}, close() {} };

    // Same condition showing again → reuse the card instead of stacking copies.
    const old = noticeById.get(info.id);
    if (old) { old.close(true); }
    while (h.children.length >= 2) h.firstChild && h.removeChild(h.firstChild);

    const accent = ACCENT[info.severity] || ACCENT.warn;
    const card = el('div', 'pointer-events:auto;background:var(--surf2,#172c2a);color:var(--text,#cdeae7);border:1px solid var(--border,rgba(78,205,196,.2));border-left:4px solid ' + accent + ';border-radius:12px;padding:12px 14px;box-shadow:0 8px 28px rgba(0,0,0,.45);font-family:var(--fmono,monospace);font-size:.72rem;line-height:1.5');
    card.setAttribute('role', info.severity === 'error' ? 'alert' : 'status');

    const top = el('div', 'display:flex;align-items:flex-start;gap:8px');
    const title = el('div', 'flex:1;font-weight:800;font-size:.8rem;color:#fff;font-family:var(--fui,system-ui,sans-serif)', info.title);
    const x = el('button', 'background:none;border:0;color:var(--text,#cdeae7);opacity:.6;font-size:1rem;line-height:1;cursor:pointer;padding:0 2px', '\u00d7');
    x.type = 'button'; x.setAttribute('aria-label', 'Dismiss');
    top.append(title, x);

    const detail = el('div', 'margin-top:4px;opacity:.9', info.detail);
    const statusRow = el('div', 'margin-top:8px;display:none;align-items:center;gap:8px;font-weight:700');
    const spin = el('span', 'display:inline-block;width:11px;height:11px;border-radius:50%;border:2px solid ' + accent + ';border-top-color:transparent');
    const statusTxt = el('span', '');
    statusRow.append(spin, statusTxt);
    let spinAnim = null;

    const more = el('div', 'display:none;margin-top:8px;border-top:1px solid var(--border,rgba(255,255,255,.1));padding-top:8px');
    if (info.steps && info.steps.length) {
      const hd = el('div', 'font-weight:700;margin-bottom:3px', 'What you can do');
      const ul = el('ul', 'margin:0;padding-left:16px');
      info.steps.forEach(s => ul.appendChild(el('li', 'margin:2px 0', s)));
      more.append(hd, ul);
    }
    more.appendChild(el('div', 'margin-top:6px;opacity:.55;font-size:.62rem', 'Reference: ' + info.ref + ' \u00b7 ' + info.id + (SUPPORT_URL ? ' \u00b7 ' + SUPPORT_URL : '')));

    const actions = el('div', 'margin-top:10px;display:flex;flex-wrap:wrap;gap:6px');
    const ctl = {
      busy: false,
      status(state, msg) {
        statusRow.style.display = 'flex';
        statusTxt.textContent = msg || '';
        if (state === 'fixing') {
          spin.style.display = 'inline-block';
          if (!spinAnim && spin.animate) { try { spinAnim = spin.animate([{ transform: 'rotate(0)' }, { transform: 'rotate(360deg)' }], { duration: 800, iterations: Infinity }); } catch { /* optional */ } }
          card.style.borderLeftColor = accent;
        } else {
          spin.style.display = 'none';
          if (spinAnim) { spinAnim.cancel(); spinAnim = null; }
          if (state === 'fixed') { card.style.borderLeftColor = ACCENT.ok; statusTxt.style.color = ACCENT.ok; }
          if (state === 'failed') { more.style.display = 'block'; }
        }
      },
      close(quiet) {
        if (spinAnim) { try { spinAnim.cancel(); } catch { /* ignore */ } }
        if (card.parentNode) card.parentNode.removeChild(card);
        if (noticeById.get(info.id) === ctl) noticeById.delete(info.id);
      },
      addAction(b) { actions.appendChild(b); },
    };
    x.addEventListener('click', () => ctl.close());

    const detailsBtn = btnEl('Details', false, () => { more.style.display = more.style.display === 'none' ? 'block' : 'none'; });
    actions.appendChild(detailsBtn);

    card.append(top, detail, statusRow, more, actions);
    h.appendChild(card);
    noticeById.set(info.id, ctl);

    if (info.severity === 'info' && !info.auto) setTimeout(() => ctl.close(), 7000);
    return ctl;
  }

  function showStorm() {
    show({
      id: 'storm', type: 'storm', severity: 'warn', ref: 'multiple',
      title: 'MIUT is having trouble right now',
      detail: 'Several things went wrong in a short time, so notifications are paused to avoid noise. It\u2019s recovering in the background.',
      steps: ['Check your connection.', 'Reload the page if it doesn\u2019t settle in a minute.'], auto: null,
    }).addAction(btnEl('Reload', true, () => { FIXES.reload(); location.reload(); }));
  }

  /* ═════════════ 6. handle(): classify → notify → fix → retry ═════════════ */

  /**
   * handle(err, ctx)
   *   ctx.kind     'send'|'upload'|'create'|'enter'|'listener'|'auth'|…  (message tailoring)
   *   ctx.retryFn  async () => any — re-runs the failed operation after a fix
   *   ctx.silent   classify + record only, never show UI
   *   ctx.onFixed  callback after a successful automatic recovery
   * Returns the classification so callers can branch on info.type if needed.
   */
  function handle(err, ctx) {
    ctx = ctx || {};
    if (isNoise(err)) return classify(err, ctx);
    const info = classify(err, ctx);
    record(info, ctx);

    // Programming glitches: recover quietly; only surface if they repeat.
    if (info.type === 'bug') {
      const recent = history.filter(h => h.id === info.id && Date.now() - h.t < 60000).length;
      if (recent >= 2) FIXES.softreset();          // a one-off glitch needs no intervention
      if (recent < 3 || ctx.silent) return info;   // only tell the person if it keeps happening
    }
    if (ctx.silent) return info;
    if (!shouldShow(info.id, ctx)) return info;

    const notice = show(info, ctx);
    wireActions(notice, info, ctx);
    if (info.auto) runAuto(info, notice, ctx);
    return info;
  }

  function wireActions(notice, info, ctx) {
    if (ctx.retryFn) notice.addAction(btnEl('Try again', true, async b => {
      b.disabled = true; notice.status('fixing', 'Trying again\u2026');
      try { await ctx.retryFn(); notice.status('fixed', 'Done \u2713'); setTimeout(() => notice.close(), 1800); try { ctx.onFixed && ctx.onFixed(); } catch { /* ignore */ } }
      catch (e2) { b.disabled = false; notice.status('failed', 'Still not working \u2014 see what you can do below.'); }
    }));
    if (info.auto && info.auto !== 'waitOnline' && info.auto !== 'cooldown' && info.auto !== 'retry') {
      notice.addAction(btnEl('Fix now', false, b => { b.disabled = true; runAuto(info, notice, Object.assign({}, ctx, { force: true })).finally(() => { b.disabled = false; }); }));
    }
    if (info.type === 'unknown' || info.id === 'internal-glitch' || info.id === 'storm') {
      notice.addAction(btnEl('Reset local data', false, () => { if (!IS_BROWSER || confirm('This clears MIUT\u2019s cache and settings on THIS device only (your rooms on the server are not touched). Continue?')) FIXES.reset(); }));
    }
    notice.addAction(btnEl('Copy details', false, async b => { const ok = await copyText(report()); b.textContent = ok ? 'Copied \u2713' : 'Copy failed'; setTimeout(() => { b.textContent = 'Copy details'; }, 1800); }));
  }

  async function runAuto(info, notice, ctx) {
    const key = info.auto;
    if (!ctx.force && !attemptsLeft(info.id, 3)) {
      notice.status('failed', 'Automatic fix didn\u2019t work.');
      return false;
    }
    notice.status('fixing', fixLabel(key));
    let ok = false;
    try {
      if (FIXES[key]) ok = await FIXES[key]();
      if (ok && key !== 'clearcache' && key !== 'reload' && ctx.retryFn) {
        await ctx.retryFn();
      }
    } catch { ok = false; }
    if (ok) {
      const reloading = key === 'clearcache' || key === 'reload';
      notice.status('fixed', reloading ? 'Reloading\u2026' : doneLabel(key, !!ctx.retryFn));
      if (!reloading) { setTimeout(() => notice.close(), ctx.retryFn ? 2200 : 4500); try { ctx.onFixed && ctx.onFixed(); } catch { /* ignore */ } }
    } else {
      notice.status('failed', 'Couldn\u2019t fix this automatically.');
    }
    return ok;
  }

  // Be honest: a passive wait/cool-down fixed nothing by itself, so say "try again".
  function doneLabel(k, retried) {
    if (retried) return 'Fixed \u2713';
    return ({
      waitOnline: 'Connection is back \u2014 you can continue.', cooldown: 'Ready \u2014 please try again.',
      retry: 'Ready \u2014 please try again.', reauth: 'Session refreshed \u2713 \u2014 please try again.',
      reconnect: 'Reconnected \u2713', trimcache: 'Cleaned up \u2713', softreset: 'Reset \u2713',
    })[k] || 'Done \u2713';
  }

  function fixLabel(k) {
    return ({
      waitOnline: 'Waiting for your connection\u2026', cooldown: 'Pausing briefly, then retrying\u2026',
      retry: 'Retrying\u2026', reauth: 'Refreshing your session\u2026', reconnect: 'Reconnecting to the server\u2026',
      clearcache: 'Updating to the latest version\u2026', reload: 'Reloading\u2026',
      trimcache: 'Cleaning up local cache\u2026', softreset: 'Resetting\u2026',
    })[k] || 'Fixing automatically\u2026';
  }

  async function copyText(t) {
    try { if (navigator.clipboard && navigator.clipboard.writeText) { await navigator.clipboard.writeText(t); return true; } } catch { /* fall through */ }
    try {
      const ta = document.createElement('textarea'); ta.value = t; ta.style.cssText = 'position:fixed;opacity:0;top:0';
      document.body.appendChild(ta); ta.select(); const ok = document.execCommand('copy'); ta.remove(); return ok;
    } catch { return false; }
  }

  // Sanitized support text: codes + timestamps only (see privacy note at top).
  function report() {
    const v = (IS_BROWSER && document.querySelector('meta[name="application-version"]')?.content) || '?';
    const lines = ['MiutChat diagnostics', 'version: ' + v, 'online: ' + (IS_BROWSER ? navigator.onLine : '?'), 'time: ' + new Date().toISOString(), ''];
    history.slice(-15).forEach(h => lines.push(new Date(h.t).toISOString().slice(11, 19) + '  ' + h.id + '  ' + h.ref + (h.kind ? '  [' + h.kind + ']' : '')));
    return lines.join('\n');
  }

  /* ═════════════ 7. Firestore listener watchdog ═════════════ */
  // Replaces the silent `() => {}` error callbacks: a dead listener means the
  // chat quietly stops updating, which is the worst kind of failure.
  function listenerErrorHandler(name, restart, opts) {
    opts = opts || {};
    let n = 0, resetTimer = null, giveUp = false, pending = false;
    return function onListenerError(err) {
      if (giveUp || pending) return; // one restart at a time — extra errors are the same failure
      if (opts.isActive && !opts.isActive()) return; // person already left that room — nothing to heal
      const info = classify(err, { kind: 'listener', name });
      record(info, { kind: 'listener:' + name });
      n++;
      clearTimeout(resetTimer);
      const denied = info.id === 'blocked-by-rules';
      // permission-denied twice in a row is a real "you're out", not a stale token
      const max = denied ? 2 : (opts.max || 6);
      if (n > max) {
        giveUp = true;
        if (opts.quiet) return;
        const note = show(Object.assign({}, info, denied ? {
          title: 'You no longer have access to this room',
          detail: 'The room may have been closed or you may have been removed. Your messages are not lost on your device until you leave.',
          steps: ['Ask the admin to let you back in.', 'Or leave and create / join a new room.'],
        } : {
          title: 'Live updates paused',
          detail: 'MIUT couldn\u2019t keep the live connection to this room open. Messages you send still go through; tap Reconnect to resume live updates.',
        }), {});
        note.addAction(btnEl('Reconnect', true, async () => { giveUp = false; n = 0; note.status('fixing', 'Reconnecting\u2026'); await FIXES.reconnect(); try { await restart(); note.status('fixed', 'Reconnected \u2713'); setTimeout(() => note.close(), 1800); } catch { note.status('failed', 'Still can\u2019t connect.'); } }));
        return;
      }
      pending = true;
      (async () => {
        try {
          if (info.auto === 'reauth') await FIXES.reauth();
          if (IS_BROWSER && navigator.onLine === false) await waitForOnline(120000);
          else await sleep(backoff(n, opts.base || 1500, opts.cap || 30000));
          try { await restart(); } catch { /* next error callback will count it */ }
        } finally { pending = false; }
        // No new error for 20s after a restart ⇒ it's healthy again.
        resetTimer = setTimeout(() => { n = 0; }, opts.healthyMs || 20000);
        if (resetTimer.unref) resetTimer.unref();
      })();
    };
  }

  /* ═════════════ 8. Global handlers & lifecycle ═════════════ */

  const EXT_RE = /(chrome|moz|safari|ms-browser)-extension:\/\//i;
  let wentOfflineAt = 0;

  function install() {
    if (!IS_BROWSER || install.done) return; install.done = true;

    window.addEventListener('error', ev => {
      // Resource (script/link) load failures bubble only in the capture phase.
      const t = ev.target;
      if (t && t !== window && (t.tagName === 'SCRIPT' || t.tagName === 'LINK')) {
        const src = t.src || t.href || '';
        const critical = /firebasejs|\.min\.js|\.min\.css|\/lz-/.test(src);
        if (critical) handle({ name: 'Error', message: /firebasejs/.test(src) ? 'firebase sdk unavailable' : 'loading chunk failed' }, { kind: 'load' });
        return;
      }
      if (ev.filename && EXT_RE.test(ev.filename)) return; // browser-extension noise
      if (isNoise(ev.error || ev.message)) return;
      handle(ev.error || { name: 'Error', message: String(ev.message || '') }, { kind: 'runtime' });
    }, true);

    window.addEventListener('unhandledrejection', ev => {
      const r = ev.reason;
      if (r && r.stack && EXT_RE.test(String(r.stack))) return;
      handle(r, { kind: 'async' });
    });

    window.addEventListener('offline', () => { wentOfflineAt = Date.now(); callHook('offline'); });
    window.addEventListener('online', async () => {
      const wasOffline = wentOfflineAt && Date.now() - wentOfflineAt > 3000;
      wentOfflineAt = 0;
      lastShown.delete('offline'); // allow a fresh offline notice next time
      noticeById.get('offline')?.close();
      await FIXES.reauth();   // tokens often expire while offline
      await FIXES.reconnect();
      callHook('online');     // app re-sends failed messages / restarts listeners
      if (wasOffline) {
        const n = show({ id: 'back-online', type: 'network', severity: 'info', ref: 'online', title: 'Back online', detail: 'Reconnected \u2014 catching up on anything you missed.', steps: [], auto: null }, {});
        setTimeout(() => n.close(), 2600);
      }
    });

    // Back/forward cache restore and long background naps leave stale sockets/tokens.
    window.addEventListener('pageshow', ev => { if (ev.persisted) { FIXES.reauth(); FIXES.reconnect(); callHook('online'); } });
    let hiddenAt = 0;
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) { hiddenAt = Date.now(); return; }
      if (hiddenAt && Date.now() - hiddenAt > 60000) FIXES.reauth();
      hiddenAt = 0;
    });
  }

  /* ═════════════ Public API ═════════════ */
  const api = {
    classify, isNoise, handle, show, retry, guard, waitForOnline, sleep, backoff,
    register, listenerErrorHandler, fix: FIXES, unstickUI, report, install,
    // handy for the app's own optimistic-UI code
    friendly(e, ctx) { const i = classify(e, ctx); return { title: i.title, detail: i.detail, steps: i.steps, type: i.type, retry: i.retry, id: i.id }; },
    _rules: RULES,
  };

  root.MiutHeal = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  if (IS_BROWSER) {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', install, { once: true });
    else install();
  }
})(typeof window !== 'undefined' ? window : globalThis);
