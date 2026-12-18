
'use strict';
// @ts-check
// script internals are now encapsulated — only window.X exports below are public.

/* ── Global error telemetry ─────────────────────────────────────────────────
 * Catches all uncaught JS errors and unhandled promise rejections.
 * Reports to /api/csp-report (reuses the existing CF Function endpoint)
 * with a distinct type so server logs can split CSP vs JS errors.
 * Rate-limited to 5 reports per session to avoid flooding on bad states.
 * ───────────────────────────────────────────────────────────────────────── */
(function _installGlobalErrorHandlers() {
  let _errReportCount = 0;
  const _ERR_REPORT_LIMIT = 5;

  function _reportError(detail) {
    if (_errReportCount >= _ERR_REPORT_LIMIT) return;
    _errReportCount++;
    try {
      navigator.sendBeacon('/api/csp-report', JSON.stringify({
        type:      'js-error',
        message:   String(detail.message  || '').slice(0, 300),
        source:    String(detail.source   || '').slice(0, 200),
        lineno:    detail.lineno   || 0,
        colno:     detail.colno    || 0,
        stack:     String(detail.stack    || '').slice(0, 500),
        userAgent: navigator.userAgent.slice(0, 200),
        href:      location.pathname,
        ts:        Date.now(),
      }));
    } catch { /* sendBeacon may fail in some environments — never throw from error handler */ }
  }

  window.onerror = function (message, source, lineno, colno, error) {
    _sysConsole?.error?.('[MIUT] Uncaught error:', message, { source, lineno, colno, error });
    _reportError({ message, source, lineno, colno, stack: error?.stack });
    return false; // let browser default handling proceed
  };

  window.addEventListener('unhandledrejection', function (ev) {
    const reason = ev.reason;
    const message = reason instanceof Error ? reason.message : String(reason);
    _sysConsole?.error?.('[MIUT] Unhandled rejection:', message, reason);
    _reportError({
      message: 'UnhandledRejection: ' + message,
      stack:   reason instanceof Error ? reason.stack : '',
    });
  });
})();

// DevTools. Full mitigation requires ES module migration (type="module") which
// is a larger refactor outside this patch pass. The Firestore Security Rules
// (firestore.rules) provide the authoritative server-side enforcement regardless.

// Firebase configuration lives entirely in db-manager.js → _DB_CONFIGS[0].
// db-manager.js initialises all Firebase apps before app.js runs.
// app.js references apps by name ('miut-db0') — never calls initializeApp itself.
//
// NOTE on Anonymous Auth: the compat SDK is loaded via <script> tags, so use:
//   firebase.auth(app).signInAnonymously()   ← correct for this project
// NOT the ES module import style:
//   import { getAuth, signInAnonymously } from "firebase/auth"  ← wrong (needs bundler)

// Room codes are used as Firestore document IDs. Without an allowlist, special
// characters like / cause path-traversal, and . / .. cause SDK errors.
// Applied at every entry point (handleCreate, handleEnter, joinFromInvite).
const _ROOM_CODE_RE = /^[a-zA-Z0-9 _\-@#!?+*=.]{8,64}$/;
export const APP_VERSION = '1.0.0';

// Codes made entirely of punctuation/symbols, a single character repeated
// the whole way through ('------', '......'), or with runs of internal
// whitespace are all technically inside _ROOM_CODE_RE's charset but aren't
// anything a person would actually choose \u2014 in practice they're either a
// paste gone wrong or a low-entropy guess. None of this narrows the
// charset itself (every room code still gets put through the same SHA-256
// hash before it ever reaches Firestore \u2014 see roomHashId in db-manager.js
// \u2014 so these are quality/entropy checks, not a security boundary).
const _ALL_SAME_CHAR_RE = /^(.)\1+$/;

function validateRoomCode(code) {
  if (!code || typeof code !== 'string') {
    showError('Please enter a room code'); return false;
  }
  // Reject codes with zero-width or homoglyph-prone chars
  const cleaned = code.replace(/[\u200B-\u200D\uFEFF\u00AD]/g, '');
  if (cleaned !== code) { showError('Room code contains invalid characters'); return false; }
  if (code.length < 8) {
    showError('Room code must be at least 8 characters'); return false;
  }
  if (!_ROOM_CODE_RE.test(code)) {
    showError('Room code contains invalid characters. Use letters, numbers, spaces, or _ - @ # ! ? + * = .'); return false;
  }
  if (code === '.' || code === '..') {
    showError('Invalid room code'); return false;
  }
  if (!/[a-zA-Z0-9]/.test(code)) {
    showError('Room code needs at least one letter or number'); return false;
  }
  if (_ALL_SAME_CHAR_RE.test(code)) {
    showError('Room code is too simple \u2014 use a mix of characters'); return false;
  }
  if (/ {2,}/.test(code)) {
    showError('Room code can\u2019t contain repeated spaces'); return false;
  }
  return true;
}

// Provisional module boundary — extraction scaffolding, not a stable API.
export const CONFIG = {
  SESSION_KEY:        'miut_session_v2',
  ROOM_KEY:           'miut_room_v1',
  PREFS_KEY:          'miut_prefs_v1',
  TYPING_WRITE_MS:    6000,
  TYPING_EXPIRE_MS:   9000,
  TYPING_IDLE_MS:     3500,
  HEARTBEAT_MS:       90000,
  HEARTBEAT_SOLO_MS:  180000,
  PRESENCE_STALE_MS:  300000,
  MAX_FILE_BYTES:     25 * 1024 * 1024,


  CHUNK_BYTES:        600 * 1024,  // 600KB raw → ~800KB base64 + metadata < Firestore 1MB limit
  IDB_NAME:           'miut-v1',
  IDB_VER:            2,
  EDIT_WINDOW_MS:     2 * 60 * 1000,
  MAX_VOICE_SEC:      180,  // hard cap on a single recording — keeps a voice note comfortably inside MAX_FILE_BYTES/a handful of chunks instead of relying on that check to catch it after the fact
};
let _authReady = null;               // legacy — kept only for the pre-warm call below
const _authReadyByDb = new Map();    // dbName → Promise<uid> — auth is PER FIREBASE PROJECT

// Anonymous Auth uses the Firebase compat SDK (script-tag loaded).
// Compat syntax: firebase.auth(app).signInAnonymously()
// NOT the ES module syntax (import { getAuth } from "firebase/auth") — that needs a bundler.
//
// CRITICAL: each shard is a SEPARATE Firebase project, so an anonymous
// sign-in on one project grants NO identity on another — Firebase Auth
// UIDs and sessions are per-project, they don't carry over. Signing in
// once against a single "default" shard and reusing that uid everywhere
// (the original bug here) means every write to any OTHER shard has
// request.auth == null there, and every rule requiring isSignedIn()
// denies it — indistinguishable from "the rules are wrong" until you
// check that project's Authentication tab and find zero users. So this
// caches and resolves a separate sign-in PER dbName, and callers must
// resolve getDb(roomCode) FIRST, then authenticate against that same
// shard, not the other way around.
export async function ensureAuth(dbName) {
  const key = dbName || (window.__MIUT_DB_CONFIGS__ || []).find(d => d.active)?.name || 'miut-db0';
  if (_authReadyByDb.has(key)) { _log('log', `[MIUT ensureAuth] ${key} → cached promise (dbName passed in was ${dbName || '(none — defaulted)'})`); return _authReadyByDb.get(key); }
  _log('log', `[MIUT ensureAuth] ${key} → first call this tab (dbName passed in was ${dbName || '(none — defaulted)'})`);
  const p = (async () => {
    if (window._dbFirebaseReady) {
      try { await window._dbFirebaseReady; }
      catch (e) { _authReadyByDb.delete(key); throw e; }
    } else {
      await Promise.resolve();
      if (typeof firebase === 'undefined') {
        throw new Error('Firebase SDK unavailable — check your connection or ad blocker.');
      }
    }
    // Retry up to 3 times with exponential backoff for network failures
    let lastErr;
    for (let attempt = 0; attempt < 3; attempt++) {
      if (attempt > 0) await new Promise(r => setTimeout(r, 900 * Math.pow(2, attempt - 1)));
      try {
        // Delegates the actual sign-in to db-manager.js's single shared
        // cache (window.ensureShardAuth) instead of running an independent
        // onAuthStateChanged/signInAnonymously sequence here. db-manager.js
        // may already have a sign-in for this exact shard in flight or
        // done — from warmJoin() on focus, prefetchRoom() while the user
        // was still typing the code, or getDb()'s own speculative guess —
        // and this is what lets that work actually get reused here instead
        // of silently racing a second signInAnonymously() call against the
        // same shard. Falls back to the original direct sequence only if
        // db-manager.js hasn't loaded ensureShardAuth for some reason.
        const uid = typeof window.ensureShardAuth === 'function'
          ? await window.ensureShardAuth(key)
          : await new Promise((resolve, reject) => {
              try {
                const authApp  = firebase.app(key);
                const authInst = firebase.auth(authApp);
                const unsub = authInst.onAuthStateChanged(user => {
                  unsub();
                  if (user) { resolve(user.uid); return; }
                  authInst.signInAnonymously()
                    .then(cred => resolve(cred.user.uid))
                    .catch(reject);
                }, reject);
              } catch (err) { reject(err); }
            });
        _log('log', `[MIUT ensureAuth] ${key} → signed in as ${uid} (attempt ${attempt + 1})`);
        return uid;
      } catch (err) {
        lastErr = err;
        const code = err?.code || '';
        _log('warn', `[MIUT ensureAuth] ${key} attempt ${attempt + 1} failed — code: ${code || '(none)'} message: ${err?.message || err}`);
        // Only retry transient network errors, not config errors
        if (code.startsWith('auth/') && !code.includes('network') && !code.includes('too-many-requests')) break;
      }
    }
    _log('error', `[MIUT ensureAuth] ${key} → giving up after retries — code: ${lastErr?.code || '(none)'} message: ${lastErr?.message || lastErr}`);
    _authReadyByDb.delete(key);
    throw lastErr;
  })().catch(err => { _authReadyByDb.delete(key); throw err; });
  _authReadyByDb.set(key, p);
  return p;
}

export let state = {
  me:         null,
  roomCode:   null,
  prefs: {
    sound:            true,
    approvalRequired: false,
    enterToSend:      true,    // on by default — Enter sends, Shift+Enter = newline
    // Explicit user intent for push — the ONLY thing that turns push on,
    // set exclusively from the Settings toggle (no auto-prompt anywhere
    // else). Tracked SEPARATELY from the
    // browser's Notification.permission — permission, once granted, can
    // never be revoked by JS (only the person can do that in their
    // browser's own site settings), so it can't double as "did they turn
    // the Settings toggle off." Without this flag, syncPushSubscriptionForRoom
    // had no way to know the toggle was switched off and would silently
    // resubscribe on the very next room join.
    pushEnabled:      false,
  },
};

// sw-bridge.js (a separate <script> loaded after this one) needs to read
// `state`/`db` too. In raw, unminified source that "just worked" because
// every classic <script> on a page shares one global lexical scope — a
// bare `let`/`const` in one file is visible by name in another, even
// though it never becomes a window.* property on its own. That held up
// in a direct headless-browser test, but the ACTUAL deployed files go
// through esbuild with --bundle=false --minify-identifiers (build.js),
// which processes each file in isolation: esbuild has no idea sw-bridge.js
// also references the name `state`/`db`, so it freely renames this
// declaration to something short (`a`, `o`, whatever) inside app.min.js
// alone — silently severing the cross-file reference in the deployed
// build even though the unminified source and local tests looked fine.
// An explicit `window.state`/`window.db` accessor survives minification
// because "state"/"db" there are object PROPERTY names (string keys),
// which esbuild's identifier minifier never touches — only bare variable
// and declaration names get renamed. This is also why db needs a
// get/set pair instead of a single assignment: db is reassigned in
// several places below (new shard, new room), and the accessor keeps
// window.db pointed at whatever the current value is without having to
// touch every reassignment site.
Object.defineProperty(window, 'state', {
  get()  { return state; },
  set(v) { state = v; },
  configurable: true,
});

export let db             = null;

export function setRoomSalt(value) { _roomSalt = value; }
Object.defineProperty(window, 'db', {
  get()  { return db; },
  set(v) { db = v; },
  configurable: true,
});
let _unsubMsgs     = null;
let _unsubMembers  = null;
let _unsubTyping   = null;
let _heartbeat     = null;
let _typingTimer   = null;
let _lastTypeWrite = 0;
let _isTyping      = false;
let _sidebarOpen   = false;
let _renderedIds   = new Set();
let _lastCachedTs  = 0;
let _idb           = null;
let _onlineCount   = 0;
let _sigPrivKey    = null;
let _pubKeyB64     = null;

// ─── Advanced security & feature state ───────────────────────────────────────
let _integrityViolations = 0;         // count of failed signature verifications
let _readReceiptTimer  = null;        // debounce handle for bulk read-receipt writes
let _pendingReadAcks   = new Set();   // docIds queued to be marked as read
let _expiryTimer       = null;        // setInterval handle for message expiry sweep
// ─────────────────────────────────────────────────────────────────────────────

export function _lruMap(maxSize) {
  const m = new Map();
  return {
    has: k => m.has(k),
    get(k) {
      if (!m.has(k)) return undefined;
      const v = m.get(k); m.delete(k); m.set(k, v); return v;
    },
    set(k, v) {
      if (m.has(k)) m.delete(k);
      else if (m.size >= maxSize) m.delete(m.keys().next().value);
      m.set(k, v);
    },
  };
}

const _pubKeyCache = _lruMap(200); // LRU-capped; was unbounded Map
let _unsubApproval   = null;
let _isAdmin         = false;
let _membersCanManage = false;
let _lastMembersSnap = null;
let _rawMembersSnap  = null;
let _presenceTimer   = null;
const PRESENCE_REFRESH_MS = 60000;
function _canManage() { return _isAdmin || _membersCanManage; }
function _refreshManageUI() {
  if (_lastMembersSnap) renderMembers(_lastMembersSnap);
  if ($('settings-modal')?.style.display === 'flex') openSettings();
}
let _presenceSettled = false;
let _roomWasEmpty    = false; // tracks whether the room-expiry countdown is currently pending (see startPresenceListener)


// ── Multi-select state ────────────────────────────────────────────
let _selectMode    = false;
const _selectedIds = new Set(); // docId set


let _unreadCount     = 0;

/**
 * Single place that changes _unreadCount — keeps the tab title, the PWA
 * home-screen/taskbar icon badge (Badging API), and the in-app scroll-FAB
 * badge all in sync, so adding a future unread-count consumer can't
 * forget one of them the way three separate inline mutations could.
 * setAppBadge/clearAppBadge are feature-detected (only installed PWAs on
 * a browser that supports it get the icon badge — Android Chrome does;
 * this silently no-ops everywhere else) and best-effort: a rejected
 * promise here must never surface as an error to the person chatting.
 */
function _setUnreadCount(n) {
  _unreadCount = n;
  document.title = n > 0 && document.hidden ? `(${n}) MIUT` : 'MIUT';
  if (navigator.setAppBadge) {
    (n > 0 ? navigator.setAppBadge(n) : navigator.clearAppBadge()).catch(() => {});
  }
}

function openIDB() {
  if (_idb) return Promise.resolve(_idb);
  return new Promise((res, rej) => {
    const req = indexedDB.open(CONFIG.IDB_NAME, CONFIG.IDB_VER);
    req.onupgradeneeded = e => {
      const d = e.target.result;
      if (!d.objectStoreNames.contains('msgs')) {
        const s = d.createObjectStore('msgs', { keyPath: 'id' });
        s.createIndex('room_ts', ['room', 'ts']);
      }
      if (!d.objectStoreNames.contains('meta'))
        d.createObjectStore('meta', { keyPath: 'k' });
      if (!d.objectStoreNames.contains('blobs'))
        d.createObjectStore('blobs', { keyPath: 'id' });

      if (!d.objectStoreNames.contains('sigkey'))
        d.createObjectStore('sigkey', { keyPath: 'id' });
      if (!d.objectStoreNames.contains('pubkeys'))
        d.createObjectStore('pubkeys', { keyPath: 'uid' });
    };
    req.onsuccess = e => { _idb = e.target.result; res(_idb); };
    req.onerror   = e => rej(e.target.error);
  });
}
async function idbTx(stores, mode, fn) {
  const db = await openIDB();
  return new Promise((res, rej) => {
    const tx = db.transaction(stores, mode);
    let _result;
    tx.oncomplete = () => res(_result);
    tx.onerror    = e => rej(e.target.error);
    tx.onabort    = e => rej(e.target.error || new Error('IDB transaction aborted'));
    fn(tx, v => { _result = v; }, rej);
  });
}

export async function idbPut(store, val) {
  return idbTx(store, 'readwrite', (tx, res) => {
    const req = tx.objectStore(store).put(val);
    req.onsuccess = () => res(req.result);
  });
}

export async function idbGetAll(store) {
  return idbTx(store, 'readonly', (tx, res) => {
    const req = tx.objectStore(store).getAll();
    req.onsuccess = () => res(req.result || []);
  });
}

export async function idbGetMeta(k) {
  return idbTx('meta', 'readonly', (tx, res) => {
    const req = tx.objectStore('meta').get(k);
    req.onsuccess = () => res(req.result?.v ?? null);
  });
}
export async function idbSetMeta(k, v) { return idbPut('meta', { k, v }); }
export async function idbGetBlob(id) {
  return idbTx('blobs', 'readonly', (tx, res) => {
    const req = tx.objectStore('blobs').get(id);
    req.onsuccess = () => res(req.result?.bytes ?? null);
  });
}
export async function idbSetBlob(id, bytes) { return idbPut('blobs', { id, bytes }); }
function _createdMs(data) {
  const c = data?.createdAt;
  if (!c) return 0;
  if (typeof c.toMillis === 'function') return c.toMillis();
  if (typeof c.seconds === 'number') return c.seconds * 1000 + Math.floor((c.nanoseconds || 0) / 1e6);
  if (typeof c._seconds === 'number') return c._seconds * 1000 + Math.floor((c._nanoseconds || 0) / 1e6);
  return typeof c === 'number' ? c : 0;
}

export function _msgSortTs(data) {
  return _createdMs(data) || data?.ts || Date.now();
}

export function _placeMsg(area, el, data, insertBeforeEl) {
  const t = _msgSortTs(data);
  el.dataset.sortTs = String(t);
  if (insertBeforeEl && insertBeforeEl.parentNode === area) { area.insertBefore(el, insertBeforeEl); return; }
  let ref = null;
  for (let n = area.lastElementChild; n; n = n.previousElementSibling) {
    const s = n.dataset ? n.dataset.sortTs : undefined;
    if (s === undefined) continue;
    if (+s > t) ref = n; else break;
  }
  if (ref) area.insertBefore(el, ref); else area.appendChild(el);
}

async function cacheMsg(docId, room, data) {
  try {
    const ts = data.createdAt?.toMillis?.() ?? data.ts ?? 0;
    await idbPut('msgs', { id: docId, room, data, ts });
    // Only update high-water mark if ts is meaningful (non-zero)
    if (ts > 0) {
      const prev = (await idbGetMeta(`ts:${room}`)) || 0;
      if (ts > prev) await idbSetMeta(`ts:${room}`, ts);
    }
  } catch {}
}
async function loadCached(room) {
  try {
    const idb = await openIDB();
    return await new Promise((res, rej) => {
      const tx    = idb.transaction('msgs', 'readonly');
      const idx   = tx.objectStore('msgs').index('room_ts');
      const range = IDBKeyRange.bound([room, 0], [room, Infinity]);
      const req   = idx.getAll(range);
      req.onsuccess = () => res(req.result || []);
      req.onerror   = () => rej(req.error);
    });
  } catch { return []; }
}
async function clearCacheForRoom(room) {
  // A room's unsent draft must not outlive the room (leave / expiry / removal all come through here).
  try {
    const d = JSON.parse(sessionStorage.getItem('miut_drafts') || '{}') || {};
    if (d[room]) { delete d[room]; sessionStorage.setItem('miut_drafts', JSON.stringify(d)); }
  } catch {}
  try {
    const idb     = await openIDB();
    const records = await loadCached(room);
    await new Promise((res, rej) => {
      const tx  = idb.transaction(['msgs', 'meta'], 'readwrite');
      tx.oncomplete = res;
      tx.onerror    = e => rej(e.target.error);
      tx.onabort    = e => rej(e.target.error);
      records.forEach(r => tx.objectStore('msgs').delete(r.id));
      tx.objectStore('meta').delete(`ts:${room}`);
    });
  } catch {}
}

export let _roomEpoch   = 0;
export let _roomSalt    = /** @type {string|null} */ (null); // null = legacy deterministic salt
// Separate from _roomEpoch (encryption key rotation) — this one versions the
// invite-link tag (see _inviteTagOf/rotateInviteLink). Rotating it makes
// every previously-shared "#j=" link stop validating in joinFromInvite(),
// without touching the room's encryption key at all.
let _roomInviteEpoch = 0;
let _unsubRoom   = null;
let _roomPushUids = null;

const _importedPubKeys = _lruMap(200);  // b64 → CryptoKey

// ─── Auto epoch rotation counters ────────────────────────────────────────────
const _AUTO_EPOCH_MSG_COUNT = 100; // rotate key every N messages (admin only)
let   _msgsSinceEpoch       = 0;
// ─────────────────────────────────────────────────────────────────────────────

function _b64uEnc(buf) {
  let s = ''; const u = new Uint8Array(buf);
  for (let i = 0; i < u.length; i += 8192) s += String.fromCharCode(...u.subarray(i, i + 8192));
  return btoa(s).replace(/\+/g,'-').split('/').join('_').replace(/=/g,'');
}
export function _b64uDec(s) {
  return Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
}
let _compressionSupported = null;
export async function _testCompression() {
  if (_compressionSupported !== null) return _compressionSupported;
  try {
    if (typeof CompressionStream === 'undefined' || typeof DecompressionStream === 'undefined') {
      _compressionSupported = false; return false;
    }
    const cs = new CompressionStream('deflate-raw');
    const w  = cs.writable.getWriter();
    w.write(new TextEncoder().encode('test'));
    w.close();
    const reader = cs.readable.getReader();
    const { value } = await reader.read();
    _compressionSupported = value instanceof Uint8Array && value.length > 0;
  } catch {
    _compressionSupported = false;
  }
  return _compressionSupported;
}


// ─── Text message encryption — single production crypto implementation ──────
// Delegates entirely to MiutCryptoBridge (crypto-engine.js / crypto-worker.js):
// PBKDF2+HKDF per-epoch keys, AES-256-GCM with AAD binding roomId/senderId/
// epoch/timestamp, and its own internal compression. No pre-cipher byte
// shuffle — AES-GCM's authentication tag already makes any tampering
// detectable, so that added complexity without adding security.
// New messages are tagged "x1:"; anything else is a pre-unification message
// this build can no longer read.
async function enc(text, code, senderId) {
  try {
    // PART 5: beforeEncrypt hook
    const _hookPayload = (typeof runHooks === 'function')
      ? await runHooks('beforeEncrypt', { text, code })
      : { text, code };
    const _text = (_hookPayload && _hookPayload.text !== undefined) ? _hookPayload.text : text;

    await MiutCryptoBridge.init();
    const sid    = senderId || state.me?.id || '';
    const epoch  = _roomEpoch;
    const result = await MiutCryptoBridge.encryptText(_text, code, sid, epoch, _roomSalt || undefined);
    const out    = `x1:${_b64uEnc(result.data)}`;

    // PART 5: afterEncrypt hook
    if (typeof runHooks === 'function') await runHooks('afterEncrypt', { result: out, epoch });

    return out;
  } catch { return ''; }
}
function _primeCrypto(code, epoch, salt) {
  if (!code) return;
  MiutCryptoBridge.init().then(() => MiutCryptoBridge.primeKey?.(code, epoch, salt || undefined)).catch(() => {});
}

function _setLoadingLabel(btn, text) {
  const span = btn?.querySelector('span');
  if (span && btn.disabled) span.textContent = text;
}

export async function dec(payload, code, senderId) {
  if (!payload) return '';
  // Not an "x1:" envelope — this is a message encrypted under a format
  // this build removed support for entirely (see enc()'s comment above),
  // not a session/auth problem. There's no key or retry that recovers it:
  // the old cipher layout itself is gone from this codebase. The previous
  // copy here ("rejoin room to continue") was actively misleading — it
  // told people an action existed that would fix this when none does,
  // which is exactly why rejoining (or even refreshing) never changed
  // anything and the same message kept reappearing.
  if (!payload.startsWith('x1:')) return '[message from before an encryption format change — can’t be decrypted]';
  try {
    await MiutCryptoBridge.init();
    const raw = _b64uDec(payload.slice(3));
    try {
      return await MiutCryptoBridge.decryptText(raw, code, senderId || '', _roomEpoch, _roomSalt || undefined);
    } catch (e) {
      // _roomSalt is a module-level var set once from the room doc on
      // join/boot. If a decrypt runs before that read resolves (or it
      // silently failed and nothing retried it), every message in this
      // room fails with a GCM auth error that looks identical to real
      // corruption. One self-heal attempt: re-read the room doc directly
      // and retry before giving up, instead of leaving the room's crypto
      // permanently out of sync with Firestore for the rest of the tab's
      // life.
      if (code === state.roomCode && db) {
        try {
          const roomSnap = await db.collection('rooms').doc(code).get();
          const freshSalt = roomSnap.exists ? (roomSnap.data()?.salt || null) : null;
          if (freshSalt && freshSalt !== _roomSalt) {
            _roomSalt = freshSalt;
            return await MiutCryptoBridge.decryptText(raw, code, senderId || '', _roomEpoch, _roomSalt);
          }
        } catch {}
      }
      _log('warn', '[MIUT decrypt] failed for room', code, {
        hasSalt: !!_roomSalt, epoch: _roomEpoch, senderIdPresent: !!senderId, err: e?.message,
      });
      return '[encrypted]';
    }
  } catch { return '[encrypted]'; }
}


const _EC_ALGO = { name: 'ECDSA', namedCurve: 'P-256' };
const _EC_SIGN = { name: 'ECDSA', hash: 'SHA-256' };

let _sigInitInFlight = null;
function initSigningKey() {
  if (!_sigInitInFlight) _sigInitInFlight = _initSigningKeyImpl().finally(() => { _sigInitInFlight = null; });
  return _sigInitInFlight;
}
async function _initSigningKeyImpl() {
  try {
    const idb = await openIDB();
    const row = await new Promise((res, rej) => {
      const tx = idb.transaction('sigkey', 'readonly');
      const req = tx.objectStore('sigkey').get('my');
      req.onsuccess = () => res(req.result ?? null);
      req.onerror   = () => rej(req.error);
    });
    if (row?.priv && row?.pubB64) {
      _sigPrivKey = await crypto.subtle.importKey('pkcs8', _b64uDec(row.priv), _EC_ALGO, false, ['sign']);
      _pubKeyB64  = row.pubB64;
      return;
    }
    const kp      = await crypto.subtle.generateKey(_EC_ALGO, true, ['sign', 'verify']);
    const privRaw = await crypto.subtle.exportKey('pkcs8', kp.privateKey);
    const pubRaw  = await crypto.subtle.exportKey('spki',  kp.publicKey);
    const privB64 = _b64uEnc(privRaw);
    const pubB64  = _b64uEnc(pubRaw);
    _sigPrivKey   = await crypto.subtle.importKey('pkcs8', privRaw, _EC_ALGO, false, ['sign']);
    _pubKeyB64    = pubB64;
    await new Promise((res, rej) => {
      const tx  = idb.transaction('sigkey', 'readwrite');
      const req = tx.objectStore('sigkey').put({ id: 'my', priv: privB64, pubB64 });
      req.onsuccess = res; req.onerror = rej;
    });
  } catch (e) {
    // A transient failure here (IDB blocked by another tab, quota hit,
    // private-browsing restrictions, etc.) used to unconditionally null
    // out _sigPrivKey/_pubKeyB64 — including when this function was being
    // re-run on a reconnect and a working key from earlier in the session
    // already existed. That silently turned off signing (and stopped
    // publishing a pubKey) for the rest of the session even though nothing
    // was actually wrong with the key itself. Only clear if we don't
    // already have a usable key.
    if (!_sigPrivKey || !_pubKeyB64) {
      _sigPrivKey = null; _pubKeyB64 = null;
    }
  }
}

export async function signMsg(senderId, ts, encText) {
  if (!_sigPrivKey) await initSigningKey(); // lazy retry — idempotent, loads the existing keypair rather than generating a new one
  if (!_sigPrivKey) return null;
  try {
    const buf = new TextEncoder().encode(`${senderId}|${ts}|${encText}`);
    const sig = await crypto.subtle.sign(_EC_SIGN, _sigPrivKey, buf);
    return _b64uEnc(sig);
  } catch (e) {  return null; }
}

async function verifyMsg(sig, senderId, ts, encText, pubKeyB64) {
  if (!sig || !pubKeyB64) return 'unsigned';
  try {
    const key = await _importPubKey(pubKeyB64);
    const buf = new TextEncoder().encode(`${senderId}|${ts}|${encText}`);
    const ok  = await crypto.subtle.verify(_EC_SIGN, key, _b64uDec(sig), buf);
    return ok ? 'verified' : 'failed';
  } catch { return 'failed'; }
}
async function _importPubKey(b64) {
  if (_importedPubKeys.has(b64)) return _importedPubKeys.get(b64);
  const key = await crypto.subtle.importKey('spki', _b64uDec(b64), _EC_ALGO, false, ['verify']);
  _importedPubKeys.set(b64, key);
  return key;
}

async function getPubKey(uid) {
  if (uid === state.me?.id) return _pubKeyB64;
  if (_pubKeyCache.has(uid)) return _pubKeyCache.get(uid);
  try {
    const idb = await openIDB();
    const row = await new Promise((res) => {
      const tx  = idb.transaction('pubkeys', 'readonly');
      const req = tx.objectStore('pubkeys').get(uid);
      req.onsuccess = () => res(req.result ?? null);
      req.onerror   = () => res(null);
    });
    if (row?.pubB64) { _pubKeyCache.set(uid, row.pubB64); return row.pubB64; }
  } catch {}
  if (!state.roomCode) return null;
  try {
    const snap   = await db.collection('rooms').doc(state.roomCode).collection('members').doc(uid).get();
    const pubB64 = snap.data()?.pubKey ?? null;
    if (pubB64) { _pubKeyCache.set(uid, pubB64); _cachePubKeyIDB(uid, pubB64); }
    return pubB64;
  } catch { return null; }
}

async function _cachePubKeyIDB(uid, pubB64) {
  try {
    const idb = await openIDB();
    await new Promise((res, rej) => {
      const tx  = idb.transaction('pubkeys', 'readwrite');
      const req = tx.objectStore('pubkeys').put({ uid, pubB64 });
      req.onsuccess = res; req.onerror = rej;
    });
  } catch {}
}

async function verifyAndBadge(data, docId) {
  if (!data.sig) return;
  const wrap = document.querySelector(`.msg-wrapper[data-doc-id="${CSS.escape(docId)}"]`);
  if (!wrap) return;
  const pubB64 = await getPubKey(data.senderId);
  const result = await verifyMsg(data.sig, data.senderId, data.ts, data.enc, pubB64);
  if (result === 'failed') {
    wrap.style.display = 'none';
    wrap.setAttribute('data-sig-blocked', '1');
  }
}

export const $  = id  => document.getElementById(id);

// Production builds run esbuild with --drop:console (see build.js) to strip
// debug output shipped to end users. That's fine for routine logs, but it
// also silently strips every console.warn we use to surface REAL failures
// (a background write failing, epoch rotation being rejected, etc.) —
// meaning those warnings never actually reached anyone testing the
// deployed app, only local/dev builds. esbuild's drop only pattern-matches
// direct `console.xxx(...)` call sites, so routing through this one level
// of indirection lets diagnostically-important logs survive into
// production while routine ones can still use console.* directly.
const _sysConsole = window.console;
export function _log(level, ...args) { try { _sysConsole?.[level]?.(...args); } catch {} }
const qs = sel => document.querySelector(sel);

export function esc(s) {
  // Single quotes too: every template here uses double-quoted attributes so it was safe, but one single-quoted attribute
  // added later would have been an XSS hole.
  return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}

/* SPOILER-BEGIN */
// Spoilers: ||hidden text|| renders as a block that is revealed by tapping it.
// Runs on already-esc()-escaped HTML like the other inline formats, so the
// delimiters can only ever produce this one fixed tag. The opening || must be
// followed, and the closing || preceded, by a non-space, so ordinary prose such
// as "a || b || c" is left alone. Inline code spans are skipped.
const _SPOILER_RE = /\|\|(?=\S)([^\n|]*?\S)\|\|/g;

function _spoilerize(html) {
  const parts = String(html).split(/(<code class="msg-inline-code">[\s\S]*?<\/code>)/);
  for (let i = 0; i < parts.length; i += 2) {
    parts[i] = parts[i].replace(_SPOILER_RE,
      '<span class="msg-spoiler" role="button" tabindex="0" aria-label="Spoiler, activate to reveal">$1</span>');
  }
  return parts.join('');
}

// Plain-text surfaces (reply bar, quoted replies) must never show spoiler text.
function maskSpoilers(text) {
  return String(text).replace(_SPOILER_RE, (_, inner) => '\u25AE'.repeat(Math.min(Math.max(inner.length, 3), 8)));
}
/* SPOILER-END */

/* APPEARANCE-BEGIN */
const TEXT_SCALES = { sm: 0.92, md: 1, lg: 1.12, xl: 1.26 };

function _textSizeOf(prefs) {
  const v = prefs && prefs.textSize;
  return Object.prototype.hasOwnProperty.call(TEXT_SCALES, v) ? v : 'md';
}

// Lite mode drops blur and animation. An explicit choice always wins; otherwise
// it switches on by itself for people who asked their device to save data or
// reduce transparency, and for low-memory devices.
function _liteOn(prefs, env) {
  if (prefs && typeof prefs.lite === 'boolean') return prefs.lite;
  if (!env) return false;
  if (env.saveData === true || env.reducedTransparency === true) return true;
  return typeof env.deviceMemory === 'number' && env.deviceMemory <= 2;
}
/* APPEARANCE-END */

function applyAppearance() {
  const root = document.documentElement;
  root.style.setProperty('--text-scale', String(TEXT_SCALES[_textSizeOf(state.prefs)]));
  const env = {
    saveData: navigator.connection?.saveData,
    deviceMemory: navigator.deviceMemory,
    reducedTransparency: !!window.matchMedia?.('(prefers-reduced-transparency: reduce)').matches,
  };
  root.toggleAttribute('data-lite', _liteOn(state.prefs, env));
}

function _syncAppearanceControls() {
  const lite = $('lite-toggle');
  if (lite) lite.checked = document.documentElement.hasAttribute('data-lite');
  const size = _textSizeOf(state.prefs);
  document.querySelectorAll('#text-size-group [data-size]').forEach(b => {
    const on = b.dataset.size === size;
    b.classList.toggle('active', on);
    b.setAttribute('aria-checked', on ? 'true' : 'false');
  });
}

// Every setting in the modal now persists itself the instant it changes —
// there's no longer a single catch-all "Save" button it depends on, so
// closing the modal any way (the × button, tapping the backdrop, or the
// panel's own Done button) never silently discards anything.
function _persistPrefs() {
  try { localStorage.setItem(CONFIG.PREFS_KEY, JSON.stringify(state.prefs)); } catch {}
}

// ── App Lock (fingerprint / Face ID) ───────────────────────────────────────
// Purely client-side: a WebAuthn "platform authenticator" credential is
// created and verified entirely by the browser/OS. We never send a
// challenge to our own server and never verify an attestation — the only
// thing MIUT itself stores is the credential id, so it can ask the same
// authenticator "was that really them?" again on every launch. This is a
// local app-lock (like a banking app's "unlock with fingerprint" screen),
// not a login system — it doesn't change who's signed in to the room.
const APPLOCK_CRED_KEY = 'miut_applock_cred_v1';

async function _appLockSupported() {
  try {
    if (!window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable) return false;
    return await PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable();
  } catch { return false; }
}

async function enableAppLock() {
  if (!(await _appLockSupported())) {
    toast('Not available', 'Your device or browser doesn’t support fingerprint/Face ID unlock', 'err');
    return false;
  }
  try {
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        rp: { name: 'MIUT' },
        user: {
          id: crypto.getRandomValues(new Uint8Array(16)),
          name: 'miut-app-lock',
          displayName: 'MIUT app lock',
        },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: { authenticatorAttachment: 'platform', userVerification: 'required', residentKey: 'discouraged' },
        timeout: 60000,
      },
    });
    if (!cred) return false;
    localStorage.setItem(APPLOCK_CRED_KEY, _b64uEnc(cred.rawId));
    state.prefs.appLock = true;
    _persistPrefs();
    toast('App Lock on', 'MIUT will ask for your fingerprint or Face ID on launch', 'ok');
    return true;
  } catch (err) {
    _log('warn', '[MIUT] App Lock setup failed:', err);
    toast('Couldn’t set up App Lock', err?.name === 'NotAllowedError' ? 'Cancelled or not confirmed' : 'Try again', 'err');
    return false;
  }
}

function disableAppLock() {
  state.prefs.appLock = false;
  _persistPrefs();
  try { localStorage.removeItem(APPLOCK_CRED_KEY); } catch {}
}

async function _verifyAppLock() {
  const credB64 = localStorage.getItem(APPLOCK_CRED_KEY);
  if (!credB64) return true; // lock is on in prefs but no credential registered — don't strand the person out
  try {
    await navigator.credentials.get({
      publicKey: {
        challenge: crypto.getRandomValues(new Uint8Array(32)),
        allowCredentials: [{ id: _b64uDec(credB64), type: 'public-key' }],
        userVerification: 'required',
        timeout: 60000,
      },
    });
    return true;
  } catch {
    return false;
  }
}

// Shown as early as possible on boot (right after prefs load, well before
// rooms/messages render) so nothing behind it is visible to someone who
// just picks up the phone. The rest of boot keeps running underneath it —
// this only blocks what's seen and touched, not the connection warm-up —
// so there's zero change to existing load timing/behavior once unlocked.
function _showAppLockScreen() {
  if ($('applock-screen')) return;
  const el = document.createElement('div');
  el.id = 'applock-screen';
  el.innerHTML = `
    <div class="applock-card">
      <div class="applock-icon">
        <svg viewBox="0 0 24 24" fill="none" width="40" height="40" aria-hidden="true">
          <rect x="5" y="11" width="14" height="9" rx="2" stroke="currentColor" stroke-width="1.6"/>
          <path d="M8 11V8a4 4 0 118 0v3" stroke="currentColor" stroke-width="1.6"/>
        </svg>
      </div>
      <div class="applock-title">MIUT is locked</div>
      <div class="applock-sub">Unlock with your fingerprint or face to continue</div>
      <button type="button" class="applock-btn" id="applock-unlock-btn">Unlock</button>
    </div>`;
  document.body.appendChild(el);
  const tryUnlock = async () => {
    const btn = $('applock-unlock-btn');
    if (btn) { btn.disabled = true; btn.textContent = 'Checking…'; }
    const ok = await _verifyAppLock();
    if (ok) { $('applock-screen')?.remove(); return; }
    if (btn) { btn.disabled = false; btn.textContent = 'Try again'; }
  };
  $('applock-unlock-btn')?.addEventListener('click', tryUnlock);
  // Many platforms require the tap above to grant the user-gesture WebAuthn
  // needs, but trying once right away costs nothing where it IS allowed
  // (e.g. desktop Chrome with Touch ID) and can unlock instantly.
  tryUnlock();
}

function setTextSize(size) {
  if (!Object.prototype.hasOwnProperty.call(TEXT_SCALES, size)) return;
  state.prefs.textSize = size;
  applyAppearance();
  _syncAppearanceControls();
  _persistPrefs();
}

function setLiteMode(on) {
  state.prefs.lite = !!on;
  applyAppearance();
  _syncAppearanceControls();
  _persistPrefs();
}

// How long a tapped spoiler stays visible before it conceals itself again —
// a "flash" reveal (like peeking at a blocked-out answer) rather than a
// permanent one-way reveal. Each element tracks its own pending hide timer
// so repeated taps keep resetting the clock instead of racing each other.
const _SPOILER_REVEAL_MS = 5000;
const _spoilerTimers = new WeakMap();

function _revealSpoiler(el) {
  el.classList.add('revealed');
  el.removeAttribute('role');
  el.removeAttribute('tabindex');
  el.removeAttribute('aria-label');
  const existing = _spoilerTimers.get(el);
  if (existing) clearTimeout(existing);
  _spoilerTimers.set(el, setTimeout(() => _concealSpoiler(el), _SPOILER_REVEAL_MS));
}

function _concealSpoiler(el) {
  _spoilerTimers.delete(el);
  el.classList.remove('revealed');
  el.setAttribute('role', 'button');
  el.setAttribute('tabindex', '0');
  el.setAttribute('aria-label', 'Spoiler, activate to reveal');
}

function _onSpoilerClick(e) {
  const el = e.target.closest?.('.msg-spoiler');
  if (!el) return;
  e.preventDefault();
  e.stopPropagation();
  // Tapping a revealed spoiler hides it again early; tapping a hidden one
  // reveals it (and starts/restarts the auto-hide timer).
  if (el.classList.contains('revealed')) { _concealSpoiler(el); return; }
  _revealSpoiler(el);
}

function _onSpoilerKey(e) {
  if (e.key !== 'Enter' && e.key !== ' ') return;
  const el = e.target.closest?.('.msg-spoiler');
  if (!el) return;
  e.preventDefault();
  if (el.classList.contains('revealed')) { _concealSpoiler(el); return; }
  _revealSpoiler(el);
}

function _onSearchShortcut(e) {
  if (!(e.ctrlKey || e.metaKey) || e.altKey || e.shiftKey || e.key.toLowerCase() !== 'k') return;
  if (!state.roomCode || !$('search-bar')) return;
  e.preventDefault();
  if (_searchActive) $('search-bar').querySelector('input')?.focus();
  else toggleSearch();
}

// ── Room code strength engine ────────────────────────────────────────────────
// Replaces the old single-function calcEntropy() with a layered evaluator:
// character/length validity are checked independently of pattern/dictionary
// detection, and a long "random-looking" code that's actually a known
// password or an obvious sequence is capped rather than scored on bit math
// alone. Levels/colors/bar-widths are UNCHANGED from the original 5-level
// meter — only what feeds the score changes.
const _ENTROPY_META = [
  { label: 'VERY WEAK',   color: '#ff4444', width: '15%'  },
  { label: 'WEAK',        color: '#ff8800', width: '30%'  },
  { label: 'FAIR',        color: '#fcc419', width: '55%'  },
  { label: 'STRONG',      color: '#51cf66', width: '78%'  },
  { label: 'VERY STRONG', color: '#2dd4bf', width: '100%' },
];

// Commonly chosen / breached-list style codes. Checked against the raw
// lowercased code AND a leetspeak-normalized version so "P@ssw0rd123" is
// caught the same as "password123". This is a short curated list, not a
// full breach-corpus lookup — it's meant to catch the obvious cases a
// person would type without thinking, not to replace real password audits.
const _COMMON_CODES = [
  'password', 'password1', 'password123', 'passw0rd',
  'welcome', 'welcome1', 'welcome123',
  'qwerty', 'qwerty123', 'qwertyuiop',
  '123456', '1234567', '12345678', '123456789', '1234567890',
  '11111111', '00000000', 'aaaaaaaa',
  'letmein', 'letmein123',
  'admin', 'admin123', 'administrator',
  'iloveyou', 'trustno1', 'dragon123', 'monkey123', 'sunshine1',
  'master123', 'changeme', 'changeit', 'abc123456', 'abcdefgh',
  'starwars1', 'football1', 'baseball1', 'superman1', 'whatever1',
  'miutchat', 'miutroom', 'testroom', 'testcode', 'roomcode',
];

const _KEYBOARD_ROWS = ['qwertyuiop', 'asdfghjkl', 'zxcvbnm', '1234567890'];
const _REPEAT_CHAR_RE  = /(.)\1{3,}/;      // same char 4+ times in a row, anywhere
const _REPEAT_GROUP_RE = /(.{2,4})\1{2,}/; // a 2-4 char group repeated 3+ times, e.g. "abcabcabc"

function _normalizeSubstitutions(s) {
  return s.toLowerCase()
    .replace(/@/g, 'a').replace(/4/g, 'a')
    .replace(/\$/g, 's').replace(/5/g, 's')
    .replace(/0/g, 'o')
    .replace(/3/g, 'e')
    .replace(/1/g, 'i').replace(/!/g, 'i')
    .replace(/\+/g, 't').replace(/7/g, 't');
}

function detectCommonCodes(code) {
  const lower = code.toLowerCase();
  const normalized = _normalizeSubstitutions(code);
  for (const common of _COMMON_CODES) {
    if (lower === common || lower.includes(common) || normalized === common || normalized.includes(common)) return true;
  }
  return false;
}

function _hasSequentialRun(code, minLen = 4) {
  const lower = code.toLowerCase();
  let ascRun = 1, descRun = 1;
  for (let i = 1; i < lower.length; i++) {
    const prev = lower.charCodeAt(i - 1), cur = lower.charCodeAt(i);
    if (cur === prev + 1) { ascRun++; descRun = 1; }
    else if (cur === prev - 1) { descRun++; ascRun = 1; }
    else { ascRun = 1; descRun = 1; }
    if (ascRun >= minLen || descRun >= minLen) return true;
  }
  return false;
}

function _hasKeyboardRun(code, minLen = 4) {
  const lower = code.toLowerCase();
  for (const row of _KEYBOARD_ROWS) {
    for (let i = 0; i <= row.length - minLen; i++) {
      const fwd = row.slice(i, i + minLen);
      const rev = fwd.split('').reverse().join('');
      if (lower.includes(fwd) || lower.includes(rev)) return true;
    }
  }
  return false;
}

function detectPatterns(code) {
  return {
    commonCode:    detectCommonCodes(code),
    sequential:    _hasSequentialRun(code),
    keyboard:      _hasKeyboardRun(code),
    repetition:    _REPEAT_CHAR_RE.test(code) || _ALL_SAME_CHAR_RE.test(code),
    repeatedGroup: _REPEAT_GROUP_RE.test(code),
  };
}

function validateCharacters(code) {
  for (const ch of code) {
    if (!/[a-zA-Z0-9 _\-@#!?+*=.]/.test(ch)) return { ok: false, invalidChar: ch };
  }
  return { ok: true, invalidChar: null };
}

function validateLength(code) {
  return { ok: code.length >= 8 && code.length <= 64, tooShort: code.length < 8, tooLong: code.length > 64 };
}

// Character-variety + length bit estimate, same math as the original
// calcEntropy(), then independently capped by whatever detectPatterns()
// found — patterns and common-code matches influence the score on their
// own rather than being folded into a single subtracted number.
function estimateStrength(code, patterns) {
  if (!code) return 0;
  let pool = 0;
  if (/[a-z]/.test(code)) pool += 26;
  if (/[A-Z]/.test(code)) pool += 26;
  if (/[0-9]/.test(code)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(code)) pool += 32;
  const unique = new Set(code).size;
  const diversity = unique / code.length;
  const bits = code.length * Math.log2(pool || 1) * diversity;

  let score;
  if (bits < 28) score = 0;
  else if (bits < 40) score = 1;
  else if (bits < 55) score = 2;
  else if (bits < 70) score = 3;
  else score = 4;

  if (patterns.commonCode) score = 0;
  else if (patterns.sequential || patterns.keyboard || patterns.repetition || patterns.repeatedGroup) {
    score = Math.min(score, 1);
  }
  return score;
}

// Kept for any external callers — now just the strength half of evaluateRoomCode().
function calcEntropy(code) {
  if (!code) return 0;
  return estimateStrength(code, detectPatterns(code));
}

function _suggestForCode(code, r) {
  if (r.invalidChar) return `Unsupported character detected: ${r.invalidChar}. Remove it to continue.`;
  if (!code) return 'Enter a room code.';
  if (code.length < 8) return `Keep going — room codes need at least 8 characters (${code.length}/8).`;
  if (code.length > 64) return 'Room code is too long — 64 characters max.';
  if (!r.hasLetterOrNumber) return 'Add at least one letter or number.';
  if (r.patterns.commonCode) return 'That looks like a commonly used code — choose something more unique.';
  if (r.patterns.sequential) return 'Avoid sequential patterns like "abcd" or "1234" — mix it up.';
  if (r.patterns.keyboard) return 'Avoid keyboard patterns like "qwerty" — mix it up.';
  if (r.patterns.repetition || r.patterns.repeatedGroup) return 'Avoid repeating characters or groups — add more variety.';
  if (/^[a-z]+$/.test(code)) return 'Mix in uppercase letters, numbers, or symbols for a stronger code.';
  if (r.score < 2) return 'Add more length or variety to strengthen this code.';
  return 'Good! Your room code meets the minimum security requirement.';
}

// The single entry point for everything about a candidate room code's
// strength: character validity, length, pattern/dictionary detection and
// the resulting 0–4 score, plus one prioritized suggestion string. This
// does NOT replace validateRoomCode()'s charset/format check (still used
// unchanged at every entry point including join/invite, so old codes
// keep working) — it's the additional strength layer applied only where
// a NEW code is being chosen (room creation).
function evaluateRoomCode(code) {
  code = code || '';
  const chars  = validateCharacters(code);
  const length = validateLength(code);
  const hasLetterOrNumber = /[a-zA-Z0-9]/.test(code);
  const patterns = detectPatterns(code);
  const score = estimateStrength(code, patterns);
  const r = {
    code, charsOk: chars.ok, invalidChar: chars.invalidChar,
    lengthOk: length.ok, tooShort: length.tooShort, tooLong: length.tooLong,
    hasLetterOrNumber, patterns, score, label: _ENTROPY_META[score].label,
  };
  r.valid = !!code && chars.ok && length.ok && hasLetterOrNumber && score >= 2;
  r.suggestion = _suggestForCode(code, r);
  return r;
}

function updateEntropyMeter(code) {
  const wrap    = $('entropy-wrap');
  const fill    = $('entropy-fill');
  const label   = $('entropy-label');
  const suggest = $('entropy-suggest');

  const r = evaluateRoomCode(code);

  if (!code) {
    if (wrap) wrap.style.display = 'none';
    if (suggest) suggest.textContent = '';
  } else {
    if (wrap) wrap.style.display = 'flex';
    const meta = _ENTROPY_META[r.score];
    if (fill)  { fill.style.width = meta.width; fill.style.background = meta.color; }
    if (label) { label.textContent = meta.label; label.style.color = meta.color; }
    if (suggest) { suggest.textContent = r.suggestion; suggest.style.color = r.valid ? 'var(--teal)' : ''; }
  }
  _updateCreateBtnState(r, code);
}

// The Create Room button only activates once the code passes every check
// (format + strength FAIR-or-higher) — not just rejected after a click.
function _updateCreateBtnState(r, code) {
  const btn = $('btn-create');
  if (!btn) return;
  btn.disabled = !code || !r.valid;
}

// Belt-and-suspenders: also wire a native DOM listener so Android virtual
// keyboards that swallow oninput HTML attributes still trigger the meter.
// Called once after DOM is ready (DOMContentLoaded fires before this via defer).
function _wireEntropyListeners() {
  const el = $('input-create-code');
  if (!el) return;
  ['input', 'keyup', 'compositionend'].forEach(ev => {
    el.addEventListener(ev, function () { updateEntropyMeter(el.value); });
  });
  updateEntropyMeter(el.value || ''); // set the button's initial disabled state on load
}

// Map Firebase error codes → { title, detail, icon, type }
// type: 'network' | 'auth' | 'quota' | 'permission' | 'notfound' | 'unknown'
const _ERROR_MAP = {
  // ── Firestore errors ──────────────────────────────────────────────────────
  'unavailable':              { title: 'Server unreachable',     detail: 'Check your connection and try again.',           icon: 'net', type: 'network'     },
  'network-request-failed':   { title: 'No internet connection', detail: 'You appear to be offline.',                     icon: '📶', type: 'network'     },
  'deadline-exceeded':        { title: 'Request timed out',      detail: 'Server took too long — try again.',             icon: 'clock',  type: 'network'     },
  'resource-exhausted':       { title: 'Server out of capacity', detail: 'This server ran out of capacity for today. Try again — you may get a different one — or wait for tomorrow\'s reset.',   icon: 'warn',  type: 'quota'       },
  'permission-denied':        { title: 'Access denied',          detail: 'Room not found or you are not signed in. Try refreshing the page.',   icon: 'lock', type: 'permission'  },
  'unauthenticated':          { title: 'Not signed in',          detail: 'Reload the page and try again.',                icon: 'key', type: 'auth'        },
  'not-found':                { title: 'Room not found',         detail: 'The room may have been closed.',                icon: '🔍', type: 'notfound'    },
  'already-exists':           { title: 'Already exists',         detail: 'A room with this code already exists.',         icon: '♻',  type: 'notfound'    },
  'cancelled':                { title: 'Operation cancelled',    detail: 'The request was cancelled — try again.',        icon: 'err',  type: 'unknown'     },
  'internal':                 { title: 'Server error',           detail: 'An internal error occurred. Try again.',        icon: '⚡', type: 'unknown'     },
  'DB probe timeout':         { title: 'Connection timeout',     detail: 'Database took too long to respond.',            icon: 'clock',  type: 'network'     },
  // ── Firebase Auth errors ──────────────────────────────────────────────────
  'auth/operation-not-allowed':    { title: 'Anonymous auth disabled',  detail: 'Enable Anonymous Auth in Firebase Console → Authentication → Sign-in method.', icon: 'warn', type: 'auth' },
  'auth/network-request-failed':   { title: 'No internet',              detail: 'Cannot reach authentication servers.',          icon: '📶', type: 'network' },
  'auth/too-many-requests':        { title: 'Too many attempts',        detail: 'Wait a moment before trying again.',            icon: '⛔', type: 'quota'   },
  'auth/invalid-api-key':          { title: 'Firebase config error',    detail: 'Firebase API key is missing or invalid. Check db-manager.js config.', icon: 'key', type: 'auth' },
  'auth/app-not-authorized':       { title: 'Domain not authorized',    detail: 'Add this domain to Firebase Console → Authentication → Settings → Authorized domains.', icon: '🌐', type: 'auth' },
  'auth/unauthorized-domain':      { title: 'Domain not authorized',    detail: 'Add this domain to Firebase Console → Authentication → Settings → Authorized domains.', icon: '🌐', type: 'auth' },
  'auth/invalid-app-id':           { title: 'Firebase config error',    detail: 'Invalid Firebase App ID in db-manager.js.',     icon: 'key', type: 'auth' },
  'auth/app-deleted':              { title: 'Firebase project deleted',  detail: 'The Firebase project no longer exists.',        icon: 'trash', type: 'auth' },
  'auth/cors-unsupported':         { title: 'Browser not supported',    detail: 'Try a different browser.',                      icon: '🌐', type: 'auth' },
  'auth/web-storage-unsupported':  { title: 'Storage disabled',         detail: 'Enable cookies and local storage in your browser settings.', icon: '🍪', type: 'auth' },
  'auth/auth-domain-config-required': { title: 'Firebase config error', detail: 'authDomain is missing from Firebase config.',   icon: 'key', type: 'auth' },
  'appCheck/token-error':             { title: 'App Check not configured', detail: 'Add your reCAPTCHA v3 site key to db-manager.js and register it in Firebase Console → App Check.', icon: 'shield', type: 'auth' },
  'app-check/token-error':            { title: 'App Check not configured', detail: 'Add your reCAPTCHA v3 site key to db-manager.js and register it in Firebase Console → App Check.', icon: 'shield', type: 'auth' },
  'app check token':                  { title: 'App Check not configured', detail: 'Add your reCAPTCHA v3 site key to db-manager.js and register it in Firebase Console → App Check.', icon: 'shield', type: 'auth' },
  'no-app':                        { title: 'Firebase not initialised',  detail: 'Firebase app failed to start. Reload the page.', icon: '🔥', type: 'auth' },
  'load failed':                   { title: 'No internet connection',   detail: 'Check your connection and try again.',           icon: '📶', type: 'network' },
};

/**
 * _classifyError(e)
 * Returns { title, detail, icon, type } for any Firebase or JS error.
 * Always returns something human-readable — never exposes raw SDK messages.
 */
// Icon per MiutHeal category (keys of _TOAST_ICONS).
const _HEAL_ICON = { network: 'net', server: 'net', transient: 'clock', quota: 'warn', auth: 'key', permission: 'lock',
  setup: 'warn', storage: 'warn', size: 'warn', input: 'warn', notfound: 'warn', load: 'warn', bug: 'warn', unknown: 'warn' };

function _classifyError(e, ctx) {
  const H = window.MiutHeal;
  if (H) {
    const i = H.classify(e, ctx);
    return {
      title:  i.title,
      detail: i.detail + (i.steps && i.steps[0] ? ' ' + i.steps[0] : ''),
      icon:   _HEAL_ICON[i.type] || 'warn',
      type:   i.type,
      retry:  !!i.retry,
      auto:   i.auto || null,
    };
  }
  return _classifyErrorLegacy(e);
}

// Only used if self-heal.min.js itself failed to load (e.g. blocked).
function _classifyErrorLegacy(e) {
  if (!e) return { title: 'Something went wrong', detail: 'Try again.', icon: 'warn', type: 'unknown' };

  // Firebase SDK errors have e.code like 'firestore/unavailable'
  const raw  = (e?.code || e?.message || String(e)).toLowerCase();
  const code = raw.replace(/^[a-z-]+\//, ''); // strip 'firestore/' prefix

  // Direct match
  for (const [key, val] of Object.entries(_ERROR_MAP)) {
    if (code.includes(key.toLowerCase()) || raw.includes(key.toLowerCase())) return val;
  }

  // Heuristic fallbacks
  if (raw.includes('offline') || raw.includes('network') || raw.includes('fetch'))
    return { title: 'No internet connection', detail: 'You appear to be offline.', icon: '📶', type: 'network' };
  if (raw.includes('timeout') || raw.includes('deadline'))
    return { title: 'Request timed out', detail: 'Try again.', icon: 'clock', type: 'network' };
  if (raw.includes('quota') || raw.includes('resource'))
    return { title: 'Server out of capacity', detail: 'This server ran out of capacity for today. Try again — you may get a different one — or wait for tomorrow\'s reset.', icon: 'warn', type: 'quota' };
  if (raw.includes('permission') || raw.includes('forbidden') || raw.includes('unauthorized'))
    return { title: 'Access denied', detail: "You don't have permission.", icon: 'lock', type: 'permission' };

  // Show the raw error code so users can report exactly what went wrong
  const hint = e?.code ? ' [' + e.code + ']' : (e?.message ? ' [' + String(e.message).slice(0, 60) + ']' : '');
  return { title: 'Connection error', detail: 'Check your connection and try again.' + hint, icon: 'net', type: 'unknown' };
}

/* ── Self-healing glue (see src/core/self-heal.js) ────────────────────────── */

// A Firestore listener that errors is DEAD: the chat silently stops updating.
// Every onSnapshot error callback goes through here so it re-subscribes with
// backoff (re-authing first when the token expired) instead of failing quietly.
function _healListener(name, restart, opts) {
  const H = window.MiutHeal;
  if (!H) return () => {};
  const code = state.roomCode;
  return H.listenerErrorHandler(name, () => {
    if (!state.me || state.roomCode !== code || !db) return;   // left the room meanwhile
    return restart();
  }, Object.assign({ isActive: () => !!state.me && state.roomCode === code }, opts));
}

// After the join/create form shows its inline error, quietly run the matching
// automatic fix (refresh session / reconnect / wait for network) and tell the
// person when it is safe to tap again — instead of leaving them guessing.
function _healInBackground(errEl, autoKey, context) {
  const H = window.MiutHeal;
  if (!H || !errEl || !['reauth', 'reconnect', 'waitOnline'].includes(autoKey)) return;
  const shown = errEl.textContent;
  H.fix[autoKey]().then(ok => {
    if (!ok || errEl.textContent !== shown) return;          // failed, or a newer message replaced ours
    errEl.className = 'error-msg';
    errEl.textContent = autoKey === 'waitOnline'
      ? 'You\u2019re back online \u2014 tap the button again.'
      : 'Connection refreshed \u2014 tap the button again.';
  }).catch(() => {});
}

(function _registerSelfHealHooks() {
  const H = window.MiutHeal;
  if (!H) return;
  // Used by the "softreset" auto-fix when the same internal glitch keeps recurring.
  H.register('restartListeners', () => {
    if (!state.me || !state.roomCode || !db) return;
    stopChatListeners(); startChatListeners(); startPresenceListener(); startRoomListener();
  });
  // Connection came back: send whatever failed while offline (one at a time per message).
  H.register('online', () => {
    document.querySelectorAll('.msg-wrapper.send-failed').forEach(w => {
      const id = w.dataset.docId;
      if (id && _pendingMsgPayloads.has(id) && !_sendAutoPending.has(id)) _retrySendFailed(id);
    });
  });
})();

// ─── Persistent Rate Limiter ─────────────────────────────────────────────────
const WRONG_CODE_LIMIT = 3; // 3 attempts before 30-second lockout
let   _countdownTimer  = null;
// Uses localStorage so a page reload does NOT reset the counter.
// Token-bucket: refills 1 token every REFILL_MS up to MAX_TOKENS.
// Wrong-code lockout uses separate exponential backoff also persisted.
const _RL_KEY    = 'miut_rl_v1';        // localStorage key
const _RL_WRONG  = 'miut_rl_wrong_v1';  // wrong-code lockout key

function _loadRlState(key, defaults) {
  try { return Object.assign({}, defaults, JSON.parse(localStorage.getItem(key) || '{}')); }
  catch { return Object.assign({}, defaults); }
}
function _saveRlState(key, obj) {
  try { localStorage.setItem(key, JSON.stringify(obj)); } catch {}
}

const _RL_CFG = {
  create: { maxTokens: 5,  refillMs: 30000  },   // 5 creates per 30 s
  enter:  { maxTokens: 10, refillMs: 60000  },   // 10 enters per 60 s
  send:   { maxTokens: 20, refillMs: 10000  },   // 20 msgs per 10 s
};

function _consumeToken(type) {
  const cfg  = _RL_CFG[type]; if (!cfg) return true;
  const key  = `${_RL_KEY}_${type}`;
  const now  = Date.now();
  const st   = _loadRlState(key, { tokens: cfg.maxTokens, lastRefill: now });

  // Refill proportionally to elapsed time
  const elapsed = now - (st.lastRefill || now);
  const refilled = Math.floor(elapsed / cfg.refillMs);
  if (refilled > 0) {
    st.tokens     = Math.min(cfg.maxTokens, (st.tokens || 0) + refilled);
    st.lastRefill = now;
  }

  if (st.tokens <= 0) { _saveRlState(key, st); return false; }
  st.tokens--;
  _saveRlState(key, st);
  return true;
}

function _getRlWaitMs(type) {
  const cfg = _RL_CFG[type]; if (!cfg) return 0;
  const key = `${_RL_KEY}_${type}`;
  const now = Date.now();
  const st  = _loadRlState(key, { tokens: cfg.maxTokens, lastRefill: now });
  if ((st.tokens || 0) > 0) return 0;
  const sinceRefill = now - (st.lastRefill || now);
  return Math.max(0, cfg.refillMs - (sinceRefill % cfg.refillMs));
}

/* ── Edge-backed rate limiter ─────────────────────────────────────────────
 * Two-layer approach:
 *  1. localStorage token bucket  — instant, local, bypassable by incognito
 *  2. Edge KV token bucket       — server-side per-IP, bypasses incognito/curl
 * The local check acts as a fast pre-check to avoid unnecessary edge calls.
 * The edge check is the authoritative limit — it runs in parallel and
 * blocks the action if the edge returns 429, even if local tokens remain.
 * ──────────────────────────────────────────────────────────────────────── */
async function checkRateLimit(type) {
  // Fast path: local token consumed — skip edge call for obvious over-use
  const localAllowed = _consumeToken(type);
  if (!localAllowed) {
    const waitMs = _getRlWaitMs(type);
    _startCountdown(waitMs, type);
    showError('');
    return false;
  }

  // Slow path: authoritative edge check (IP-based, KV-backed, incognito-proof)
  try {
    const res = await fetch('/api/rate-limit', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body:    JSON.stringify({ action: type }),
      // Short timeout — if edge is unavailable, fall through to local-only
      signal:  AbortSignal.timeout ? AbortSignal.timeout(3000) : undefined,
    });

    if (res.status === 429) {
      const data = await res.json().catch(() => ({}));
      const retryAfterSec = parseInt(res.headers.get('Retry-After') || '30', 10);
      _startCountdown(retryAfterSec * 1000, type);
      showError('');
      return false;
    }

    if (!res.ok) {
      // Non-429 error from edge (500, rate_limiter_unavailable, etc.) —
      // explicit decision: allow locally so a temporary edge outage does
      // not block all users. The local token bucket above is still in
      // effect, it's just no longer backed by the edge for this attempt.
      _sysConsole?.warn?.('[MiutRL] edge rate limiter unavailable (HTTP ' + res.status + ') — falling back to local-only limiting');
    }
  } catch (err) {
    // Network error or timeout — same explicit fallback as above
    if (err.name !== 'AbortError') {
      _sysConsole?.warn?.('[MiutRL] edge rate limiter unreachable — falling back to local-only limiting:', err.message);
    }
  }

  return true;
}

// Wrong-code lockout — persisted across reloads
function _loadWrongState() {
  return _loadRlState(_RL_WRONG, { wrongCount: 0, lockedUntil: 0 });
}
function _saveWrongState(obj) { _saveRlState(_RL_WRONG, obj); }

function _recordWrongCode() {
  const now  = Date.now();
  const st   = _loadWrongState();
  st.wrongCount = (st.wrongCount || 0) + 1;

  const errEl = $('join-error') || $('invite-error');

  if (st.wrongCount < WRONG_CODE_LIMIT) {
    // Show remaining attempts — no lockout yet
    const left = WRONG_CODE_LIMIT - st.wrongCount;
    _saveWrongState(st);
    if (errEl) {
      errEl.textContent = `Wrong code — ${left} attempt${left !== 1 ? 's' : ''} remaining`;
      errEl.style.color = 'var(--danger)';
    }
    return;
  }

  // Lockout: 30 seconds flat after exhausting attempts
  st.lockedUntil = now + 30000;
  st.wrongCount  = 0; // reset count so next lockout starts fresh
  _saveWrongState(st);
  if (errEl) errEl.textContent = '';
  _startCountdown(30000, 'enter');
}

function _checkEnterLock() {
  const now = Date.now();
  const st  = _loadWrongState();
  if ((st.lockedUntil || 0) > now) {
    const remaining = st.lockedUntil - now;
    if (!_countdownTimer) _startCountdown(remaining, 'enter');
    return false;
  }
  return true;
}

// Send-rate limit (in-memory only — resets on reload is acceptable for sends)
const _sendRl = { count: 0, resetAt: 0 };
function checkSendRateLimit() {
  const now = Date.now();
  if (now > _sendRl.resetAt) { _sendRl.count = 0; _sendRl.resetAt = now + 10000; }
  _sendRl.count++;
  if (_sendRl.count > 20) { toast('Slow down', 'Too many messages sent too quickly.', 'warn'); return false; }
  return true;
}
// ─────────────────────────────────────────────────────────────────────────────

function _startCountdown(ms, context) {
  if (_countdownTimer) { clearInterval(_countdownTimer); _countdownTimer = null; }
  const endTime = Date.now() + ms;

  const _getBtn = () => {
    if (context === 'create') return $('btn-create');
    return $('btn-enter') || $('invite-join-btn');
  };

  function _tick() {
    const remaining = Math.ceil((endTime - Date.now()) / 1000);
    if (remaining <= 0) {
      clearInterval(_countdownTimer); _countdownTimer = null;
      const errEl = $('join-error') || $('invite-error');
      const cdEl  = $('nx-countdown');
      if (errEl) { errEl.textContent = ''; errEl.className = 'error-msg'; }
      if (cdEl)  cdEl.remove();
      const btn = _getBtn();
      if (btn) {
        btn.disabled = false;
        const sp = btn.querySelector('span');
        if (sp) {
          if (context === 'create')          sp.textContent = 'Create Room';
          else if (btn.id === 'invite-join-btn') sp.textContent = 'Join Room';
          else                               sp.textContent = 'Enter Room';
        }
      }
      return;
    }
    const mins    = Math.floor(remaining / 60);
    const secs    = remaining % 60;
    const timeStr = mins > 0 ? mins + 'm ' + String(secs).padStart(2,'0') + 's' : secs + 's';
    const colour  = remaining < 10 ? '#ff4444' : remaining < 30 ? '#f97316' : 'var(--danger)';
    const pct     = ((ms - (endTime - Date.now())) / ms * 100).toFixed(1);

    let cdEl = $('nx-countdown');
    if (!cdEl) {
      cdEl = document.createElement('div');
      cdEl.id = 'nx-countdown';
      const errEl = $('join-error') || $('invite-error');
      if (errEl) errEl.insertAdjacentElement('afterend', cdEl);
    }
    cdEl.className = 'nx-countdown-bar';
    cdEl.innerHTML =
      '<svg viewBox="0 0 20 20" fill="none" width="13" height="13" style="flex-shrink:0;color:' + colour + '">' +
        '<circle cx="10" cy="10" r="8" stroke="currentColor" stroke-width="1.6"/>' +
        '<path d="M10 6v4l2.5 2.5" stroke="currentColor" stroke-width="1.6" stroke-linecap="round"/>' +
      '</svg>' +
      '<span style="color:' + colour + ';font-family:var(--fmono);font-size:.72rem;letter-spacing:.5px">' +
        'Too many attempts — wait <strong>' + timeStr + '</strong>' +
      '</span>' +
      '<div class="nx-countdown-progress" style="--p:' + pct + '%;--c:' + colour + '"></div>';

    const btn = _getBtn();
    if (btn) btn.disabled = true;
  }

  _tick();
  _countdownTimer = setInterval(_tick, 250);
}

function fmtTime(ts) {
  if (!ts) return '';
  const d = new Date(ts), n = new Date();
  return d.toDateString() === n.toDateString()
    ? d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    : d.toLocaleDateString([], { month: 'short', day: 'numeric' });
}
export function ts_now() { return firebase.firestore.FieldValue.serverTimestamp(); }

const AV_COLORS = ['#2dd4bf','#06b6d4','#3b82f6','#8b5cf6','#ec4899','#f43f5e','#f97316','#eab308','#22c55e','#14b8a6','#6366f1','#a855f7'];
const REACTION_EMOJIS  = ['👍','❤️','😂','😮','😢','🔥','👀','🎉'];
const EXTENDED_EMOJIS = [
  '👍','❤️','😂','😮','😢','🔥','👀','🎉',
  '🙏','💯','✨','🤔','😍','🥰','😎','🤯',
  '😭','🫡','💀','🤣','😅','🙌','💪','🤝',
  '👏','🫶','❗','✅','🚀','💬','🎯','⚡',
];
function avatarColor(s) { let h=0; for(const c of s) h=(h*31+c.charCodeAt(0))&0xffffffff; return AV_COLORS[Math.abs(h)%AV_COLORS.length]; }
function initials(n)     { return n.trim().split(/\s+/).map(w=>w[0]?.toUpperCase()||'').join('').slice(0,2)||'??'; }

const _A=['DARK','FAST','COLD','BOLD','VOID','NEON','GREY','IRON','WILD','FLUX'];
const _N=['FOX','OWL','RAY','ACE','SKY','KAI','ZEN','MAX','REX','DOT'];
function genCallsign() { return `${_A[Math.random()*_A.length|0]} ${_N[Math.random()*_N.length|0]}${(Math.random()*90+10)|0}`; }
// getUID(dbName) — always returns the Firebase Anonymous Auth UID FOR THAT
// SPECIFIC SHARD. Auth is per-Firebase-project — always resolve getDb(code)
// first to know which shard a room is on, THEN call getUID(thatDbName).
// If auth fails (network down, quota exceeded), throws — callers must handle.
// A localStorage fallback UID has no JWT and fails all Firestore rules.
export async function getUID(dbName) {
  const uid = await ensureAuth(dbName); // throws on auth failure — handled by callers
  return uid;
}

function saveSession() { localStorage.setItem(CONFIG.SESSION_KEY, JSON.stringify(state.me)); }
function loadSession() { try { return JSON.parse(localStorage.getItem(CONFIG.SESSION_KEY)); } catch { return null; } }
function saveRoom(c)   { localStorage.setItem(CONFIG.ROOM_KEY, c); }
function loadRoom()    { return localStorage.getItem(CONFIG.ROOM_KEY); }

const SPLASH_MIN_MS = 800;

// ─── Splash status ───────────────────────────────────────────────────────────
// Only meaningful on the resumable-session boot path (checkApprovalAndBoot),
// where the splash can realistically sit on screen for anywhere from under a
// second to several seconds depending on the network — long enough that a
// static tagline starts reading as "is this stuck?" The fresh-visit path
// (straight to join-screen) never calls this; its splash is just the fixed
// SPLASH_MIN_MS branding pause below, and there's nothing real to report yet.
//
// _setSplashStatus no-ops once the splash is no longer the active screen
// (showScreen() has already swapped to app/waiting/join-screen) — that's what
// makes it safe to call from a slow-step timer that may fire after boot has
// already finished one way or another, and it's also why no caller needs to
// carefully clear every pending timer on every one of checkApprovalAndBoot's
// many return paths: a stale timer firing after the fact simply does nothing.
// ─── Rotating splash taglines ───────────────────────────────────────────────
// Idle flavor text shown on the same line real boot status takes over the
// moment there's something real to report (see _setSplashStatus, which
// permanently stops this rotator the first time it's called). On a fresh
// visit — where _setSplashStatus/_splashStep never run at all, see above —
// this is the only thing that line ever shows, so without it the splash
// would go back to one fixed sentence sitting static for SPLASH_MIN_MS.
const SPLASH_TAGLINES = [
  'Digital footprint? We believe in digital ghosts.',
  'Nothing lingers here but the conversation.',
  'Messages that know when to leave.',
  'Encrypted end to end, forgotten on schedule.',
  'Say it, mean it, let it vanish.',
];
let _taglineTimer = null, _taglineIdx = 0;
function _startTaglineRotator() {
  clearInterval(_taglineTimer);
  const el = $('splash');
  if (!el) return;
  _taglineTimer = setInterval(() => {
    if (!el.classList.contains('active')) { _stopTaglineRotator(); return; }
    const sub = el.querySelector('.splash-sub');
    if (!sub) return;
    _taglineIdx = (_taglineIdx + 1) % SPLASH_TAGLINES.length;
    sub.style.opacity = '0';
    setTimeout(() => {
      sub.textContent   = SPLASH_TAGLINES[_taglineIdx];
      sub.style.opacity = '1';
    }, 240);
  }, 2200);
}
function _stopTaglineRotator() {
  if (_taglineTimer) { clearInterval(_taglineTimer); _taglineTimer = null; }
}

function _setSplashStatus(text) {
  const el = $('splash');
  if (!el || !el.classList.contains('active')) return;
  _stopTaglineRotator(); // real progress permanently takes over from here
  const sub = el.querySelector('.splash-sub');
  if (sub) sub.textContent = text;
}
let _splashSlowTimer = null, _splashStallTimer = null;
// Called right before a boot step starts. `fast` replaces the splash line
// immediately; if the step hasn't resolved by `afterMs`, `slow` replaces it
// again — so a genuinely fast resume (the common case, now that room lookup
// no longer waits on auth — see db-manager.js's getDb()) never shows the
// "slow" wording at all, and a real stall never just sits there looking
// frozen, it says what it's still waiting on.
//
// Separately, a single long-running stall timer (NOT reset on every step —
// deliberately the opposite of the fast/slow pair above) covers the case
// none of the per-step wording helps with: something genuinely hung with no
// error and no rejection, so checkApprovalAndBoot() never reaches another
// _splashStep call to push the message along. After MIUT_STALL_MS with the
// splash still up, a manual retry button appears — never leaving the splash
// as a dead end with no way out besides force-closing the tab.
const MIUT_STALL_MS = 12000;
function _splashStep(fast, slow, afterMs = 3500) {
  clearTimeout(_splashSlowTimer);
  _setSplashStatus(fast);
  _splashSlowTimer = setTimeout(() => _setSplashStatus(slow), afterMs);
  if (!_splashStallTimer) {
    _splashStallTimer = setTimeout(() => {
      const el = $('splash'); const btn = $('splash-retry-btn');
      if (el?.classList.contains('active') && btn) btn.style.display = '';
    }, MIUT_STALL_MS);
  }
}

window.addEventListener('DOMContentLoaded', () => {
  _wireAllHandlers();
  _wireEntropyListeners();
  _startTaglineRotator();
  // Warm up Anonymous Auth immediately so it's ready when user clicks Enter/Create.
  getUID().catch(() => {});

  // ── Three-finger gesture + screenshot detection ────────────────────
  _initScreenshotProtection();
  // ── Rotating placeholder text (CSP-safe, moved from inline HTML script) ──
  (function initRotatingPlaceholders() {
    function rotatePlaceholder(input) {
      var list;
      try { list = JSON.parse(input.dataset.placeholders || '[]'); } catch { return; }
      if (!list.length) return;
      var idx = 0;
      setInterval(function () {
        if (document.activeElement === input || input.value) return;
        input.classList.add('ph-fade');
        setTimeout(function () {
          idx = (idx + 1) % list.length;
          input.placeholder = list[idx];
          input.classList.remove('ph-fade');
        }, 400);
      }, 2200);
    }
    document.querySelectorAll('[data-placeholders]').forEach(rotatePlaceholder);
  })();


  // ── Offline / online banner ─────────────────────────────────────────────
  function _updateOnlineBanner() {
    let b = document.getElementById('offline-banner');
    if (navigator.onLine) { b?.remove(); return; }
    if (!b) {
      b = document.createElement('div');
      b.id = 'offline-banner';
      b.style.cssText = 'position:fixed;top:0;left:0;right:0;z-index:99999;background:var(--danger,#e74c3c);color:#fff;text-align:center;padding:6px 12px;font-size:.72rem;font-family:var(--fmono,monospace);letter-spacing:.5px';
      b.textContent = '⚠ No internet connection — messages will not send';
      document.body.prepend(b);
    }
  }
  window.addEventListener('online',  _updateOnlineBanner);
  window.addEventListener('offline', _updateOnlineBanner);
  _updateOnlineBanner();

  // Start anonymous auth immediately — warm up the JWT before any room action.

  // Prefs
  try {
    const p = JSON.parse(localStorage.getItem(CONFIG.PREFS_KEY) || '{}');
    Object.assign(state.prefs, p);
  } catch {}
  applyAppearance();

  // App Lock gate — shown as early as possible so nothing is visible
  // underneath until the person unlocks. Everything else below continues
  // to boot normally behind it; only the view/touch is blocked.
  if (state.prefs.appLock && localStorage.getItem(APPLOCK_CRED_KEY)) {
    _showAppLockScreen();
  }

  // Open IDB (non-blocking)
  openIDB().catch(() => {});
  // db is set to the correct shard on room join/create via getDb(roomCode).
  // We set a default here so code that accesses db before joining (rare)
  // doesn't throw — it will be overwritten by the first getDb() call.
  // Await _dbFirebaseReady to ensure the compat SDK has loaded before use.
  (window._dbFirebaseReady || Promise.resolve()).then(() => {
    try {
      const _bootDbName = (window.__MIUT_DB_CONFIGS__ || []).find(d => d.active)?.name || 'miut-db0';
      db = window.__miutInstallRoomIds(firebase.firestore(firebase.app(_bootDbName)));
    } catch (e) {
    }
    _checkAnnouncement();
  }).catch(err => {
    _sysConsole?.error?.('[App] Firebase unavailable at startup:', err.message);
  });

/**
 * Announcement popup — content lives entirely in Firestore, at
 * config/announcement, edited directly in the Firebase console (no app
 * deploy needed to change it):
 *   config/announcement = { message: "Your text here" }
 * Empty or missing `message` → nothing shown, ever. Once shown, a given
 * exact message text is remembered (localStorage) so the SAME announcement
 * doesn't nag on every visit — editing the message to new text makes it
 * show again to everyone, since it's compared by content, not a flag.
 * Entirely best-effort: any failure here (offline, rules not yet applied,
 * doc doesn't exist) just means no popup — never blocks anything else.
 *
 * Shard fallback: this used to hardcode firebase.app('miut-db0') — fine
 * until db0's daily read quota is exhausted, at which point this read
 * itself starts failing (caught below, silently — no popup, nothing else
 * breaks) even though the announcement doc is perfectly fine. Now it
 * tries every currently-active, non-degraded shard in db-manager.js's own
 * health order (db0 first if it's healthy, same as before) and stops at
 * the first one that answers. To actually use a shard other than db0 for
 * this, create the SAME doc — config/announcement — in that shard's
 * Firebase project too; no code change needed, this just needs the doc to
 * exist somewhere it can reach.
 */
async function _checkAnnouncement() {
  const statuses = (window.getDbStatus?.() || []).slice();
  // db0 first if present and healthy — preserves prior behavior/ordering
  // when nothing is degraded; otherwise whatever's healthy, in the order
  // db-manager.js already tracks them.
  statuses.sort((a, b) => (a.name === 'miut-db0' ? -1 : 0) - (b.name === 'miut-db0' ? -1 : 0));
  const candidates = statuses.length ? statuses.map(s => s.name) : ['miut-db0'];

  for (const dbName of candidates) {
    try {
      // The config collection is readable only by a signed-in user ON THAT SHARD. ensureAuth is a cached per-shard
      // anonymous sign-in, so this is free for shards the user already uses — but without it a fallback
      // shard (e.g. db1 when db0's quota is exhausted) answers permission-denied and the announcement
      // is silently skipped. Time-boxed so a shard stuck in quota backoff can't stall the fallback.
      let _annTimer;
      const _annTimeout = new Promise((_, rej) => { _annTimer = setTimeout(() => rej(new Error('announcement read timed out')), 8000); });
      let snap;
      try {
        snap = await Promise.race([
          (async () => {
            await ensureAuth(dbName);
            return firebase.firestore(firebase.app(dbName)).collection('config').doc('announcement').get();
          })(),
          _annTimeout,
        ]);
      } finally { clearTimeout(_annTimer); }
      const data = snap.exists ? (snap.data() || {}) : {};
      const msg = String(data.message || '').trim();
      // config/announcement.message is the ONE source of truth — one plain string,
      // one component per line (![alt](id =WxH), [!poll …], [!notice …] …), or just
      // plain prose if the admin wrote no tags at all. See lazy/announcement.js.
      if (!msg) return; // doc exists on this shard but is empty — don't fall through to others

      // "Seen" lives in IndexedDB (meta store), not localStorage — it survives the
      // browser clearing site data the way IDB usually does, and keeps it off the
      // same storage quota the UI uses for other small one-off flags. One-time
      // migration: an existing localStorage value from before this switch is still
      // honoured (and copied into IDB) so nobody sees an old announcement again.
      let seen = '';
      try {
        seen = (await idbGetMeta('announcement_seen')) || '';
        if (!seen) {
          const legacy = localStorage.getItem('miut_announcement_seen') || '';
          if (legacy) { seen = legacy; await idbSetMeta('announcement_seen', legacy); }
        }
      } catch {}

      // The components module renders the message; if it can't load (network),
      // fall back to showing the raw text so the announcement still gets seen.
      try {
        const m = await _loadAnnouncement();
        const key = m.announcementKey(data);
        if (seen === key) return;
        if (_showStructuredAnnouncement(m, data, dbName, key)) return;
      } catch (e) {
        _sysConsole?.warn?.('[MIUT] Structured announcement failed, falling back to message:', e?.message);
      }
      if (seen === msg) return;
      _showAnnouncementPopup(msg);
      return;
    } catch (e) {
      _sysConsole?.warn?.(`[MIUT] Announcement check failed on ${dbName}, trying next shard if any:`, e.message);
      // fall through to the next candidate shard
    }
  }
}

function _showStructuredAnnouncement(m, data, dbName, key) {
  const overlay = $('announcement-modal');
  const body    = $('announcement-body');
  if (!overlay || !body) return false;
  let view = null;
  const close = async () => {
    overlay.style.display = 'none';
    try { await idbSetMeta('announcement_seen', key); } catch {}
    view?.destroy();          // stops countdown timers + live poll listeners
    body.replaceChildren();
  };
  view = m.renderAnnouncement(data, { dbName, close });
  if (!view.hasBlocks) { view.destroy(); return false; }
  const title = $('announcement-title');
  if (title) title.textContent = view.title;
  body.classList.add('ann-structured');
  body.replaceChildren(view.root);
  overlay.style.display = 'flex';
  $('announcement-close-btn')?.addEventListener('click', close, { once: true });
  $('announcement-ok-btn')?.addEventListener('click', close, { once: true });
  overlay.addEventListener('click', e => { if (e.target === overlay) close(); }, { once: true });
  return true;
}

function _showAnnouncementPopup(msg) {
  const overlay = $('announcement-modal');
  const body    = $('announcement-body');
  if (!overlay || !body) return;
  // true = allow "#"/"##" to render as headings here — announcements are
  // admin-authored, unlike regular chat messages where "#" is just prose.
  body.classList.remove('ann-structured');
  body.innerHTML = renderTextContent(msg, true);
  overlay.style.display = 'flex';

  const close = async () => {
    overlay.style.display = 'none';
    try { await idbSetMeta('announcement_seen', msg); } catch {}
  };
  $('announcement-close-btn')?.addEventListener('click', close, { once: true });
  $('announcement-ok-btn')?.addEventListener('click', close, { once: true });
  overlay.addEventListener('click', e => { if (e.target === overlay) close(); }, { once: true });
}


  document.addEventListener('copy',        e => { if (!e.target.closest('input,textarea')) e.preventDefault(); });
  document.addEventListener('cut',         e => { if (!e.target.closest('input,textarea')) e.preventDefault(); });
  document.addEventListener('contextmenu', e => { if (!e.target.closest('input,textarea,.msg-bubble')) e.preventDefault(); });
  document.addEventListener('selectstart', e => { if (!e.target.closest('input,textarea')) e.preventDefault(); });

  // Sidebar setup
  setupSidebar();
  setupActionBtn();
  // Hide sidebar until app screen is shown (sidebar is now a body-level element)
  const _initSb = $('sidebar');
  if (_initSb) _initSb.style.display = 'none';
  setupClipboardPaste();

  // Restore saved name
  const saved = localStorage.getItem('nx_name');
  if (saved) { const el = $('input-name'); if (el) el.value = saved; }

  // Splash → session restore. A resumable session starts immediately; every
  // other route waits the short splash minimum below.
  let _routed = false;
  const _routeAfterSplash = () => {
    if (_routed) return;
    _routed = true;
    hideSplash();
    const inviteCode = _detectInviteParam();
    if (inviteCode) {
      showInviteScreen();
      return;
    }
    // PWA shortcut routing: manifest.json's "Create Room"/"Join Room" long-press
    // shortcuts launch with ?action=create / ?action=join. Route straight to the
    // matching join-screen tab using the real switchJoinTab()/".join-tab-btn"
    // structure (the create tab happened to "work" before only because it's the
    // screen's default tab — join never did anything).
    const _action = new URLSearchParams(window.location.search).get('action');
    if (_action === 'create' || _action === 'join') {
      showScreen('join-screen');
      switchJoinTab(_action === 'join' ? 'enter' : 'create');
      window.history.replaceState({}, '', window.location.pathname);
      return;
    }
    // Clean-URL routing: /create and /enter (see scripts/build.js — dedicated
    // pages with their own SEO metadata, same app bundle) land directly on the
    // matching join-screen tab. Unlike the ?action=/#hash routes above, the
    // URL itself IS the canonical address for these, so it's left in place
    // rather than stripped via replaceState.
    const _path = window.location.pathname.replace(/\/+$/, '').toLowerCase();
    if (_path === '/create' || _path === '/create.html' || _path === '/enter' || _path === '/enter.html') {
      showScreen('join-screen');
      switchJoinTab(_path.startsWith('/create') ? 'create' : 'enter');
      return;
    }
    // Hash-based routing: miutchat.pages.dev/index.html#enterroom or #createroom
    const _hash = (window.location.hash || '').replace('#','').toLowerCase();
    if (_hash === 'enterroom' || _hash === 'joinroom') {
      showScreen('join-screen');
      // Pre-select the Enter tab
      const tabs = document.querySelectorAll('[data-tab]');
      tabs.forEach(t => { t.classList.toggle('active', t.dataset.tab === 'enter'); });
      const panels = document.querySelectorAll('.tab-panel');
      panels.forEach(p => { p.classList.toggle('active', p.id === 'panel-enter'); });
      window.history.replaceState({}, '', window.location.pathname);
      return;
    }
    if (_hash === 'createroom') {
      showScreen('join-screen');
      const tabs = document.querySelectorAll('[data-tab]');
      tabs.forEach(t => { t.classList.toggle('active', t.dataset.tab === 'create'); });
      const panels = document.querySelectorAll('.tab-panel');
      panels.forEach(p => { p.classList.toggle('active', p.id === 'panel-create'); });
      window.history.replaceState({}, '', window.location.pathname);
      return;
    }
    // PWA / first-visit routing
    // If launched from homescreen (standalone) or already has a session — skip landing
    const _isPWA  = window.matchMedia('(display-mode: standalone)').matches || window.navigator.standalone;
    const _hasSession = !!(loadSession()?.id && loadRoom());
    const me = loadSession(), room = loadRoom();
    if (me?.id && room) { state.me = me; state.roomCode = room; checkApprovalAndBoot(); return; }
    if (_isPWA) { showScreen('join-screen'); return; }
    // First-time visitor check: if never visited, redirect to landing page
    const _hasVisited = localStorage.getItem('miut_visited');
    if (!_hasVisited) {
      localStorage.setItem('miut_visited', '1');
      // Only redirect if not already on index from landing (no referrer from same origin)
      const _fromLanding = document.referrer && document.referrer.includes(window.location.hostname);
      if (!_fromLanding && !inviteCode) {
        window.location.href = '/landing.html';
        return;
      }
    }
    showScreen('join-screen');
  };
  const _resumeMe = loadSession(), _resumeRoom = loadRoom();
  if (!window.location.search && !window.location.hash && _resumeMe?.id && _resumeRoom) {
    _routed = true;
    state.me = _resumeMe; state.roomCode = _resumeRoom;
    checkApprovalAndBoot();
  }
  setTimeout(_routeAfterSplash, SPLASH_MIN_MS);
});

function hideSplash() { $('splash')?.classList.remove('active'); }
function showScreen(id) {
  const next = $(id);
  if (!next) return;
  // Sidebar visibility — sidebar is a body-level element, only show in app
  const sidebarEl = $('sidebar');
  if (sidebarEl) {
    if (id === 'app') {
      sidebarEl.style.display = '';
    } else {
      sidebarEl.style.display = 'none';
      closeSidebar();
    }
  }
  const active = document.querySelectorAll('.screen.active');
  const vt = window.MiutScreenTransition;
  const reducedMotion = window.matchMedia?.('(prefers-reduced-motion: reduce)');
  // Native View Transitions give a smooth cross-fade/morph between the old
  // and new screen with no extra animation code — used when the browser
  // supports it and the user hasn't asked for reduced motion. Everything
  // else (older/non-Chromium browsers, reduced motion) keeps the app's
  // original morph-exit CSS animation exactly as before.
  if (vt && !document.documentElement.hasAttribute('data-lite') && vt.shouldUseViewTransition(document, reducedMotion)) {
    document.startViewTransition(() => vt.applyScreenSwitch(document, id, next, active, false));
  } else if (vt) {
    vt.applyScreenSwitch(document, id, next, active, true);
  } else {
    // screen-transition.min.js failed to load/attach — fall back inline
    // rather than leave showScreen() silently broken.
    active.forEach(s => {
      if (s.id === id) return;
      s.classList.add('morph-exit');
      s.classList.remove('active');
      setTimeout(() => s.classList.remove('morph-exit'), 350);
    });
    requestAnimationFrame(() => {
      next.classList.add('active');
      next.querySelectorAll('.nx-anim').forEach(el => {
        el.style.animation = 'none';
        el.style.opacity   = '';
        requestAnimationFrame(() => { el.style.animation = ''; });
      });
    });
  }
}

function setupSidebar() {
  // Create overlay backdrop if not already in DOM
  if (!$('sidebar-overlay')) {
    const o = document.createElement('div');
    o.id = 'sidebar-overlay';
    document.body.appendChild(o);
  }

  // OVERLAY: receives taps on the dark area to the right of sidebar.
  // sidebar is z-index:20, overlay is z-index:18 → browser hit-test
  // ensures taps on the sidebar portion never reach the overlay.
  const ov = $('sidebar-overlay');
  if (ov && !ov._miutWired) {
    ov._miutWired = true;
    // click covers mouse AND tap on most Android/iOS
    ov.addEventListener('click', () => closeSidebar());
    // touchend as belt-and-suspenders for Android Chrome
    ov.addEventListener('touchend', e => {
      e.preventDefault();
      closeSidebar();
    }, { passive: false });
  }

  // HAMBURGER
  const ham = $('hamburger-btn');
  if (ham && !ham._miutWired) {
    ham._miutWired = true;
    ham.addEventListener('click', () => _sidebarOpen ? closeSidebar() : openSidebar());
  }

  // DRAG: the sidebar now follows the finger live, in both directions,
  // instead of only reacting to a completed swipe after the fact — and
  // dragging can start ON the open sidebar itself (not just the backdrop),
  // the same way a native drawer works. Letting go mid-drag settles toward
  // whichever side the sidebar is already closest to (or the flick
  // direction, for a fast short flick) by continuing the CSS transition
  // from the exact live position — never snapping back to a fixed start.
  if (!document._miutSwipeWired) {
    document._miutSwipeWired = true;
    let _sx = 0, _sy = 0, _st = 0, _sbWidth = 0, _tracking = false, _decided = false;

    const sideEl = () => $('sidebar');

    document.addEventListener('touchstart', e => {
      const el = sideEl(); if (!el) return;
      _sx = e.touches[0].clientX;
      _sy = e.touches[0].clientY;
      _st = Date.now();
      _decided = false;
      // Only a genuine drag-start candidate: opening requires starting
      // near the left edge (so an ordinary swipe deep in the chat doesn't
      // accidentally summon the sidebar); closing can start anywhere,
      // including on the sidebar itself.
      _tracking = _sidebarOpen || _sx < 36;
      if (_tracking) _sbWidth = el.getBoundingClientRect().width || 300;
    }, { passive: true });

    document.addEventListener('touchmove', e => {
      if (!_tracking) return;
      const x = e.touches[0].clientX, y = e.touches[0].clientY;
      const dx = x - _sx, dy = y - _sy;
      if (!_decided) {
        // Same vertical-dominant bail-out as before — don't hijack a
        // vertical scroll (inside the member list, or the chat behind the
        // backdrop) as a horizontal drag. Below a small threshold, wait;
        // it might still turn out to be a tap.
        if (Math.abs(dx) < 8 && Math.abs(dy) < 8) return;
        if (Math.abs(dy) > Math.abs(dx) * 1.4) { _tracking = false; return; }
        _decided = true;
        const el = sideEl();
        if (el) el.classList.add('dragging');
      }
      e.preventDefault(); // we've committed to a horizontal drag now
      const el = sideEl(); if (!el) return;
      const base = _sidebarOpen ? 0 : -_sbWidth;
      const px = Math.max(-_sbWidth, Math.min(0, base + dx));
      el.style.setProperty('--sdx', px + 'px');
      if (!$('sidebar-overlay')?.classList.contains('active')) {
        // Show the backdrop as soon as it's visibly being dragged open,
        // not only once fully open — otherwise the chat behind it looks
        // inert/unstyled while mid-drag.
        $('sidebar-overlay')?.classList.add('active');
      }
    }, { passive: false });

    document.addEventListener('touchend', e => {
      if (!_tracking) return;
      _tracking = false;
      const el = sideEl();
      if (!_decided) return; // never moved enough to count as a drag — a tap, leave it alone
      el?.classList.remove('dragging');
      el?.style.removeProperty('--sdx');
      const x = e.changedTouches[0].clientX;
      const dx = x - _sx;
      const elapsed = Date.now() - _st;
      const fastFlick = elapsed < 220 && Math.abs(dx) > 28;
      const base = _sidebarOpen ? 0 : -_sbWidth;
      const liveX = Math.max(-_sbWidth, Math.min(0, base + dx));
      const pastHalfway = liveX > -_sbWidth / 2;
      const shouldOpen = fastFlick ? dx > 0 : pastHalfway;
      if (shouldOpen) openSidebar(); else closeSidebar();
    }, { passive: true });

    document.addEventListener('touchcancel', () => {
      if (!_tracking) return;
      _tracking = false;
      const el = sideEl();
      el?.classList.remove('dragging');
      el?.style.removeProperty('--sdx');
    }, { passive: true });
  }
}

function toggleSidebar() { _sidebarOpen ? closeSidebar() : openSidebar(); }

function openSidebar() {
  if (window.innerWidth >= 641) return;
  _sidebarOpen = true;
  $('sidebar')?.classList.add('open');
  $('sidebar-overlay')?.classList.add('active');
  document.body.classList.add('sidebar-active');
}

export function closeSidebar() {
  _sidebarOpen = false;
  $('sidebar')?.classList.remove('open');
  $('sidebar-overlay')?.classList.remove('active');
  document.body.classList.remove('sidebar-active');
}

function switchJoinTab(tab) {
  if (!['create', 'enter'].includes(tab)) return;
  document.querySelectorAll('.join-tab-btn').forEach(b => b.classList.remove('active'));
  document.querySelectorAll('.join-tab-panel').forEach(p => p.classList.remove('active'));
  qs(`.join-tab-btn[data-tab="${tab}"]`)?.classList.add('active');
  $(`tab-${tab}`)?.classList.add('active');
  // #join-error is shared between both tabs (see _activeJoinTab above) — an
  // error left over from the tab being switched AWAY from is stale the
  // moment that tab is no longer visible, so clear it rather than leaving
  // it displayed under the tab now showing. An error that belongs to the
  // tab being switched TO (if any) is left exactly as it was.
  const err = $('join-error');
  if (err && err.dataset.tab && err.dataset.tab !== tab) {
    err.innerHTML = ''; // also drops any injected .error-retry-btn
    err.className = 'error-msg';
    delete err.dataset.tab;
  }
}

function resolveName() {
  const typed = ($('input-name')?.value || '').trim();
  if (typed) { localStorage.setItem('nx_name', typed); return typed; }
  let anon = localStorage.getItem('nx_anon');
  if (!anon) { anon = genCallsign(); localStorage.setItem('nx_anon', anon); }
  return anon;
}

async function handleCreate() {
  const code = ($('input-create-code')?.value || '').trim();
  if (!validateRoomCode(code)) return;

  // Same evaluateRoomCode() the live meter uses, so the bar on screen and the
  // actual create-time gate can never disagree. Only the CREATE path checks
  // strength — validateRoomCode() above (shared with join/invite) stays
  // format-only so previously created codes keep working everywhere else.
  const evalResult = evaluateRoomCode(code);
  if (evalResult.score < 2) {
    showError(evalResult.suggestion || 'Code too weak — mix uppercase, numbers, and symbols (e.g. Flash#42)');
    return;
  }

  const rateLimitCheck = checkRateLimit('create');
  const btn = $('btn-create');
  setLoading(btn, true, 'Creating…');
  try {
    if (typeof getDbForCreate !== 'function') throw new Error('Database module not loaded. Please refresh.');
    initSigningKey().catch(() => {});
    let placement = await getDbForCreate(code);
    db = placement.db;
    let _dbName = placement.name || window.getCurrentDbName?.(code) || 'miut-db0';
    let [uid, allowed] = await Promise.all([getUID(_dbName), rateLimitCheck]);
    if (!allowed) { setLoading(btn, false); return; }

    // Client-side preview of the firestore.rules room-creation cooldown (see
    // quota/{uid} in config/firestore.rules) — checked here purely so the
    // person sees a friendly countdown instead of a generic "Access denied"
    // from a doomed write. The rule itself is what actually enforces this;
    // if this read fails or is skipped for any reason, the write below still
    // gets rejected server-side exactly the same, just with a worse message.
    try {
      const _quotaSnap = await db.collection('quota').doc(uid).get();
      const _lastMs = _quotaSnap.exists ? (_quotaSnap.data()?.lastRoomCreatedAt?.toMillis?.() || 0) : 0;
      const _remainingMs = 60000 - (Date.now() - _lastMs);
      if (_remainingMs > 0) {
        const _secs = Math.ceil(_remainingMs / 1000);
        showError(`You're creating rooms quickly — try again in ${Math.floor(_secs / 60)}:${String(_secs % 60).padStart(2, '0')}`);
        setLoading(btn, false);
        return;
      }
    } catch { /* best-effort — fall through to the real, rule-enforced attempt */ }

    if (!placement.isNew) {
      const existing = window.takeProbeSnap?.(code) || await db.collection('rooms').doc(code).get();
      if (existing.exists || (placement.viaRegistry && await window.findRoomAcrossShards?.(code))) {
        showError('That room code is already in use — pick a different one.');
        setLoading(btn, false);
        return;
      }
      if (placement.viaRegistry) {
        placement = await getDbForCreate(code, true);
        db = placement.db;
        _dbName = placement.name || _dbName;
        uid = await getUID(_dbName);
      }
    }

    _setLoadingLabel(btn, 'Securing…');
    const saltBytes = crypto.getRandomValues(new Uint8Array(16));
    const roomSalt  = _b64uEnc(saltBytes.buffer);
    _roomSalt = roomSalt;
    _primeCrypto(code, 0, roomSalt);
    const _autoDeleteAt = firebase.firestore.Timestamp.fromMillis(Date.now() + 1800000);
    const _selectedTtlBtn = document.querySelector('#create-ttl-selector .ttl-opt.active');
    const _selectedTtlSec = parseInt(_selectedTtlBtn?.dataset?.ttl || '0', 10);
    const _createBatch = db.batch();
    _createBatch.set(db.collection('rooms').doc(code), {
      createdAt:        ts_now(),
      creatorId:        uid,
      epoch:            0,
      salt:             roomSalt,
      autoDeleteAt:     _autoDeleteAt,
      inactivityTtlMs:  300000,
      lastActivity:     ts_now(),
      approvalRequired: true,
      emptyAt:          null,
      msgTtlMs:         _selectedTtlSec > 0 ? _selectedTtlSec * 1000 : 0,
      blockedUsers:     [],
    });
    _createBatch.set(db.collection('quota').doc(uid), { lastRoomCreatedAt: ts_now() });
    await _createBatch.commit();
    window.confirmRoomCreated?.(code, _dbName);
    _roomEpoch = 0;
    _roomInviteEpoch = 0;
    if (_selectedTtlSec > 0) _roomTtlMs = _selectedTtlSec * 1000;
    state.me = await buildMe(resolveName(), _dbName); state.roomCode = code;
    saveSession(); saveRoom(code);
    await registerPresence('admin', true, true);
    sendSys(`${state.me.name} created this room`).catch(() => {});
    _ping('room_created', 1, { ttl: _ttlBucket(_selectedTtlSec) });
    bootApp();
  } catch (e) { showSmartError(e, 'create'); }
  finally { setLoading(btn, false); }
}

async function handleEnter() {
  if (!_checkEnterLock()) return;
  const code = ($('input-room-code')?.value || '').trim();
  if (!validateRoomCode(code)) return;
  const rateLimitCheck = checkRateLimit('enter');

  const btn = $('btn-enter');
  setLoading(btn, true, 'Connecting…');
  _perfStart();
  try {
    initSigningKey().catch(() => {});
    db = await getDb(code);
    _perfMark('shard');
    let _dbName = window.getCurrentDbName?.(code) || 'miut-db0';
    _log('log', `[MIUT handleEnter] room=${code} resolved shard=${_dbName}`);
    const [_firstUid, _allowed] = await Promise.all([getUID(_dbName), rateLimitCheck]);
    if (!_allowed) { setLoading(btn, false); return; }
    let uid = _firstUid;
    _perfMark('auth');
    _log('log', `[MIUT handleEnter] room=${code} shard=${_dbName} uid=${uid} — reading room doc`);
    // Room doc + member doc in ONE round trip. (This used to first do a separate room read whose
    // result was discarded and then read the same doc again: 2 round trips and 2 billed reads.)
    // A snapshot pre-read while the code was being typed (db-manager's prefetchRoom) saves a round trip; it is one-shot,
    // seconds-old at most, and everything below (blocked list, expiry, member state) still runs on it exactly as before.
    const _rm = await _readRoomAndMember(code, db, uid, window.takePrefetchSnap?.(code));
    let _memberRead = _rm.memberRead;
    let roomSnap = _rm.roomSnap;
    _perfMark('room+member');
    if (!roomSnap.exists) {
      _memberRead = null;
      _log('warn', `[MIUT handleEnter] room=${code} shard=${_dbName} uid=${uid} — room doc does not exist on this shard`);
      if (window.isRoomExpired?.(code)) {
        _ping('join_failed', 1, { why: 'expired' });
        showError('This room has expired and was deleted.');
        return;
      }
      // Self-heal: the registry's binding for this room code may simply
      // be wrong (see findRoomAcrossShards's own comment — a confirmed
      // live bug where a creator's bind never reached the registry on a
      // flaky connection, so a later joiner's "resolve" call confidently
      // assigns a shard that has never heard of this room). Before
      // telling the user the code is wrong, check whether the room is
      // actually sitting on a different shard and, if so, fix the
      // registry + retry right here instead of making them retry it
      // themselves with no better odds of succeeding.
      if (typeof window.findRoomAcrossShards === 'function') {
        _log('log', `[MIUT handleEnter] room=${code} — probing every shard before giving up`);
        const foundOn = await window.findRoomAcrossShards(code);
        if (foundOn) {
          _log('log', `[MIUT handleEnter] room=${code} — found on ${foundOn} after all, re-reading`);
          db = await getDb(code);
          // CRITICAL: _dbName/uid above were resolved for the OLD (wrong)
          // shard. If the self-heal corrected us to a DIFFERENT shard,
          // continuing to use that stale uid would sign every subsequent
          // read/write (member doc lookup, presence, messages) with an
          // identity from the wrong Firebase project — a uid that's valid
          // but for a project `db` no longer points at. Must re-resolve
          // both before doing anything else with the corrected db.
          _dbName = window.getCurrentDbName?.(code) || _dbName;
          uid = await getUID(_dbName);
          roomSnap = await db.collection('rooms').doc(code).get();
        }
      }
      if (!roomSnap.exists) {
        _ping('join_failed', 1, { why: 'not_found' });
        _recordWrongCode();
        return;
      }
    }
    _log('log', `[MIUT handleEnter] room=${code} shard=${_dbName} uid=${uid} — room doc read OK, creatorId=${roomSnap.data()?.creatorId}`);
    _saveWrongState({ wrongCount: 0, lockedUntil: 0 });
    // A blocked user is permanently barred from this room (see blockMember) —
    // check before anything else so there's no path that lets them back in.
    if ((roomSnap.data()?.blockedUsers || []).includes(uid)) {
      _ping('join_failed', 1, { why: 'blocked' });
      const errEl = $('join-error');
      if (errEl) errEl.textContent = 'You have been blocked from this room by an admin.';
      setLoading(btn, false);
      return;
    }
    // Check if room has expired before entering
    _setLoadingLabel(btn, 'Joining…');
    const _expired = await _checkRoomExpiry(code, db, roomSnap);
    if (_expired) { _ping('join_failed', 1, { why: 'expired' }); setLoading(btn, false); return; }
    _roomEpoch = roomSnap.data()?.epoch || 0;
    _roomInviteEpoch = roomSnap.data()?.inviteEpoch || 0;
    _roomSalt  = roomSnap.data()?.salt  || null;
    _roomTtlMs = Number(roomSnap.data()?.msgTtlMs) > 0 ? Number(roomSnap.data().msgTtlMs) : 0;
      _membersCanManage = roomSnap.data()?.membersCanManage === true;
    { const _iv = roomSnap.data()?.inactivityTtlMs; _roomExpiryMs = _iv !== undefined ? _iv : 300000; }
    _healRoomSchema(code, roomSnap.data()).catch(() => {});
    _primeCrypto(code, _roomEpoch, _roomSalt);

    const memberSnap  = (_memberRead && await _memberRead) || await db.collection('rooms').doc(code).collection('members').doc(uid).get();
    const prevData    = memberSnap.exists ? memberSnap.data() : null;
    const wasApproved = prevData?.approved === true;
    _log('log', `[MIUT handleEnter] room=${code} shard=${_dbName} uid=${uid} — member doc exists=${memberSnap.exists} approved=${prevData?.approved} role=${prevData?.role} declined=${prevData?.declined}`);

    state.me = await buildMe(resolveName(), _dbName); state.roomCode = code;
    saveSession(); saveRoom(code);

    const isCreator = roomSnap.data()?.creatorId === uid;
    if (isCreator && !prevData?.blocked && !(prevData?.role === 'admin' && prevData?.approved === true)) {
      await registerPresence('admin', true, !prevData, prevData);
      sendSys(`${state.me.name} rejoined the room`).catch(() => {});
      _ping('room_joined', 1, { kind: 'rejoin' });
      bootApp();
    } else if (wasApproved) {
      // Returning approved member — skip the queue
      const role = prevData.role || 'member';
      await registerPresence(role, true, false, prevData);
      sendSys(`${state.me.name} rejoined the room`).catch(() => {});
      _ping('room_joined', 1, { kind: 'rejoin' });
      bootApp();
    } else if (prevData && prevData.declined) {
      // Was explicitly declined by admin
      _ping('join_failed', 1, { why: 'declined' });
      const errEl = $('join-error');
      if (errEl) errEl.textContent = 'Your request was declined by the room admin.';
      setLoading($('btn-enter'), false);
      return;
    } else {
      // D7: check if the room has approval required (stored on room doc)
      const roomData          = roomSnap.data();
      const approvalRequired  = roomData?.approvalRequired === true;
      _setRoomPush(roomData);

      if (approvalRequired) {
        // Gate — register as pending and show waiting screen
        await registerPresence('member', false, !prevData, prevData);
        _notifyRoomEvent('join-request'); // admins only — see functions/api/notify.js
        _ping('room_joined', 1, { kind: 'pending' });
        showWaitingScreen();
      } else {
        // Open room — approve immediately and boot
        await registerPresence('member', true, !prevData, prevData);
        sendSys(`${state.me.name} joined the room`).catch(() => {});
        _notifyRoomEvent('member-joined'); // everyone else already in the room
        _ping('room_joined', 1, { kind: 'new' });
        bootApp();
      }
    }
  } catch (e) { showSmartError(e, 'enter'); }
  finally { setLoading(btn, false); _perfDone('enter'); }
}

async function buildMe(name, dbName) {
  const id = await getUID(dbName); // async Firebase Auth UID, scoped to this room's shard
  return { id, name, color: avatarColor(name), joinedAt: Date.now() };
}

// registerPresence: creates or updates the caller's member document.
// Firestore rules only allow create with role='member' and approved=false.
// When the creator needs admin+approved=true, we do:
//   1. .set() with role='member', approved=false  (satisfies create rule)
//   2. .update() with role='admin', approved=true  (satisfies update rule — they are now a member)
async function registerPresence(role = 'member', approved = false, knownNew = false, knownData = null) {
  await initSigningKey();
  const ref = db.collection('rooms').doc(state.roomCode)
                 .collection('members').doc(state.me.id);

  // Read existing doc — determines whether this is a create or update path.
  // This prevents overwriting an approved member's role/approved with defaults.
  let existingData = knownData;
  if (!knownNew && !knownData) {
    try {
      const snap = await ref.get();
      existingData = snap.exists ? snap.data() : null;
    } catch (_e) { /* ignore — will attempt create below */ }
  }

  if (!existingData) {
    // ── First join: CREATE with role='member' / approved=false (enforced by rules) ──
    await ref.set({
      name:     state.me.name,
      color:    state.me.color,
      online:   true,
      lastSeen: ts_now(),
      joinedAt: ts_now(),
      pubKey:   _pubKeyB64 ?? null,
      role:     'member',    // create rule enforces this
      approved: false,       // create rule enforces this
    });
  } else {
    // ── Returning member: UPDATE only safe presence fields ──
    // Never overwrite role/approved — those are managed by admin or self-escalation.
    await ref.update({
      name:     state.me.name,
      color:    state.me.color,
      online:   true,
      lastSeen: ts_now(),
      pubKey:   _pubKeyB64 ?? null,
    });
  }

  // ── Escalate role / approved only when values genuinely need to change ──
  // For returning members already holding the correct values, skip to avoid
  // triggering rules that only apply to first-join escalation.
  const needsRole     = role === 'admin'  && existingData?.role !== 'admin';
  const needsApproved = approved === true && existingData?.approved !== true;

  if (needsRole || needsApproved) {
    const updates = {};
    if (needsRole)     updates.role     = 'admin';
    if (needsApproved) updates.approved = true;
    await ref.update(updates);
  }

  // Reflect actual DB state into local state
  if (existingData) {
    state.me.role     = existingData.role     ?? role;
    state.me.approved = existingData.approved ?? approved;
  } else {
    state.me.role     = role;
    state.me.approved = approved;
  }
}

function bootApp() {
  _renderedIds.clear();
  _lastCachedTs    = 0;
  _onlineCount     = 0;
  _presenceSettled = false;  // reset — first snapshot must not trigger wipe
  _roomWasEmpty    = false;
  _isAdmin         = state.me?.role === 'admin';

  // Update UI
  ['chat-name','room-code-pill','welcome-room-name'].forEach(id => {
    const el = $(id); if (el) el.textContent = state.roomCode;
  });
  const nsb = $('my-name-sidebar');   if (nsb) nsb.textContent = state.me.name;
  const av  = $('my-avatar-sidebar');
  if (av) { av.textContent = initials(state.me.name); av.style.background = state.me.color; }

  // D7: show admin badge in sidebar profile
  updateAdminBadge();

  showScreen('app');

  // Set solo hint code
  const sc = $('solo-code'); if (sc) sc.textContent = state.roomCode;

  // Advanced security init
  _initAntiCapture();
  _startExpirySweep();
  // Catches any expired backlog older than what gets paginated in below —
  // see _sweepExpiredBacklog for why this is needed on top of the DOM sweep.
  if (_roomTtlMs > 0) _sweepExpiredBacklog(state.roomCode, _roomTtlMs);

  // Load IDB cache instantly, then fetch history from Firestore
  loadCachedMessages();

  // Start ALL listeners immediately — no gating on user count
  startPresenceListener();
  startChatListeners();
  startRoomListener();
  startHeartbeat();
  initScrollFab();
  _restoreDraft();
  toast('Joined room · ' + state.roomCode, 'Share this code to invite others', 'ok');
}

async function checkApprovalAndBoot(_retryCount) {
  _retryCount = _retryCount || 0;
  if (!_retryCount) _splashStep('Finding your room…', 'Still finding your room — this is taking longer than usual…');
  try {
    // (same room code → same hash → same db index) but db may be stale.
    db = await getDb(state.roomCode);
    // Page-refresh resume races Firebase's async anonymous-session restore:
    // without this, the reads below can fire before `request.auth` exists,
    // get permission-denied, land in the catch below, and previously just
    // booted anyway with _roomSalt/_roomEpoch never set — silently breaking
    // decryption for every message in the room, not just old ones, since
    // the key derivation depends on the room's real salt, not per-message
    // state. getUID() blocks until auth for this specific shard is ready.
    const _dbName = window.getCurrentDbName?.(state.roomCode) || 'miut-db0';
    _log('log', `[MIUT checkApprovalAndBoot] room=${state.roomCode} attempt=${_retryCount + 1} resolved shard=${_dbName} (saved session uid=${state.me.id})`);
    _splashStep('Securing your session…', 'Still securing your session…');
    const _resumeUid = await getUID(_dbName);
    if (_resumeUid !== state.me.id) {
      // This is the single most likely cause of "signed in but still
      // access denied on a correct room code": getDb() resolved to a
      // DIFFERENT shard on this resume than whatever shard the saved
      // session's uid actually belongs to (registry/probe picked
      // differently this time), so the uid we just got for THIS shard can
      // never match the saved one — they were never the same identity.
      // Logging both uids and the shard is exactly the evidence needed to
      // tell that apart from a genuinely expired/cleared session.
      _log('error', `[MIUT checkApprovalAndBoot] UID MISMATCH on room=${state.roomCode} shard=${_dbName} — resumed as ${_resumeUid} but saved session was ${state.me.id}. Wiping session.`);
      localStorage.removeItem(CONFIG.SESSION_KEY);
      localStorage.removeItem(CONFIG.ROOM_KEY);
      state.me = null; state.roomCode = null;
      showScreen('join-screen');
      setTimeout(() => showError('Your session expired on this device — enter the room code to rejoin.'), 400);
      return;
    }

    _splashStep('Connecting…', 'Still connecting — please hang on…');
    const _memberRead = db.collection('rooms').doc(state.roomCode).collection('members').doc(state.me.id).get().catch(() => null);
    const roomSnap = await db.collection('rooms').doc(state.roomCode).get();
    _log('log', `[MIUT checkApprovalAndBoot] room=${state.roomCode} shard=${_dbName} uid=${_resumeUid} — room doc exists=${roomSnap.exists}`);
    if (roomSnap.exists) {
      // Same rule as a manual join: an expired room is deleted, not revived.
      if (await _checkRoomExpiry(state.roomCode, db, roomSnap)) return;
      _roomEpoch = roomSnap.data()?.epoch || 0;
      _roomInviteEpoch = roomSnap.data()?.inviteEpoch || 0;
      _roomSalt  = roomSnap.data()?.salt  || null;
      _roomTtlMs = Number(roomSnap.data()?.msgTtlMs) > 0 ? Number(roomSnap.data().msgTtlMs) : 0;
      _membersCanManage = roomSnap.data()?.membersCanManage === true;
      _primeCrypto(state.roomCode, _roomEpoch, _roomSalt);
      { const _iv = roomSnap.data()?.inactivityTtlMs; _roomExpiryMs = _iv !== undefined ? _iv : 300000; }
      _healRoomSchema(state.roomCode, roomSnap.data()).catch(() => {});
    } else if (_retryCount < 2) {
      // Room doc read came back empty — almost always the same transient
      // auth race the comment above describes, just caught one step
      // later. Treat it the same as the getUID() failure: retry instead
      // of booting with _roomSalt stuck at its default and every message
      // in the room failing to decrypt for the rest of this tab's life.
      setTimeout(() => checkApprovalAndBoot(_retryCount + 1), 600 * (_retryCount + 1));
      return;
    }

    const snap = (await _memberRead) || await db.collection('rooms').doc(state.roomCode)
      .collection('members').doc(state.me.id).get();
    _log('log', `[MIUT checkApprovalAndBoot] room=${state.roomCode} shard=${_dbName} uid=${_resumeUid} — member doc exists=${snap.exists} approved=${snap.data()?.approved} role=${snap.data()?.role}`);

    if (!snap.exists) {
      // Room wiped or member doc gone — go back to join
      _log('warn', `[MIUT checkApprovalAndBoot] room=${state.roomCode} shard=${_dbName} uid=${_resumeUid} — member doc missing, bouncing to join screen`);
      showScreen('join-screen'); return;
    }
    const data = snap.data();
    // Blocked while this session's saved credentials were still around —
    // don't let a resumed session bypass the same check the fresh-join
    // paths enforce.
    if (data.blocked || (roomSnap.data()?.blockedUsers || []).includes(state.me.id)) {
      localStorage.removeItem(CONFIG.SESSION_KEY);
      localStorage.removeItem(CONFIG.ROOM_KEY);
      const errEl = $('join-error');
      if (errEl) errEl.textContent = 'You have been blocked from this room by an admin.';
      showScreen('join-screen');
      return;
    }
    state.me.role     = data.role     || 'member';
    state.me.approved = data.approved || false;

    if (data.approved) {
      // Re-mark online before starting listeners so presence listener
      // doesn't see count=0 and trigger wipeRoom on the first snapshot.
      await db.collection('rooms').doc(state.roomCode)
        .collection('members').doc(state.me.id)
        .update({ online: true }).catch(() => {});
      clearTimeout(_splashSlowTimer); clearTimeout(_splashStallTimer); _splashStallTimer = null;
      bootApp();
    } else if (data.declined) {
      localStorage.removeItem(CONFIG.SESSION_KEY);
      localStorage.removeItem(CONFIG.ROOM_KEY);
      state.me = null; state.roomCode = null;
      showScreen('join-screen');
      setTimeout(() => showError('Your previous join request was declined'), 400);
    } else {
      // Still pending — re-register as online and resume waiting
      await registerPresence('member', false);
      showWaitingScreen();
    }
  } catch(e) {
    _log('warn', `[MIUT] checkApprovalAndBoot error (attempt ${_retryCount + 1}) room=${state.roomCode} shard=${window.getCurrentDbName?.(state.roomCode) || '(unresolved)'} — code: ${e?.code || '(none)'} message: ${e?.message || e}`);
    // Most failures here are the transient auth-race described above —
    // worth a couple of short retries before giving up. Capped so a
    // genuine, non-transient failure (room actually gone, real permission
    // issue) doesn't retry forever.
    if (_retryCount < 2) {
      setTimeout(() => checkApprovalAndBoot(_retryCount + 1), 600 * (_retryCount + 1));
      return;
    }
    // Retries exhausted. Previously this fell through to bootApp() anyway —
    // with _roomSalt/_roomEpoch/state.me.role never set from the real room
    // doc, which is exactly what made every message fail to decrypt and
    // let a stale role silently re-trigger. Booting into a broken session
    // is worse than an honest error: send back to the join screen instead.
    localStorage.removeItem(CONFIG.SESSION_KEY);
    localStorage.removeItem(CONFIG.ROOM_KEY);
    showScreen('join-screen');
    setTimeout(() => showError('Could not reconnect to the room. Please enter the room code again.'), 300);
  }
}

function showWaitingScreen() {
  const wa = $('waiting-avatar'), wn = $('waiting-name'), wr = $('waiting-room-code');
  if (wa) { wa.textContent = initials(state.me.name); wa.style.background = state.me.color; }
  if (wn) wn.textContent = state.me.name;
  if (wr) wr.textContent = state.roomCode;
  showScreen('waiting-screen');
  startHeartbeat();
  startApprovalListener();
}

function startApprovalListener() {
  if (_unsubApproval) { try { _unsubApproval(); } catch {} }

  _unsubApproval = db.collection('rooms').doc(state.roomCode)
    .collection('members').doc(state.me.id)
    .onSnapshot(snap => {
      if (!snap.exists) { handleDeclined('Room closed or request removed.'); return; }
      const data = snap.data();
      if (data.blocked) { handleBlocked(); return; }
      if (data.declined) { handleDeclined('Your request to join was declined.'); return; }
      if (data.approved) {
        // ✓ Approved — clean up and boot into the chat
        if (_unsubApproval) { try { _unsubApproval(); } catch {} _unsubApproval = null; }
        state.me.role     = data.role     || 'member';
        state.me.approved = true;
        saveSession();
        sendSys(`${state.me.name} joined the room`).catch(() => {});
        bootApp();
      }
    }, _healListener('approval', () => startApprovalListener()));
}

let _blockHandled = false;
function handleBlocked() {
  if (_blockHandled || !state.roomCode) return;
  _blockHandled = true;
  const code = state.roomCode;
  if (_unsubApproval) { try { _unsubApproval(); } catch {} _unsubApproval = null; }
  clearInterval(_heartbeat);
  clearMyTyping();
  stopListeners();
  clearCacheForRoom(code).catch(() => {});
  localStorage.removeItem(CONFIG.SESSION_KEY);
  localStorage.removeItem(CONFIG.ROOM_KEY);
  state.me = null; state.roomCode = null; _isAdmin = false; _membersCanManage = false; _lastMembersSnap = null;
  showScreen('join-screen');
  setTimeout(() => showError('You have been blocked from this room by an admin.'), 300);
  toast('Removed from room', 'An admin blocked you. You can no longer join this room.', 'err');
  setTimeout(() => { _blockHandled = false; }, 1500);
}

function handleDeclined(msg = 'Request declined.') {
  if (_unsubApproval) { try { _unsubApproval(); } catch {} _unsubApproval = null; }
  clearInterval(_heartbeat);
  localStorage.removeItem(CONFIG.SESSION_KEY);
  localStorage.removeItem(CONFIG.ROOM_KEY);
  state.me = null; state.roomCode = null;
  showScreen('join-screen');
  setTimeout(() => showError(msg), 300);
}

async function cancelJoinRequest() {
  if (_unsubApproval) { try { _unsubApproval(); } catch {} _unsubApproval = null; }
  clearInterval(_heartbeat);
  if (state.roomCode && state.me?.id) {
    await db.collection('rooms').doc(state.roomCode)
      .collection('members').doc(state.me.id)
      .update({ online: false }).catch(() => {});
  }
  localStorage.removeItem(CONFIG.SESSION_KEY);
  localStorage.removeItem(CONFIG.ROOM_KEY);
  state.me = null; state.roomCode = null;
  showScreen('join-screen');
}

async function approveUser(uid, name) {
  if (!_canManage() || !state.roomCode) return;
  try {
    await db.collection('rooms').doc(state.roomCode)
      .collection('members').doc(uid)
      .update({ approved: true });
    // Don't send system message here — the newly approved user sends it on their side (bootApp)
    // senderId/senderName are overridden to the NEW member here, not the
    // admin doing the approving (state.me, the default) — this is the
    // moment their join actually becomes real for a gated room, and the
    // notification should read "<new member> joined", not "<admin>
    // joined".
    _notifyRoomEvent('member-joined', { senderId: uid, senderName: name });
    toast(`${name} approved ✓`, 'They can now read and send messages.', 'ok');
  } catch(e) { errToast('Couldn\u2019t approve that member', e); }
}

async function declineUser(uid, name) {
  if (!_canManage() || !state.roomCode) return;
  const ok = await showConfirm(`Decline ${name}?`, 'They will be removed from the room.', 'DECLINE');
  if (!ok) return;
  try {
    await db.collection('rooms').doc(state.roomCode)
      .collection('members').doc(uid)
      .update({ online: false, declined: true });
    _logModeration('declined', uid, name);
    toast(`${name} was declined`, '', 'err');
  } catch(e) { errToast('Couldn\u2019t decline that request', e); }
}

// ─────────────────────────────────────────────────────────────────────────────
// Admin member-management actions (promote, demote, approve, decline,
// block) are authorized by firestore.rules in this repo's root — see the
// /rooms/{roomCode}/members/{uid} `allow write` rule there. It's role-based
// against the CURRENT admin(s) in the members subcollection (isRoomAdmin()),
// not a fixed creatorId, specifically so promotion/demotion and multiple
// simultaneous admins keep working after the original creator hands off or
// stops being the only admin. That rule doesn't restrict which fields an
// admin may change on another member's doc (broader than a role/approved/
// declined/blocked-only allowlist would be) — any verified admin of this
// specific room can write any field, which is the deployed, intentional
// shape, not a narrower one.
// ─────────────────────────────────────────────────────────────────────────────

async function promoteToAdmin(uid, name) {
  if (!_isAdmin || !state.roomCode) return;
  const ok = await showConfirm(
    `Promote ${name} to Admin?`,
    'They will be able to approve and decline new members.',
    'PROMOTE'
  );
  if (!ok) return;
  try {
    await db.collection('rooms').doc(state.roomCode)
      .collection('members').doc(uid)
      .update({ role: 'admin' });
    await sendSys(`${name} was promoted to admin`, null, null, { skipAuditLog: true, silent: true, icon: 'star' });
    _logModeration('promoted', uid, name);
    toast(`${name} is now Admin`, '', 'star');
  } catch(e) { errToast('Couldn\u2019t make that member an admin', e); }
}

/**
 * Admin-only: demotes another admin back to a regular member. Refuses if
 * the target is the only admin left — demoting them would leave the room
 * with no one able to approve members, rotate keys, or moderate at all.
 */
async function demoteMember(uid, name) {
  if (!_isAdmin || !state.roomCode || !uid) return;
  try {
    const adminSnap = await db.collection('rooms').doc(state.roomCode)
      .collection('members').where('role', '==', 'admin').get();
    if (adminSnap.size <= 1 && adminSnap.docs.some(d => d.id === uid)) {
      toast("Can't demote", `${name} is the only admin — promote someone else first.`, 'err');
      return;
    }
  } catch { /* if the check itself fails, fall through and let the write attempt surface any real error */ }
  const ok = await showConfirm(`Demote ${name}?`, 'They will no longer be able to approve members or moderate the room.', 'DEMOTE');
  if (!ok) return;
  try {
    await db.collection('rooms').doc(state.roomCode)
      .collection('members').doc(uid)
      .update({ role: 'member' });
    await sendSys(`${name} was demoted to member`, null, null, { skipAuditLog: true, silent: true, icon: 'dot' });
    _logModeration('demoted', uid, name);
    toast(`${name} is now a member`, '', 'ok');
  } catch (e) { errToast('Couldn\u2019t remove admin rights', e); }
}

/**
 * Admin-only: removes a member from the room and permanently bars them
 * from rejoining with the same account (their uid is added to the room's
 * blockedUsers list — checked at join time, see the join flow). Also
 * force-rotates the encryption key immediately rather than waiting for the
 * normal "member left" auto-rotation, so the blocked member can't read
 * anything sent after this point even if they retained the room code and
 * an old snapshot of the key.
 */
async function blockMember(uid, name) {
  if (!_canManage() || !state.roomCode || !uid) return;
  if (uid === state.me?.id) { toast("Can't block yourself", '', 'err'); return; }
  const ok = await showConfirm(
    `Block ${name}?`,
    'They will be removed immediately and permanently unable to rejoin this room. The encryption key rotates right away so they can\'t read anything sent afterward.',
    'BLOCK'
  );
  if (!ok) return;
  try {
    const roomRef = db.collection('rooms').doc(state.roomCode);
    await roomRef.update({
      blockedUsers: firebase.firestore.FieldValue.arrayUnion(uid),
    });
    await roomRef.collection('members').doc(uid).update({
      online: false, approved: false, blocked: true,
    }).catch(() => {}); // best-effort — the block list above is what actually matters for re-entry
    await sendSys(`${name} was blocked by ${_isAdmin ? 'an admin' : 'a member'}`, null, null, { skipAuditLog: true, silent: true, icon: 'trash' });
    // Force-rotate now rather than waiting for the reactive "member left"
    // trigger — that path depends on a live presence listener noticing the
    // departure, which (per a real bug already fixed once) doesn't
    // reliably fire for every departure path. Blocking is a deliberate
    // security action; it shouldn't be left to chance.
    await _autoRotateEpoch('member blocked');
    _logModeration('blocked', uid, name);
    toast(`${name} blocked`, 'They can no longer rejoin this room.', 'trash');
  } catch (e) { errToast('Couldn\u2019t block that member', e); }
}

/**
 * Short "safety number"-style fingerprint of a member's signing public key
 * — a SHA-256 hash of the raw key, formatted as grouped hex, rather than
 * showing the full base64 public key (which is long and not meaningfully
 * comparable at a glance). Two people can read this aloud/compare it to
 * verify they're really talking to who they think they are.
 */
async function _pubKeyFingerprint(pubB64) {
  if (!pubB64) return null;
  try {
    const raw = _b64uDec(pubB64);
    const hash = await crypto.subtle.digest('SHA-256', raw);
    const hex = [...new Uint8Array(hash)].map(b => b.toString(16).padStart(2, '0')).join('');
    return hex.slice(0, 20).match(/.{1,4}/g).join(' ').toUpperCase();
  } catch { return null; }
}

let _mdCurrentUid = null;

/**
 * Opens the member detail panel for a given member — shows role, approval
 * status, a key fingerprint, and (admin viewers only) promote/demote/block
 * or approve/decline actions depending on whether the member is approved
 * or still pending.
 */
async function openMemberDetail(uid, m) {
  if (!uid || !m) return;
  _mdCurrentUid = uid;
  const overlay = $('member-detail-modal');
  if (!overlay) return;

  const isMe = uid === state.me?.id;
  const avatarEl = $('md-avatar');
  if (avatarEl) {
    avatarEl.style.background = m.color || avatarColor(m.name || '?');
    avatarEl.textContent = initials(m.name || '?');
  }
  $('md-name').textContent = m.name + (isMe ? ' (you)' : '');
  const roleEl = $('md-role');
  roleEl.textContent = m.role === 'admin' ? '◆ Admin' : 'Member';
  roleEl.classList.toggle('is-admin', m.role === 'admin');

  const statusEl = $('md-status');
  const online = _isTrulyOnline(uid, m);
  statusEl.textContent = online ? '● Online' : 'Offline';
  statusEl.className = 'md-row-value ' + (online ? 'status-online' : 'status-offline');

  const lastSeenRow = $('md-lastseen-row'), lastSeenEl = $('md-lastseen');
  if (lastSeenRow && lastSeenEl) {
    const seenMs = isMe ? Date.now() : _hbMillis(m.lastSeen); // "you" are always current
    if (online || !seenMs) {
      lastSeenRow.style.display = 'none';
    } else {
      lastSeenRow.style.display = '';
      lastSeenEl.textContent = _fmtLastSeen(seenMs);
      lastSeenEl.title = new Date(seenMs).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
    }
  }

  const approvalEl = $('md-approval');
  if (m.blocked) { approvalEl.textContent = 'Blocked'; approvalEl.className = 'md-row-value status-blocked'; }
  else if (m.declined) { approvalEl.textContent = 'Declined'; approvalEl.className = 'md-row-value status-blocked'; }
  else if (m.approved) { approvalEl.textContent = 'Approved'; approvalEl.className = 'md-row-value status-approved'; }
  else { approvalEl.textContent = 'Pending approval'; approvalEl.className = 'md-row-value status-pending'; }

  // joinedAt is written via ts_now() (a Firestore serverTimestamp sentinel),
  // which reads back as a Timestamp object with .toDate()/.toMillis() — not
  // a plain number. Passing that straight to `new Date()` produced
  // "Invalid Date" for every member. Handle both the resolved Timestamp
  // and the plain-number fallback (used by buildMe() for the local/optimistic copy).
  const joinedMs = m.joinedAt?.toMillis?.() ?? (typeof m.joinedAt === 'number' ? m.joinedAt : null);
  $('md-joined').textContent = joinedMs ? new Date(joinedMs).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : 'Unknown';

  const fpEl = $('md-fingerprint');
  fpEl.textContent = 'Loading…';
  (async () => {
    let pub;
    if (isMe) {
      // Always use the local signing key directly for "you" — it's the
      // authoritative source, whereas m.pubKey came from a snapshot that
      // could be momentarily stale (e.g. opened right after joining,
      // before registerPresence's own write has round-tripped back).
      // If it's still unset for some reason, retry initialization once —
      // idempotent, since it loads the existing IndexedDB-stored keypair
      // rather than generating a new one if one already exists.
      pub = _pubKeyB64;
      if (!pub) { await initSigningKey(); pub = _pubKeyB64; }
    } else {
      pub = m.pubKey || await getPubKey(uid);
      // Cached copy might be stale/empty if they hadn't sent a signed
      // message yet when we first saw them — re-check Firestore directly
      // rather than trusting a null cache result forever.
      if (!pub && state.roomCode) {
        try {
          const fresh = await db.collection('rooms').doc(state.roomCode).collection('members').doc(uid).get();
          pub = fresh.data()?.pubKey || null;
        } catch {}
      }
    }
    const fp = await _pubKeyFingerprint(pub);
    fpEl.textContent = fp || 'Not available yet — they may not have sent a signed message';
    const verifyBox = $('md-key-verify'), qrImg = $('md-fingerprint-qr');
    if (verifyBox && qrImg) {
      if (fp) {
        // Generated on-device (window.MiutQR) — never sent to a third-party QR service.
        const _qr = _qrSrc(fp);
        if (_qr) { qrImg.src = _qr; verifyBox.style.display = ''; } else { verifyBox.style.display = 'none'; }
      } else {
        verifyBox.style.display = 'none';
      }
    }
  })();

  // Actions — admin viewers only, never shown for your own row
  const actions = $('md-actions');
  actions.innerHTML = '';
  if (_canManage() && !isMe) {
    if (!m.approved && !m.declined) {
      actions.appendChild(_mdBtn('APPROVE', () => { approveUser(uid, m.name); closeMemberDetail(); }));
      actions.appendChild(_mdBtn('DECLINE', () => { declineUser(uid, m.name); closeMemberDetail(); }, true));
    } else if (_isAdmin) {
      actions.appendChild(_mdBtn(
        m.role === 'admin' ? 'DEMOTE TO MEMBER' : 'PROMOTE TO ADMIN',
        () => { (m.role === 'admin' ? demoteMember : promoteToAdmin)(uid, m.name); closeMemberDetail(); }
      ));
    }
    if (!m.blocked && (_isAdmin || m.role !== 'admin')) {
      actions.appendChild(_mdBtn('BLOCK USER', () => { blockMember(uid, m.name); closeMemberDetail(); }, true));
    }
  }

  overlay.style.display = 'flex';
}

function _mdBtn(label, onClick, danger) {
  const btn = document.createElement('button');
  btn.className = 'md-action-btn' + (danger ? ' danger' : '');
  btn.textContent = label;
  btn.addEventListener('click', onClick);
  return btn;
}

function closeMemberDetail() {
  const overlay = $('member-detail-modal');
  if (overlay) overlay.style.display = 'none';
  _mdCurrentUid = null;
}

function updateAdminBadge() {
  const badge = $('my-admin-badge');
  if (!badge) return;
  badge.style.display = _isAdmin ? 'flex' : 'none';
}

function startRoomListener() {
  if (_unsubRoom) { try { _unsubRoom(); } catch {} _unsubRoom = null; }
  _unsubRoom = db.collection('rooms').doc(state.roomCode)
    .onSnapshot(snap => {
      if (!snap.exists) {
        // Room doc is gone — either it expired or an admin used "Clean Up
        // Now". Previously this case was silently ignored, leaving anyone
        // still viewing stuck on a dead room with no explanation.
        if (state.roomCode) {
          toast('Room closed', 'This room no longer exists.', 'clock');
          const code = state.roomCode;
          stopListeners();
          clearCacheForRoom(code).catch(() => {});
          localStorage.removeItem(CONFIG.SESSION_KEY);
          localStorage.removeItem(CONFIG.ROOM_KEY);
          state.me = null; state.roomCode = null;
          showScreen('join-screen');
        }
        return;
      }
      const d = snap.data() || {};
      _roomPushUids = Array.isArray(d.pushUids) ? d.pushUids : null;
      _roomAutoDeleteSet = d.autoDeleteAt != null;
      const _mgr = d.membersCanManage === true;
      if (_mgr !== _membersCanManage) { _membersCanManage = _mgr; _refreshManageUI(); }
      if (state.me?.id && Array.isArray(d.blockedUsers) && d.blockedUsers.includes(state.me.id)) {
        handleBlocked();
        return;
      }
      const newEpoch = d.epoch || 0;
      if (newEpoch > _roomEpoch) {
        _roomEpoch = newEpoch;
        toast('Encryption key rotated', `Epoch ${newEpoch} — new messages use a fresh key`, 'key');
      }
      // Invite-link epoch — versions the invite tag, not the encryption key
      // (see rotateInviteLink()). Keep this live so a freshly generated
      // share link always reflects the room's current epoch, and drop any
      // cached tag from before the change (it would now be wrong).
      const newInviteEpoch = d.inviteEpoch || 0;
      if (newInviteEpoch !== _roomInviteEpoch) {
        _roomInviteEpoch = newInviteEpoch;
        _inviteTagCache.clear();
      }
      // Message TTL — 0 = off, otherwise milliseconds
      const newTtl = (d.msgTtlMs || 0);
      if (newTtl !== _roomTtlMs) {
        _roomTtlMs = newTtl;
        try { _runExpirySweep(); } catch {}
        // TTL was just turned on, shortened, or (re)set to a value that puts
        // older-than-page-1 history back in scope — sweep the full backlog,
        // not just whatever's currently rendered.
        if (_roomTtlMs > 0) _sweepExpiredBacklog(state.roomCode, _roomTtlMs);
        const ttlEl = $('ttl-display');
        if (ttlEl) ttlEl.textContent = _fmtTtl(_roomTtlMs);
      }
      // Room expiry (how long the room persists after everyone leaves) —
      // -1 = never, 0 = instant, otherwise milliseconds. Falls back to 5 min
      // for older rooms that predate this being a stored/configurable field.
      const newRoomExpiry = d.inactivityTtlMs !== undefined ? d.inactivityTtlMs : 300000;
      if (newRoomExpiry !== _roomExpiryMs) {
        _roomExpiryMs = newRoomExpiry;
        const rTtlEl = $('room-ttl-sublabel');
        if (rTtlEl) rTtlEl.textContent = _fmtRoomExpirySentence(_roomExpiryMs);
      }
    }, _healListener('room', () => startRoomListener()));
}

// ─── Silent auto epoch rotation (admin only) ─────────────────────────────────
// ─── Canary injection detector ────────────────────────────────────────────────
// Every docId seen from Firestore is registered. If a message is re-delivered
// with the same docId but different content, it's a replay/injection attack.
const _canaryMap = _lruMap(500); // docId → content hash
async function _registerCanary(docId, enc) {
  if (!docId || !enc) return;
  const hash = _b64uEnc(await crypto.subtle.digest('SHA-256',
    new TextEncoder().encode(docId + enc)));
  if (_canaryMap.has(docId) && _canaryMap.get(docId) !== hash) {
    _integrityViolations++;
    _log('warn', '[MIUT Security] Replay/injection detected on doc', docId);
    if (_integrityViolations >= 3) _triggerSecurityLockdown('replay attack detected');
    return false;
  }
  _canaryMap.set(docId, hash);
  return true;
}

// ─── Security lockdown ────────────────────────────────────────────────────────
function _triggerSecurityLockdown(reason) {
  _sysConsole?.error?.('[MIUT Security] Lockdown triggered:', reason);
  toast('Security alert', 'Suspicious activity detected — connection closed.', 'alert');
  setTimeout(() => {
    // Clear all state, stop all listeners, return to join screen
    if (typeof handleLogout === 'function') handleLogout();
    else { localStorage.clear(); location.reload(); }
  }, 2000);
}

// ─── Anti-screenshot (screen capture API detection) ───────────────────────────
function _initAntiCapture() {
  document.body.setAttribute('data-sensitive', '1');
  // Delegate to security.js screen protection — guard against double-init
  if (typeof initScreenProtection === 'function' && !document.body.dataset.spInit) {
    try {
      document.body.dataset.spInit = '1';
      initScreenProtection({ username: (state.me?.name || 'ANONYMOUS').toUpperCase() });
    } catch (_e) {}
  } else if (typeof setScreenProtectionUsername === 'function' && document.body.dataset.spInit) {
    try { setScreenProtectionUsername(state.me?.name || 'ANONYMOUS'); } catch {}
  }
}

// ─── Message expiry sweep ─────────────────────────────────────────────────────
// Removes messages from the DOM (not Firestore) after their TTL expires.
// TTL is set per-message by the sender; admin can set room-level default.
let _roomTtlMs = 0; // 0 = no expiry
// Required Firestore Security Rule for message TTL (auto-vanish) deletion —
// this must allow ANY current room member to delete ANY message once it's
// past its TTL, not just the message's own sender or an admin. Automatic
// expiry is triggered by whichever client happens to notice it first
// (the sweep below, or fetchHistoryOnce catching an already-expired
// message at load time) — it is never necessarily the original sender's
// own client, since that person may have left long before the TTL lapsed.
// A rule scoped to sender-or-admin-only will silently reject these
// deletes, which is exactly what makes an "expired" message reappear on
// every future reload despite looking gone locally.
//
//   match /rooms/{roomCode}/messages/{messageId} {
//     allow delete: if
//       // the room has a msgTtlMs set, AND
//       get(/databases/$(database)/documents/rooms/$(roomCode)).data.msgTtlMs > 0
//       // the message is actually past that TTL (createdAt + msgTtlMs <= now), AND
//       && request.time > timestamp.value(resource.data.createdAt.toMillis() + get(/databases/$(database)/documents/rooms/$(roomCode)).data.msgTtlMs)
//       // the requester is a current member of the room (not an outsider)
//       && exists(/databases/$(database)/documents/rooms/$(roomCode)/members/$(request.auth.uid));
//     // (combine with your existing sender/admin-based delete rule for
//     // manual "Delete Message" — this is strictly additive, not a replacement)
//   }
// Single source of truth for "is this message past the room's TTL?".
// Uses the server createdAt (what the Firestore rules enforce) and only falls
// back to the client `ts`. The old checks used data.ts alone, which is
// missing/zero on some docs, so expiry silently never fired for them.
function _isMsgExpired(data, ttlMs = _roomTtlMs) {
  if (!ttlMs || ttlMs <= 0 || !data) return false;
  const t = _createdMs(data) || data.ts || 0;
  return t > 0 && (Date.now() - t) >= ttlMs;
}

// Delete an already-expired message (all chunks if it is a chunked file) from
// Firestore and the local IDB cache. Never renders it.
const _purgeTimers = new Map();

function _isPurger() {
  const me = state.me?.id;
  // Reads _rawMembersSnap (the always-current full roster), not
  // _lastMembersSnap — that one now holds the full roster too (see
  // _applyPresence below, which renders offline members instead of
  // filtering them out before renderMembers ever sees them), so it can no
  // longer double as "the live members" for this election on its own. This
  // does its own per-member liveness check instead, via _isLiveMember,
  // preserving the original guarantee that only a genuinely live member can
  // become the purger.
  if (!me || !_rawMembersSnap) return true;
  const now = Date.now();
  let min = null;
  _rawMembersSnap.docs.forEach(d => {
    if (_isLiveMember(d.data(), d.id, me, now) && (min === null || d.id < min)) min = d.id;
  });
  return min === null || min === me;
}

function _cancelPurge(docId) {
  const t = _purgeTimers.get(docId);
  if (!t) return;
  clearTimeout(t);
  _purgeTimers.delete(docId);
}

function _clearPurgeTimers() {
  _purgeTimers.forEach(t => clearTimeout(t));
  _purgeTimers.clear();
}

function _dropCachedMsg(docId) {
  openIDB().then(db2 => new Promise(res => {
    const tx = db2.transaction('msgs', 'readwrite');
    tx.objectStore('msgs').delete(docId);
    tx.oncomplete = res; tx.onerror = res;
  })).catch(() => {});
}

function _purgeExpiredDoc(code, docId, data, onDeleted) {
  if (_isPurger()) { _purgeExpiredNow(code, docId, data, onDeleted); return; }
  _dropCachedMsg(docId);
  if (_purgeTimers.has(docId)) return;
  _purgeTimers.set(docId, setTimeout(() => {
    _purgeTimers.delete(docId);
    _purgeExpiredNow(code, docId, data, onDeleted);
  }, 20000 + Math.floor(Math.random() * 10000)));
}

function _purgeExpiredNow(code, docId, data, onDeleted) {
  try {
    const col = db.collection('rooms').doc(code).collection('messages');
    const gid = data && data.groupId;
    const p = gid
      ? col.where('groupId', '==', gid).get().then(snap => {
          if (snap.empty) return;
          const b = db.batch(); snap.forEach(d => b.delete(d.ref)); return b.commit();
        })
      : col.doc(docId).delete();
    p.then(() => { _log('debug', '[MIUT ttl] purged expired message:', docId); if (onDeleted) onDeleted(); })
     .catch(e => _log('warn', '[MIUT ttl] expired purge rejected (check Firestore rules):', docId, e));
  } catch (e) {}
  _dropCachedMsg(docId);
}

function _startExpirySweep() {
  if (_expiryTimer) clearInterval(_expiryTimer);
  _expiryTimer = setInterval(() => { _runBackground(_runExpirySweep); }, 5000); // check every 5s for accurate countdowns — deprioritized via scheduler.postTask so this DOM walk never jumps ahead of pending input/render work; chunk-group sweeping now lives entirely inside file-transfer.js's own timer, started once that module loads
}


// Pure helper, deliberately NOT imported from src/app/scheduling.js — same
// --bundle=false / zero-top-level-imports constraint as _runBacklogSweepLoop
// above (see that function's comment for the full story). This is a
// deliberate duplicate of runBackground in scheduling.js — that file stays
// around purely so tests/scheduling.test.js can unit test it in Node. If
// you change the logic here, mirror the change there too.
//
// Runs `fn` via the Scheduler API's 'background' priority when available,
// so periodic housekeeping (the TTL sweep below, the presence heartbeat)
// queues behind any pending user-blocking/user-visible task — typing,
// clicks, incoming-message render — instead of competing with it for the
// main thread. Falls back to a plain macrotask where unsupported.
function _runBackground(fn) {
  if (globalThis.scheduler?.postTask) {
    const result = globalThis.scheduler.postTask(fn, { priority: 'background' });
    if (result?.catch) result.catch(() => {});
    return result;
  }
  return setTimeout(fn, 0);
}

// ─── Expiry "dust" dissolve ────────────────────────────────────────────────
// Replaces the old plain opacity/scale shrink with a brief scatter of small
// fading particles drifting off the bubble — a deliberate "this chose to
// disappear" moment instead of looking like the message just glitched out,
// which fits the app's whole "digital ghosts" framing. Pure CSS transforms/
// opacity, no canvas and no per-frame JS, so it stays cheap even if several
// messages expire in the same 5s sweep tick. The particles live in their own
// `position:fixed` host appended to <body> — not inside the message wrapper
// — so they can keep drifting for their own ~1s after the wrapper itself has
// already faded out and been removed (see _runExpirySweep's expired branch,
// which runs this then shrinks/removes the real element on its own, faster
// timeline) without that removal having to wait for the dust to finish.
function _dustDissolve(w) {
  try {
    if (window.matchMedia?.('(prefers-reduced-motion: reduce)').matches) return;
    const rect = (w.querySelector('.msg-bubble') || w).getBoundingClientRect();
    if (rect.width < 1 || rect.height < 1) return; // nothing worth animating off-screen
    const host = document.createElement('div');
    host.className = 'msg-dust-host';
    host.style.cssText = `position:fixed;left:${rect.left}px;top:${rect.top}px;width:${rect.width}px;height:${rect.height}px;pointer-events:none;z-index:9999;`;
    // Density scales with bubble size (a one-line text bubble gets fewer
    // specks than a full-width image), clamped so a huge image doesn't spawn
    // an absurd number of nodes.
    const n = Math.min(26, Math.max(10, Math.round((rect.width * rect.height) / 900)));
    const frag = document.createDocumentFragment();
    for (let i = 0; i < n; i++) {
      const p = document.createElement('span');
      p.className = 'msg-dust-particle';
      const x = Math.random() * rect.width, y = Math.random() * rect.height;
      const dx = Math.round((Math.random() - 0.5) * 70);           // sideways drift
      const dy = Math.round(18 + Math.random() * 54);              // settles downward, like ash
      const dur = Math.round(500 + Math.random() * 380), delay = Math.round(Math.random() * 160);
      const size = (2 + Math.random() * 3).toFixed(1);
      p.style.cssText = `left:${x}px;top:${y}px;width:${size}px;height:${size}px;--dx:${dx}px;--dy:${dy}px;animation-duration:${dur}ms;animation-delay:${delay}ms;`;
      frag.appendChild(p);
    }
    host.appendChild(frag);
    document.body.appendChild(host);
    setTimeout(() => host.remove(), 1100);
  } catch {} // purely cosmetic — never let a rendering hiccup block the real expiry/delete
}

function _runExpirySweep() {
  if (!_roomTtlMs || !state.roomCode) return;
  const now = Date.now();
  // Nothing to paint while the tab is hidden — but still delete what expired.
  const visible = !document.hidden;
  // Includes .msg-system too — see renderMsg's system-message branch for why
  // (they used to have no data-ts at all and were invisible here).
  document.querySelectorAll('.msg-wrapper[data-ts], .msg-system[data-ts]').forEach(w => {
    if (w.dataset.expired === '1') return;            // already fading out / deleted
    const ts = parseInt(w.dataset.ts || '0', 10);
    if (!ts) return;
    const timeLeft = _roomTtlMs - (now - ts);

    if (timeLeft <= 0) {
      // ── Expired: dust-dissolve, then delete from Firestore + the IDB cache ─
      w.dataset.expired = '1';
      if (visible) _dustDissolve(w);
      w.style.transition = 'opacity .32s ease-out';
      w.style.opacity    = '0';
      setTimeout(() => w.remove(), 340);
      const docId = w.dataset.docId || '';
      // A chunked file's bubble only knows chunk 0's docId, but every chunk
      // shares the groupId and must go together (handled in _purgeExpiredDoc).
      // Delete rejections are logged there with the rules hint.
      if (docId && db) _purgeExpiredDoc(state.roomCode, docId, { groupId: w.dataset.groupId || '' }, () => _sanitizeRepliesTo(docId));
      return;
    }
    if (!visible) return;

    // ── Still alive: update the progress bar ────────────────────────────
    if (timeLeft < 10000) w.dataset.expiring = '1';
    else if (w.dataset.expiring) delete w.dataset.expiring;
    let fill = w._ttlFill;                              // cached: no querySelector per tick
    if (!fill || !fill.isConnected) {
      let bar = w.querySelector('.msg-ttl-bar');
      if (!bar) {
        bar = document.createElement('div'); bar.className = 'msg-ttl-bar';
        const f = document.createElement('div'); f.className = 'msg-ttl-fill';
        bar.appendChild(f);
        const inner = w.querySelector('.msg-inner');
        if (inner) inner.after(bar);
      }
      fill = w._ttlFill = bar.querySelector('.msg-ttl-fill');
      w.querySelector('.msg-ttl-timer')?.remove();      // old text timer, if present
    }
    if (fill) {
      const pct = Math.max(0, (timeLeft / _roomTtlMs) * 100);
      const w10 = Math.round(pct * 2) / 2;              // skip sub-0.5% style writes
      if (fill._p !== w10) {
        fill._p = w10;
        fill.style.width = pct + '%';
        fill.style.background = pct < 20 ? 'var(--danger)' : pct < 50 ? '#f7c430' : 'var(--teal)';
      }
    }
  });
}

// ─── Message TTL — full-history backlog sweep ──────────────────────────────
// _runExpirySweep (DOM-driven, every 5s) and the expiry checks inside
// fetchHistoryOnce/loadEarlierMessages only ever see messages that have
// actually been loaded into THIS client — which by default is just the
// newest _HISTORY_PAGE (100) messages, or however far someone has clicked
// "Load earlier". A message past its TTL that sits further back than that
// is invisible to every path above: never queried, so never deleted, no
// matter how long an active client sits in the room with the sweep
// ticking. For a busy/old room this leaves most of its expired backlog
// stuck forever. This sweep queries for expired messages directly,
// independent of what's paginated into the DOM, and runs once per room
// entry plus whenever the room's msgTtlMs changes (see startRoomListener).
const _BACKLOG_SWEEP_PAGE = 400;
let _backlogSweepInFlight = false;

// Pure loop, deliberately NOT imported from src/app/backlog-sweep.js: app.js
// is built with --bundle=false (see scripts/build.js's baseFlags) and has no
// other top-level imports anywhere in it — only the lazy/ chunks import FROM
// app.js, never the reverse. A static `import` added here would survive
// un-inlined into app.min.js and 404 in production (confirmed: that's
// exactly what broke the splash screen the first time this landed), since
// build.js has no step that emits backlog-sweep.js into dist/. This is a
// deliberate duplicate of runBacklogSweepLoop in backlog-sweep.js — that
// file stays around purely so test/backlog-sweep.test.js can unit test the
// loop in Node without loading all of app.js (which has browser-only
// top-level side effects, e.g. the navigator.sendBeacon error-reporting IIFE
// a few lines up, and would throw immediately outside a browser). If you
// change the looping/termination logic here, mirror the change there too.
async function _runBacklogSweepLoop(fetchPage, deletePage, pageSize, maxPages = 40) {
  let pages = 0;
  for (; pages < maxPages; pages++) {
    const items = await fetchPage();
    if (!items || !items.length) return { pages, exhausted: true };
    await deletePage(items);
    if (items.length < pageSize) return { pages: pages + 1, exhausted: true };
  }
  return { pages, exhausted: false };
}

async function _sweepExpiredBacklog(code, ttlMs) {
  if (!ttlMs || ttlMs <= 0 || !code || !db) return;
  if (!_isPurger()) return;
  if (_backlogSweepInFlight) return; // avoid overlapping sweeps (boot + listener firing close together)
  _backlogSweepInFlight = true;
  try {
    const cutoff = firebase.firestore.Timestamp.fromMillis(Date.now() - ttlMs);
    const col = db.collection('rooms').doc(code).collection('messages');

    const { pages, exhausted } = await _runBacklogSweepLoop(
      async () => {
        const snap = await col.where('createdAt', '<=', cutoff).limit(_BACKLOG_SWEEP_PAGE).get();
        return snap.docs;
      },
      async (docs) => {
        const batch = db.batch();
        docs.forEach(d => batch.delete(d.ref));
        await batch.commit();
        try {
          const idb = await openIDB();
          const tx  = idb.transaction('msgs', 'readwrite');
          const st  = tx.objectStore('msgs');
          docs.forEach(d => st.delete(d.id));
        } catch {}
      },
      _BACKLOG_SWEEP_PAGE
    );
    if (pages > 0) _log('debug', '[MIUT ttl] backlog sweep:', pages, 'page(s)', exhausted ? '(exhausted)' : '(hit safety cap — will resume next sweep)');
  } catch (e) {
    // Most likely cause: Firestore rules reject the delete (see the
    // messageExpired()-based rule in config/firestore.rules — this needs
    // to be the rule actually deployed to the project, not just present
    // in this repo).
    _log('warn', '[MIUT ttl] backlog sweep failed (check Firestore rules allow TTL-based deletion by any room member):', e);
  } finally {
    _backlogSweepInFlight = false;
  }
}

// ─── Message TTL helpers ──────────────────────────────────────────────────────
/** Format a TTL in ms to a human label */
function _fmtTtl(ms) {
  if (!ms) return 'Off';
  if (ms < 60000)       return Math.round(ms / 1000) + 's';
  if (ms < 3600000)     return Math.round(ms / 60000) + 'm';
  if (ms < 86400000)    return Math.round(ms / 3600000) + 'h';
  return Math.round(ms / 86400000) + 'd';
}

/** Admin sets room-level message TTL and writes to Firestore */
async function setRoomTtl(ms) {
  if (!_canManage() || !state.roomCode) return;
  try {
    await db.collection('rooms').doc(state.roomCode).update({ msgTtlMs: ms });
    _roomTtlMs = ms;
    const ttlEl = $('ttl-display');
    if (ttlEl) ttlEl.textContent = _fmtTtl(ms);
    toast(
      ms ? `Messages expire after ${_fmtTtl(ms)}` : 'Message expiry off',
      ms ? 'Old messages will fade from view automatically.' : 'Messages stay until the room closes.',
      ms ? 'clock' : '∞'
    );
  } catch (e) { errToast('Couldn\u2019t change the expiry', e); }
}
// ─────────────────────────────────────────────────────────────────────────────

// ─── Room expiry — how long the room persists after it becomes EMPTY (no
// one online), not general inactivity. Admin-configurable. Value scheme:
//   0   = Instant — deleted the moment the last person leaves
//   >0  = milliseconds to wait, once empty, before auto-deleting
//   -1  = Never — the room is never auto-deleted for being empty
// See startPresenceListener for where this is actually acted on.
let _roomExpiryMs = 300000; // 5 min default, matches the room's own baseline at creation

/** Format a room-expiry ms value to a human label. */
function _fmtRoomTtl(ms) {
  if (ms === -1) return 'Never';
  if (ms === 0)  return 'Instant';
  if (ms < 3600000)  return Math.round(ms / 60000) + ' min';
  if (ms < 86400000) return Math.round(ms / 3600000) + ' hour' + (ms === 3600000 ? '' : 's');
  return Math.round(ms / 86400000) + ' day' + (ms === 86400000 ? '' : 's');
}

/** Full sentence version for the settings sublabel — reads correctly for
 * every value instead of just substituting a word into a fixed template. */
function _fmtRoomExpirySentence(ms) {
  if (ms === -1) return 'Never auto-deletes — the room persists indefinitely';
  if (ms === 0)  return 'Auto-deletes instantly once everyone leaves';
  return `Auto-deletes ${_fmtRoomTtl(ms)} after everyone leaves`;
}

/**
 * Admin sets how long the room persists after everyone leaves. This only
 * saves the preference — it does NOT touch autoDeleteAt itself, since the
 * room is presumably occupied right now (the admin is in Settings using
 * it). The actual expiry countdown starts when the room is later detected
 * as empty; see startPresenceListener.
 */
async function setRoomExpiry(ms) {
  if (!_canManage() || !state.roomCode) return;
  try {
    await db.collection('rooms').doc(state.roomCode).update({ inactivityTtlMs: ms });
    _roomExpiryMs = ms;
    const rTtlEl = $('room-ttl-sublabel');
    if (rTtlEl) rTtlEl.textContent = _fmtRoomExpirySentence(ms);
    toast(
      ms === -1 ? 'Room expiry off' : `Room auto-deletes ${ms === 0 ? 'instantly' : _fmtRoomTtl(ms) + ' after'} everyone leaves`,
      ms === -1 ? 'This room will never auto-delete.' : 'Takes effect next time the room is empty.',
      ms === -1 ? '∞' : 'clock'
    );
  } catch (e) { errToast('Couldn\u2019t change the room expiry', e); }
}
// ─────────────────────────────────────────────────────────────────────────────

// Epoch rotation is authorized by the same /rooms/{roomCode} `allow update`
// rule in this repo's firestore.rules as every other room-doc write — it
// already keys off isRoomAdmin(roomCode) (current members-subcollection
// role) rather than a fixed creatorId, so a handed-off admin (see
// _handoffAdminRole) can still rotate the epoch after no longer being the
// original creator.
//   }
async function _autoRotateEpoch(reason) {
  if (!_canManage() || !state.roomCode || !db) return;
  try {
    const newEpoch = _roomEpoch + 1;
    await db.collection('rooms').doc(state.roomCode).update({ epoch: newEpoch });
    _roomEpoch = newEpoch;
    _msgsSinceEpoch = 0;
    await sendSys(`Key auto-rotated 🔑 (${reason}) — epoch ${newEpoch} active`, null, null, { silent: true, icon: 'key' });
  } catch (e) {
    // This used to fail completely silently. Auto-rotation on a member
    // leaving is the ONLY mechanism this app has for cutting off a departed
    // member's ability to decrypt future messages — there's no separate
    // kick/block feature. A silent failure here means that protection can
    // quietly stop working with zero indication, which is a real security
    // gap, not just a missed feature. Surface it instead:
    _log('warn', `[MIUT] Epoch auto-rotation failed (${reason}):`, e);
    // Likely cause: Firestore security rules restricting the epoch field
    // update to the room's original creatorId rather than "whoever
    // currently holds the admin role" — a handed-off admin would get
    // silently rejected. If you see this warning, check that your rules
    // allow epoch updates for any member whose role == 'admin', not just
    // request.auth.uid == resource.data.creatorId.
    errToast('Key wasn\u2019t rotated this time', e, { kind: 'rotate', hint: 'Your chat is still encrypted with the current key \u2014 an admin can rotate it from the room settings.' });
  }
}
// ─────────────────────────────────────────────────────────────────────────────

async function rotateKey() {
  if (!_canManage() || !state.roomCode) return;
  const ok = await showConfirm(
    'Rotate Encryption Key?',
    'Future messages will use a freshly derived key. Old messages remain readable with their original key. All members will be notified.',
    'ROTATE'
  );
  if (!ok) return;
  const newEpoch = _roomEpoch + 1;
  try {
    await db.collection('rooms').doc(state.roomCode).update({ epoch: newEpoch });
    _roomEpoch = newEpoch;
    await sendSys(`Encryption key rotated — epoch ${newEpoch} is now active`, null, null, { silent: true, icon: 'key' });
    toast('Key rotated', `Epoch ${newEpoch} now active`, 'key');
  } catch(e) { errToast('Couldn\u2019t rotate the key', e); }
}
// Invalidates every invite link generated so far for this room (see
// _inviteTagOf/joinFromInvite) without touching the encryption key or
// kicking anyone already in. Same permission tier as rotateKey() \u2014
// _canManage() (admin, or a manager when membersCanManage is on) \u2014 and the
// same Firestore-rules field allowlist (see isRoomManager's hasOnly()).
async function rotateInviteLink() {
  if (!_canManage() || !state.roomCode) return;
  const ok = await showConfirm(
    'Reset Invite Link?',
    'Anyone still holding an old invite link for this room will no longer be able to use it to join \u2014 they\u2019ll need a fresh one. People already in the room are not affected.',
    'RESET'
  );
  if (!ok) return;
  const newInviteEpoch = _roomInviteEpoch + 1;
  try {
    await db.collection('rooms').doc(state.roomCode).update({ inviteEpoch: newInviteEpoch });
    _roomInviteEpoch = newInviteEpoch;
    _inviteTagCache.clear();
    toast('Invite link reset', 'Old invite links for this room no longer work', 'link');
  } catch(e) { errToast('Couldn\u2019t reset the invite link', e); }
}
async function loadCachedMessages() {
  const code = state.roomCode;
  _historyOldestDoc  = null;
  _historyExhausted  = false;

  let cachedHigh = 0;
  // ── Phase 1: render from IDB instantly ──────────
  // IMPORTANT: renderMsg is async (it awaits MiutCryptoBridge.init() and
  // decryption). Calling it inside a non-async forEach fires all decryptions
  // simultaneously BEFORE the crypto bridge worker is ready, causing the
  // first batch to fail with [encrypted]. Use a sequential for...of loop
  // so the bridge initialises on the first message and all subsequent ones
  // share the already-initialised bridge.
  try {
    const cached = await loadCached(code);
    if (cached.length) {
      $('msg-skeleton')  && ($('msg-skeleton').style.display  = 'none');
      $('room-welcome')  && ($('room-welcome').style.display  = 'none');
      for (const row of cached) {
        _renderedIds.add(row.id);
        if (_isMsgExpired(row.data)) { _purgeExpiredDoc(code, row.id, row.data); continue; }
        await renderMsg(row.data, row.id);
      }
      cachedHigh = cached.reduce((m, r) => Math.max(m, r.ts || 0), 0);
      _lastCachedTs = Math.max(_lastCachedTs, cachedHigh);
      scrollBottom();
    }
  } catch (e) {}

  await fetchHistoryOnce(code, cachedHigh);

  // After fetch, skeleton always goes away; welcome shows only if truly empty
  $('msg-skeleton') && ($('msg-skeleton').style.display = 'none');
  if (!_renderedIds.size) {
    $('room-welcome') && ($('room-welcome').style.display = '');
  }
}
const _HISTORY_PAGE = 100;
let _historyOldestDoc = null;   // cursor for "load earlier" pagination
let _historyExhausted = false;  // true once we've fetched back to the beginning

async function fetchHistoryOnce(code, cachedHigh = 0) {
  try {
    let q = db.collection('rooms').doc(code)
              .collection('messages')
              .orderBy('createdAt', 'desc')   // newest first so limit(100) gets latest
              .limit(_HISTORY_PAGE);

    if (cachedHigh > 0) {
      q = db.collection('rooms').doc(code)
            .collection('messages')
            .orderBy('createdAt', 'asc')
            .where('createdAt', '>', firebase.firestore.Timestamp.fromMillis(cachedHigh));
    }

    const snap = await q.get();
    if (snap.empty) { _historyExhausted = true; _healChunksSoon(); return; }

    // Re-sort ascending for rendering (query returned desc for new users)
    const docs = cachedHigh > 0 ? snap.docs : [...snap.docs].reverse();

    // Track oldest doc for "load earlier" pagination cursor
    if (!cachedHigh && docs.length > 0) {
      _historyOldestDoc = docs[0];
      _historyExhausted = docs.length < _HISTORY_PAGE;
    }

    let hasNew = false;
    for (const doc of docs) {
      // Chunk-type docs (intermediate pieces of a multi-chunk file) must ALWAYS
      // be passed to assembleChunk even if their docId is in _renderedIds — the
      // id was added optimistically but the actual chunk data was never assembled.
      // Only skip for non-chunk types to avoid duplicate text/system bubbles.
      const data = doc.data();
      if (_renderedIds.has(doc.id) && data.type !== 'chunk') continue;
      // Message TTL (per-message auto-vanish) can lapse while nobody's in
      // the room to run the periodic sweep (_runExpirySweep only acts on
      // messages already rendered in a live DOM). Without this check, an
      // already-expired message would render anyway on next load — visible
      // for a few seconds until the sweep caught up, or indefinitely if its
      // sweep-triggered delete() ever silently failed (e.g. a Firestore
      // rule rejecting it). Catch it here too: skip rendering AND delete it
      // right away, so history load itself is a second, independent
      // enforcement point, not just the interval sweep.
      if (_isMsgExpired(data)) {
        _renderedIds.add(doc.id); // prevent any other path from rendering it either
        _purgeExpiredDoc(code, doc.id, data);
        continue;
      }
      _renderedIds.add(doc.id);
      $('msg-skeleton') && ($('msg-skeleton').style.display = 'none'); $('room-welcome')?.style && ($('room-welcome').style.display = 'none');
      // Awaited deliberately — renderMsg is async (it awaits decryption
      // before appending to the DOM). Firing these off unawaited inside a
      // loop let each message's decrypt finish in a different order than it
      // was sent, scrambling history order for anyone loading a room fresh.
      await renderMsg(data, doc.id);
      hasNew = true;
      // Defer IDB write to idle time — doesn't block rendering
      (window.requestIdleCallback || setTimeout)(() => cacheMsg(doc.id, code, data).catch(() => {}));
      const docTs = _createdMs(data);
      if (docTs > _lastCachedTs) _lastCachedTs = docTs;
    }

    _healChunksSoon();
    if (hasNew) { scrollBottom(); setTimeout(_markVisibleAsRead, 300); }

    // Show "load earlier" button if there are more messages
    if (!cachedHigh) _updateLoadEarlierBtn();

  } catch (e) {
  }
}

function _healChunksSoon() {
  if (_loadFileTransfer.peek()) _loadFileTransfer.peek().healChunkGroupsNow().catch(() => {});
}

// "Load earlier messages" — fetches the page before the current oldest message
async function loadEarlierMessages() {
  if (_historyExhausted || !_historyOldestDoc || !state.roomCode) return;
  const btn = $('load-earlier-btn');
  if (btn) { btn.disabled = true; btn.textContent = 'Loading…'; }

  try {
    const snap = await db.collection('rooms').doc(state.roomCode)
      .collection('messages')
      .orderBy('createdAt', 'desc')
      .startAfter(_historyOldestDoc)
      .limit(_HISTORY_PAGE)
      .get();

    if (snap.empty) { _historyExhausted = true; _updateLoadEarlierBtn(); return; }

    const docs = [...snap.docs].reverse(); // render in chronological order
    _historyOldestDoc = snap.docs[snap.docs.length - 1]; // new oldest cursor
    _historyExhausted = snap.docs.length < _HISTORY_PAGE;

    const area = $('messages-area');
    const prevScrollHeight = area?.scrollHeight ?? 0;
    // Fixed reference to the current oldest rendered message — every message
    // in this older batch gets inserted right before it, in ascending order,
    // so the batch lands correctly above without needing to re-look-up a
    // moving "first child" target on each iteration.
    const boundaryEl = area?.querySelector('.msg-wrapper, .msg-system') || null;

    for (const doc of docs) {
      if (_renderedIds.has(doc.id)) continue;
      const data = doc.data();
      _renderedIds.add(doc.id);
      if (_isMsgExpired(data)) { _purgeExpiredDoc(state.roomCode, doc.id, data); continue; }
      await renderMsg(data, doc.id, boundaryEl); // sequential — see fetchHistoryOnce note
      cacheMsg(doc.id, state.roomCode, data).catch(() => {});
    }

    // Preserve scroll position after prepending
    if (area) area.scrollTop += (area.scrollHeight - prevScrollHeight);

  } catch (e) {
  } finally {
    _updateLoadEarlierBtn();
  }
}

function _updateLoadEarlierBtn() {
  let btn = $('load-earlier-btn');
  if (_historyExhausted) {
    btn?.remove(); return;
  }
  if (!btn) {
    btn = document.createElement('button');
    btn.id = 'load-earlier-btn';
    btn.className = 'load-earlier-btn';
    btn.addEventListener('click', loadEarlierMessages);
    $('messages-area')?.prepend(btn);
  }
  btn.disabled = false;
  btn.textContent = '↑ Load earlier messages';
}

/* PRESENCE-BEGIN */
// A member's raw `online` flag can get stuck `true` after a real tab/browser
// close: beforeunload's write is a plain async Firestore call with no delivery
// guarantee on page teardown. Presence is therefore a claim that needs a recent
// heartbeat (`lastSeen`) to back it up, and every surface that shows or counts
// who is online goes through the helpers in this block.
function _hbMillis(v) {
  if (!v) return 0;
  if (typeof v.toMillis === 'function') return v.toMillis();
  return typeof v === 'number' ? v : 0;
}

// Friendly relative time for a member's last-seen / a reader's read-time —
// "3 minutes ago", "2 hours ago", "5 days ago", then a full date beyond a
// week (a bare day-count stops being useful at that point).
function _fmtLastSeen(ms) {
  if (!ms) return null;
  const diff = Date.now() - ms;
  if (diff < 0) return 'just now'; // clock skew guard
  const m = Math.floor(diff / 60000);
  if (m < 1)  return 'just now';
  if (m < 60) return `${m} minute${m === 1 ? '' : 's'} ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h} hour${h === 1 ? '' : 's'} ago`;
  const d = Math.floor(h / 24);
  if (d < 7)  return `${d} day${d === 1 ? '' : 's'} ago`;
  return new Date(ms).toLocaleDateString(undefined, { month: 'short', day: 'numeric', year: 'numeric' });
}

function _isLiveMember(m, uid, myId, now) {
  if (!m || m.online !== true) return false;
  if (uid === myId) return true;
  return _hbMillis(m.lastSeen) > now - CONFIG.PRESENCE_STALE_MS;
}

function _liveDocs(snap, myId, now) {
  return snap.docs.filter(d => _isLiveMember(d.data(), d.id, myId, now));
}

function _liveSnap(snap, live) {
  return {
    docs: live,
    size: live.length,
    empty: live.length === 0,
    metadata: snap.metadata,
    forEach: fn => live.forEach(fn),
    docChanges: () => snap.docChanges(),
  };
}
/* PRESENCE-END */

function _isTrulyOnline(uid, m) {
  return _isLiveMember(m, uid, state.me?.id, Date.now());
}

async function _liveOthersCount(code, myId) {
  try {
    const snap = await Promise.race([
      db.collection('rooms').doc(code).collection('members').where('online', '==', true).get(),
      new Promise((_, reject) => setTimeout(() => reject(new Error('presence read timeout')), 2500)),
    ]);
    return _liveDocs(snap, myId, Date.now()).filter(d => d.id !== myId).length;
  } catch {
    return null;
  }
}

function _stopPresenceTimer() {
  if (_presenceTimer) { clearInterval(_presenceTimer); _presenceTimer = null; }
}

function _startPresenceTimer(code) {
  _stopPresenceTimer();
  _presenceTimer = setInterval(() => {
    if (document.hidden || state.roomCode !== code || !_rawMembersSnap) return;
    _applyPresence(code, _rawMembersSnap, true).catch(() => {});
  }, PRESENCE_REFRESH_MS);
}

async function _applyPresence(code, snap, fromTimer) {
  if (state.roomCode !== code) return;
  _rawMembersSnap = snap;
  const _liveNow = _liveDocs(snap, state.me?.id, Date.now());
  const _realOnlineCount = _liveNow.length;
  const changed = _onlineCount !== _realOnlineCount;
  _onlineCount = _realOnlineCount;

  if (!fromTimer) {
    if (_canManage()) {
      snap.docChanges().forEach(ch => {
        if (ch.type === 'added') {
          const d = ch.doc.data();
          if (!d.approved && ch.doc.id !== state.me?.id) {
            playSound('receive');
            toast(`${d.name || 'Someone'} wants to join`, 'Open the sidebar to approve them', 'user');
          }
        }
      });
    }

    snap.docChanges().forEach(ch => {
      if (ch.type !== 'removed') return;
      const d = ch.doc.data();
      _log('debug', '[MIUT epoch] member went offline:', ch.doc.id, {
        approved: d.approved, isMine: ch.doc.id === state.me?.id,
        _presenceSettled, _isAdmin, blocked: d.blocked,
      });
      if (!_presenceSettled) {
        _log('debug', '[MIUT epoch] skip rotate: _presenceSettled is false (first snapshot after (re)subscribing)');
      } else if (!_isAdmin) {
        _log('debug', '[MIUT epoch] skip rotate: this client is not currently admin');
      } else if (ch.doc.id === state.me?.id) {
        _log('debug', '[MIUT epoch] skip rotate: this is my own doc going offline, not someone else leaving');
      } else if (!d.approved) {
        _log('debug', '[MIUT epoch] skip rotate: departing member was not approved');
      } else {
        _log('debug', '[MIUT epoch] rotating now, all conditions met');
        _autoRotateEpoch('member left').catch(() => {});
      }
    });
  } else if (!changed) {
    return;
  }

  updateOnlineUI();
  // Render the FULL roster (offline members included), not just the live
  // subset — _isLiveMember/_rawMembersSnap (see _isPurger) are what still
  // need the live-only view, for counting and for purger election.
  _lastMembersSnap = snap;
  renderMembers(snap);

  if (fromTimer) return;

  // Wipe empty room when last member leaves.
  // _presenceSettled guards against the very first snapshot firing before the
  // current user's online:true has propagated: without it, session restore sees
  // count=0 and wipes a perfectly healthy room. Only members with a fresh
  // heartbeat count, so a stuck online flag never keeps a dead room alive.
  if (_presenceSettled && _realOnlineCount === 0 && state.me) {
    await _handleRoomBecameEmpty(code);
  } else if (_realOnlineCount > 0 && _roomWasEmpty) {
    // Someone (re)joined before the empty-room countdown fired: rescue the room
    // by clearing the pending schedule, otherwise it could be deleted out from
    // under whoever just came back. Explicit null rather than FieldValue.delete()
    // keeps the field present for schema consistency; Firestore's `<=` range
    // queries (like the cleanup cron's) never match null.
    _roomWasEmpty = false;
    db.collection('rooms').doc(code).update({
      emptyAt: null,
      autoDeleteAt: null,
    }).catch(() => {});
  }
  _presenceSettled = true;
}

function startPresenceListener() {
  const code = state.roomCode;
  // Matches the equivalent teardown in stopListeners: a stale unsubscribe can
  // throw after a connection drop invalidates it, and without this try/catch
  // that throw aborted startPresenceListener() before the new listener was
  // attached, leaving presence silently dead for the rest of the session.
  if (_unsubMembers) { try { _unsubMembers(); } catch {} }

  _unsubMembers = db.collection('rooms').doc(code)
    .collection('members').where('online', '==', true)
    .onSnapshot(snap => _applyPresence(code, snap, false), _healListener('presence', () => startPresenceListener(), { quiet: true }));
  _startPresenceTimer(code);
}

/**
 * Decides what happens when a room is detected as empty (no one online),
 * per the admin's Room Expiry setting. Called from two places:
 *
 *   1. startPresenceListener, above — reactive: some OTHER still-connected
 *      client notices everyone else went offline.
 *   2. handleLogout, directly — proactive, and this is the one that
 *      actually matters most: if you're the LAST person leaving, your own
 *      client tearing down its listeners (as part of closing instantly —
 *      see handleLogout) means nobody's presence listener is left running
 *      to ever notice the room emptied. Relying solely on (1) meant the
 *      single most common case — the last person leaving normally — never
 *      triggered any expiry at all, which is exactly why "Instant" and
 *      every other Room Expiry setting appeared to silently not work.
 *      Calling this directly from the leaving client, before it tears down,
 *      closes that gap.
 */
async function _wipeOrScheduleEmptyRoom(code, roomRef, autoDeleteAt, immediate) {
  let applied = false;
  try {
    await db.runTransaction(async tx => {
      const txSnap = await tx.get(roomRef);
      if (!txSnap.exists) return;
      if (txSnap.data()?.emptyAt) return; // another tab already won
      tx.update(roomRef, { emptyAt: ts_now(), autoDeleteAt });
      applied = true;
    });
  } catch (_txErr) {
    // Transaction denied (common for a non-admin member) — fall back to a
    // plain update. Any approved member is allowed to set these two fields.
    try {
      const freshSnap = await roomRef.get();
      if (freshSnap.exists && !freshSnap.data()?.emptyAt) {
        await roomRef.update({ emptyAt: ts_now(), autoDeleteAt });
        applied = true;
      }
    } catch (_e2) { /* fail open — the server-side sweep still catches this room eventually via autoDeleteAt */ }
  }
  if (!applied) return;
  if (immediate) {
    // Best-effort right now — roomAutoExpired() in the Firestore rules
    // means this succeeds for any signed-in client, admin or not, once
    // autoDeleteAt has actually passed (it has, we just set it to "now").
    await wipeRoom(code, db);
    await clearCacheForRoom(code);
  }
  // Unconditional backstop, win or lose above: a dropped connection between
  // the subcollection deletes and the room-doc delete, or between this call
  // and clearCacheForRoom, should never leave the room un-wiped forever.
  // The server re-verifies everything itself and deleting an already-deleted
  // doc is a no-op, so nudging it here even after a clean local wipe costs
  // nothing and closes any gap the client alone can't guarantee.
  _requestServerExpire(code, 'empty');
}

async function _handleRoomBecameEmpty(code) {
  if (!code || !db) return;
  try {
    const allApproved = await db.collection('rooms').doc(code)
      .collection('members').where('approved', '==', true).get();
    const roomRef = db.collection('rooms').doc(code);
    const nowTs = firebase.firestore.Timestamp.fromMillis(Date.now());
    if (allApproved.empty) {
      // Room was abandoned before anyone was ever properly approved —
      // wipe immediately regardless of the Room Expiry setting.
      await _wipeOrScheduleEmptyRoom(code, roomRef, nowTs, true);
    } else if (!_roomWasEmpty) {
      // There ARE approved members — they've just all gone offline right
      // now. This is the "room emptied out" moment the configured Room
      // Expiry setting counts from (see setRoomExpiry / _roomExpiryMs):
      //   -1 (Never)   → leave the room alone entirely
      //    0 (Instant) → wipe it right now, same as the fully-abandoned case
      //   >0            → schedule autoDeleteAt for that many ms from now;
      //                    the existing cleanup cron (functions/api/cleanup.js)
      //                    and the entry-time check both pick it up once
      //                    that time passes, via the exact same field.
      _roomWasEmpty = true;
      if (_roomExpiryMs === -1) {
        // never — nothing to schedule
      } else if (_roomExpiryMs === 0) {
        await _wipeOrScheduleEmptyRoom(code, roomRef, nowTs, true);
      } else {
        const newAutoDeleteAt = firebase.firestore.Timestamp.fromMillis(Date.now() + _roomExpiryMs);
        await _wipeOrScheduleEmptyRoom(code, roomRef, newAutoDeleteAt, false);
      }
    }
  } catch { /* silently skip on error */ }
}

function updateOnlineUI() {
  const oc = $('online-count');
  const ms = $('member-status-text');
  const sh = $('solo-hint');
  if (_onlineCount <= 1) {
    if (oc) oc.textContent = '';
    if (ms) ms.textContent = 'Only you are online';
    if (sh) sh.style.display = 'flex';
  } else {
    if (oc) oc.textContent = _onlineCount;
    if (ms) ms.textContent = `${_onlineCount} members online`;
    if (sh) sh.style.display = 'none';
  }
  // Update header status with live count
  const statusEl = document.querySelector('.chat-status');
  if (statusEl) {
    if (_onlineCount > 1) {
      statusEl.innerHTML = '<span style="display:inline-flex;align-items:center;gap:5px">' +
        '<span style="width:6px;height:6px;border-radius:50%;background:var(--online);display:inline-block;box-shadow:0 0 5px var(--online)"></span>' +
        _onlineCount + ' online</span>';
    } else {
      statusEl.innerHTML = '<span style="display:inline-flex;align-items:center;gap:5px">' +
        '<span style="width:6px;height:6px;border-radius:50%;background:var(--teal);display:inline-block"></span>' +
        'Encrypted · E2E</span>';
    }
  }
}

export function startChatListeners() {
  const code = state.roomCode;
  _runBackground(() => {
    if (state.roomCode !== code) return;
    _syncHiddenDocs();
    _inviteTagOf(code).catch(() => {});
  });

  // Messages — only NEW since history fetch set _lastCachedTs
  if (_unsubMsgs) _unsubMsgs();
  let q = db.collection('rooms').doc(code).collection('messages').orderBy('createdAt', 'asc');
  // Always filter by _lastCachedTs — fetchHistoryOnce ensures this is accurate.
  // Fall back to "last 5 minutes" if somehow still 0 to avoid a full re-read.
  const since = _lastCachedTs > 0 ? _lastCachedTs : (Date.now() - 5 * 60 * 1000);
  q = q.where('createdAt', '>', firebase.firestore.Timestamp.fromMillis(since));

  _unsubMsgs = q.onSnapshot(snap => {
    // Processed as a sequential async IIFE (not .forEach(async ...)) so a
    // batch of several messages arriving in one snapshot — e.g. catching up
    // after being briefly offline — renders in the order they were sent
    // instead of whichever order each one's decrypt happens to finish in.
    (async () => {
      // Snapshot scroll position BEFORE any new messages are appended below.
      // Incoming messages should only auto-scroll the view when the user is
      // already parked at (or very near) the bottom — i.e. actively reading
      // live chat. If they've scrolled up to read history, new messages must
      // NOT yank them back down; they get the FAB (with an unread badge)
      // instead and only jump to the bottom when they tap it.
      const _msgsArea = $('messages-area');
      const _wasNearBottom = _msgsArea
        ? (_msgsArea.scrollHeight - _msgsArea.scrollTop - _msgsArea.clientHeight) < 120
        : true;
      let hasNew = false;
      for (const ch of snap.docChanges()) {
        if (ch.type === 'removed') { _cancelPurge(ch.doc.id); continue; }
        if (ch.type === 'modified') { patchMsg(ch.doc.id, ch.doc.data()); continue; }
        if (ch.type !== 'added') continue;
        const id = ch.doc.id, data = ch.doc.data();
        // Own messages sent via sendMessage() are already rendered optimistically
        // and reconciled into _renderedIds before this snapshot fires (see
        // _reconcileSentMessage) — skip re-rendering them, but still cache and
        // advance _lastCachedTs so history/offline state stays correct.
        let alreadyRendered = _renderedIds.has(id);
        // Race guard: this snapshot can in rare cases arrive before the add()
        // promise above resolves. If so, reconcile against the still-pending
        // optimistic bubble instead of rendering a duplicate.
        if (!alreadyRendered && data.senderId === state.me?.id && data.ts && _pendingByTs.has(data.ts)) {
          const _localId = _pendingByTs.get(data.ts);
          _pendingByTs.delete(data.ts);
          _pendingMsgPayloads.delete(_localId);
          _reconcileSentMessage(_localId, id, data);
          alreadyRendered = true;
        }
        if (!alreadyRendered) {
          // Canary check — detect replay/injection (async, non-blocking)
          _registerCanary(id, data.enc || data.encData || '').catch(() => {});
          _renderedIds.add(id);
          if (_isMsgExpired(data)) { _purgeExpiredDoc(code, id, data); continue; }
          // PART 8: replay protection — reject stale or duplicate messages
          const _msgTs = data.ts || 0;
          if (_msgTs && typeof validateMessageTimestamp === 'function' && !validateMessageTimestamp(_msgTs)) {
            // stale message outside replay window — skip render
          } else {
            if (typeof trackNonce === 'function' && !trackNonce(id)) {
              // exact duplicate nonce — skip render
            } else {
              $('msg-skeleton') && ($('msg-skeleton').style.display = 'none'); $('room-welcome')?.style && ($('room-welcome').style.display = 'none');
              // PART 5: afterReceive hook
              let _rcvPayload = { id, data };
              if (typeof runHooks === 'function') _rcvPayload = await runHooks('afterReceive', _rcvPayload);
              await renderMsg(_rcvPayload.data || data, _rcvPayload.id || id, undefined, { live: true });
            } // end trackNonce
          } // end validateMessageTimestamp
          hasNew = true;
        }
        const docTs = _createdMs(data);
        if (docTs > _lastCachedTs) _lastCachedTs = docTs;
        cacheMsg(id, code, data).catch(() => {});
        // Message-count-based epoch rotation (admin only). This counts
        // every genuine new message in the room — not just ones this
        // client itself sent, which was the previous behavior. That meant
        // an admin who wasn't the most active chatter could go long past
        // the intended 25-message threshold without ever rotating, since
        // the counter only advanced on the admin's own successful sends.
        // Skips system messages and file chunks (a single image/video
        // would otherwise inflate the count by however many pieces it was
        // split into).
        if (_isAdmin && data.type !== 'system' && data.type !== 'chunk') {
          _msgsSinceEpoch++;
          if (_msgsSinceEpoch >= _AUTO_EPOCH_MSG_COUNT) {
            _autoRotateEpoch('message limit').catch(() => {});
          }
        }
        if (!alreadyRendered && data.type === 'text' && data.senderId !== state.me?.id) {
          playSound('receive');
          // Queue read receipt for incoming text messages
          if (!document.hidden) _queueReadAck(id);
          // Count as unread whenever the message isn't actually in view —
          // either the tab is hidden, or it's visible but scrolled away
          // from the bottom. Drives both the tab-title counter (hidden
          // case) and the red badge on the scroll-to-bottom FAB (either
          // case), so scrolling up in an open tab still shows you missed
          // something, not just switching away entirely.
          if (!_wasNearBottom || document.hidden) _setUnreadCount(_unreadCount + 1);
          if (!_wasNearBottom) showScrollFab();
        }
      }
      if (hasNew) {
        // Stick to the bottom only if the user was already there; otherwise
        // leave their scroll position alone — showScrollFab() above already
        // surfaced the FAB so they can jump down when they choose to.
        if (_wasNearBottom) scrollBottom();
        setTimeout(_markVisibleAsRead, 300);
      }
    })();
  }, _healListener('messages', () => { stopChatListeners(); startChatListeners(); }));
  // Typing
  if (_unsubTyping) _unsubTyping();
  _unsubTyping = db.collection('rooms').doc(code).collection('typing')
    .onSnapshot(snap => {
      const now = Date.now(), typers = [];
      snap.forEach(doc => {
        if (doc.id === state.me?.id) return;
        const d = doc.data();
        if (now - (d.ts || 0) < CONFIG.TYPING_EXPIRE_MS) typers.push(d.name || 'Someone');
      });
      showTypingUI(typers);
    }, _healListener('typing', () => { stopChatListeners(); startChatListeners(); }, { quiet: true }));

  updateOnlineUI();

  // If notification permission was already granted in an earlier session
  // (browser-level, not tied to any one room), (re)attach that push
  // subscription to THIS room's own member doc so /api/notify can find it.
  // No-ops instantly if permission was never granted — see sw-bridge.js.
  window.syncPushSubscriptionForRoom?.().catch(() => {});
}

export function stopChatListeners() {
  if (_unsubMsgs)    { try { _unsubMsgs();    } catch {} _unsubMsgs    = null; }
  if (_unsubTyping)  { try { _unsubTyping();  } catch {} _unsubTyping  = null; }
  clearMyTyping();
  showTypingUI([]);
}

function stopListeners() {
  _roomPushUids = null;
  _roomAutoDeleteSet = false;
  _ackedIds = new Set();
  _clearPurgeTimers();
  stopChatListeners();
  if (_unsubMembers) { try { _unsubMembers(); } catch {} _unsubMembers = null; }
  if (_unsubRoom)    { try { _unsubRoom();    } catch {} _unsubRoom    = null; }
  _stopPresenceTimer();
  _rawMembersSnap = null;
}

function showTypingUI(typers) {
  const el = $('typing-indicator'), txt = $('typing-text');
  if (!el) return;
  if (!typers.length) {
    el.classList.remove('visible');
    setTimeout(() => { if (!el.classList.contains('visible')) el.style.display = 'none'; }, 300);
    return;
  }
  txt && (txt.textContent =
    typers.length === 1   ? `${typers[0]} is typing…` :
    typers.length === 2   ? `${typers[0]} and ${typers[1]} are typing…` :
                            `${typers.length} people are typing…`);
  el.style.display = 'flex';
  requestAnimationFrame(() => el.classList.add('visible'));
}

function renderMembers(snap) {
  _memberNames = [];
  const list = $('members-list'); if (!list) return;
  list.innerHTML = '';

  const approved = [], pending = [];

  snap.forEach(doc => {
    const m = doc.data();
    if (m.pubKey) _pubKeyCache.set(doc.id, m.pubKey);

    // D7: Live-update own role if promoted while in the room
    if (doc.id === state.me?.id && m.role === 'admin' && !_isAdmin) {
      _isAdmin = true; state.me.role = 'admin'; saveSession();
      updateAdminBadge();
      toast('You are now an admin ◆', 'You can approve new members.', 'star');
    }

    if (m.approved) approved.push({ uid: doc.id, ...m });
    else            pending.push({ uid: doc.id, ...m });
  });

  // ── Approved members ───────────────────────────
  const onlineCount = approved.filter(m => _isTrulyOnline(m.uid, m)).length;
  const oc = $('online-count'), ms = $('member-status-text');
  if (oc) oc.textContent = onlineCount <= 1 ? '' : onlineCount;
  if (ms) ms.textContent = onlineCount <= 1 ? 'Only you are online' : `${onlineCount} members online`;

  approved.forEach(m => {
    const isMe = m.uid === state.me?.id;
    if (!isMe) _memberNames.push(m.name);
    const online = _isTrulyOnline(m.uid, m);

    const div = document.createElement('div');
    div.className = 'member-item';
    div.innerHTML = `
      <div class="avatar-wrap">
        <div class="avatar" style="background:${esc(m.color||avatarColor(m.name))}">${esc(initials(m.name))}</div>
        <div class="status-dot ${online ? 'online' : 'offline'}"></div>
      </div>
      <div class="member-info">
        <div class="member-name">
          ${m.role === 'admin' ? '<span class="admin-crown" title="Admin">◆</span> ' : ''}${esc(m.name)}${isMe ? '<span class="me-tag"> (you)</span>' : ''}
        </div>
        <div class="member-activity">${online ? '● Online' : 'Offline'}</div>
      </div>
      ${_canManage() && !isMe && m.role !== 'admin' ? `
        ${_isAdmin ? `<button class="member-promote-btn" title="Promote to Admin"
                data-uid="${esc(m.uid)}" data-name="${esc(m.name)}">
          <svg viewBox="0 0 20 20" fill="none" width="11" height="11">
            <path d="M10 3l1.8 5.5H17l-4.7 3.4 1.8 5.5L10 14l-4.1 3.4 1.8-5.5L3 8.5h5.2z"
                  stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/>
          </svg>
        </button>` : ''}
        <button class="member-block-btn" title="Block"
                data-uid="${esc(m.uid)}" data-name="${esc(m.name)}">
          <svg viewBox="0 0 20 20" fill="none" width="11" height="11">
            <circle cx="10" cy="10" r="7.5" stroke="currentColor" stroke-width="1.4"/>
            <path d="M5 5l10 10" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>
          </svg>
        </button>` : ''}`;

    div.querySelector('.member-promote-btn')?.addEventListener('click', e => {
      e.stopPropagation();
      const b = e.currentTarget;
      promoteToAdmin(b.dataset.uid, b.dataset.name);
    });
    div.querySelector('.member-block-btn')?.addEventListener('click', e => {
      e.stopPropagation();
      const b = e.currentTarget;
      blockMember(b.dataset.uid, b.dataset.name).catch(() => {});
    });
    // Tap the avatar/name to open the full detail panel (role, approval
    // status, key fingerprint, and — for admins — promote/demote/block).
    div.querySelector('.avatar-wrap')?.addEventListener('click', () => openMemberDetail(m.uid, m));
    div.querySelector('.member-info')?.addEventListener('click', () => openMemberDetail(m.uid, m));
    list.appendChild(div);
  });

  // ── Pending section (admins only) ──────────────
  if (_canManage() && pending.length > 0) {
    const sep = document.createElement('div');
    sep.className = 'section-label pending-section-label';
    sep.innerHTML = `PENDING <span class="count-badge pending-badge">${pending.length}</span>`;
    list.appendChild(sep);

    pending.forEach(m => {
      const div = document.createElement('div');
      div.className = 'member-item pending-item';
      div.innerHTML = `
        <div class="avatar-wrap">
          <div class="avatar" style="background:${esc(m.color||avatarColor(m.name))}">${esc(initials(m.name))}</div>
          <div class="status-dot" style="background:var(--texting);box-shadow:0 0 5px var(--texting)"></div>
        </div>
        <div class="member-info">
          <div class="member-name">${esc(m.name)}</div>
          <div class="member-activity" style="color:var(--texting)">● Waiting</div>
        </div>
        <div class="pending-actions">
          <button class="pending-approve-btn" title="Approve"
                  data-uid="${esc(m.uid)}" data-name="${esc(m.name)}">
            <svg viewBox="0 0 20 20" fill="none" width="13" height="13">
              <path d="M4 10l4 4 8-8" stroke="currentColor" stroke-width="2"
                    stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </button>
          <button class="pending-decline-btn" title="Decline"
                  data-uid="${esc(m.uid)}" data-name="${esc(m.name)}">
            <svg viewBox="0 0 20 20" fill="none" width="13" height="13">
              <path d="M15 5L5 15M5 5l10 10" stroke="currentColor" stroke-width="2"
                    stroke-linecap="round"/>
            </svg>
          </button>
        </div>`;

      div.querySelector('.pending-approve-btn')?.addEventListener('click', e => {
        e.stopPropagation();
        const b = e.currentTarget;
        approveUser(b.dataset.uid, b.dataset.name).catch(()=>{});
      });
      div.querySelector('.pending-decline-btn')?.addEventListener('click', e => {
        e.stopPropagation();
        const b = e.currentTarget;
        declineUser(b.dataset.uid, b.dataset.name).catch(()=>{});
      });
      div.querySelector('.avatar-wrap')?.addEventListener('click', () => openMemberDetail(m.uid, m));
      div.querySelector('.member-info')?.addEventListener('click', () => openMemberDetail(m.uid, m));
      list.appendChild(div);
    });

    // Badge on hamburger so mobile admins notice pending users
    $('hamburger-btn')?.classList.add('has-pending');
  } else {
    $('hamburger-btn')?.classList.remove('has-pending');
  }
}
// ── Screenshot / Screen recording protection ────────────────────────────────
// Three-finger tap → immediate blur. visibilitychange also triggers blur.
// On Android, FLAG_SECURE can't be set from a web page, but we can:
//  1. Detect 3-finger taps and blur instantly
//  2. Listen for visibilitychange (screen capture shows hidden tab)
//  3. Blur on window blur (app switcher, notification shade, etc.)
//  4. CSS: user-select:none already set globally

let _screenshotBlurEl   = null;
let _screenshotBlurTimer = null;
const BLUR_DURATION_MS  = 4000; // how long blur stays after gesture

function _initScreenshotProtection() {
  // ── Inject blur overlay ──────────────────────────────────────────
  if (!document.getElementById('__ss_blur')) {
    const el = document.createElement('div');
    el.id = '__ss_blur';
    el.setAttribute('aria-hidden','true');
    document.body.appendChild(el);
    _screenshotBlurEl = el;
  }

  // ── 3-finger tap detection ────────────────────────────────────────
  // Count simultaneous touches; ≥3 = screenshot gesture on most Android/iOS
  let _maxTouches = 0;
  document.addEventListener('touchstart', e => {
    _maxTouches = Math.max(_maxTouches, e.touches.length);
  }, { passive: true, capture: true });
  document.addEventListener('touchend', e => {
    if (_maxTouches >= 3) {
      _triggerScreenBlur('gesture');
    }
    if (e.touches.length === 0) _maxTouches = 0;
  }, { passive: true, capture: true });

  // ── visibilitychange — screen may be being recorded / captured ───
  document.addEventListener('visibilitychange', () => {
    if (document.visibilityState === 'hidden') {
      _triggerScreenBlur('hidden');
    } else {
      // Brief delay — if user just switched app and back, unblur quickly
      setTimeout(() => _unblurScreen(), 800);
    }
  });

  // ── window blur (notification bar, app switcher) ─────────────────
  window.addEventListener('blur', () => _triggerScreenBlur('blur'));
  window.addEventListener('focus', () => setTimeout(_unblurScreen, 600));

  // ── Media capture detection (Chrome only) ────────────────────────
  // MediaDevices.getDisplayMedia doesn't fire without user gesture,
  // but we can detect it starting via the 'capture' media type.
  if (navigator.mediaDevices && navigator.mediaDevices.addEventListener) {
    try {
      navigator.mediaDevices.addEventListener('devicechange', () => {
        // May indicate capture started — blur as precaution
        _triggerScreenBlur('device');
      });
    } catch {}
  }
}

function _triggerScreenBlur(reason) {
  const el = _screenshotBlurEl || document.getElementById('__ss_blur');
  if (!el) return;
  el.classList.add('active');
  if (_screenshotBlurTimer) clearTimeout(_screenshotBlurTimer);
  // Auto-unblur after BLUR_DURATION_MS (except on hidden tab)
  if (reason !== 'hidden') {
    _screenshotBlurTimer = setTimeout(_unblurScreen, BLUR_DURATION_MS);
  }
}

function _unblurScreen() {
  const el = _screenshotBlurEl || document.getElementById('__ss_blur');
  if (el) el.classList.remove('active');
  if (_screenshotBlurTimer) { clearTimeout(_screenshotBlurTimer); _screenshotBlurTimer = null; }
}

/** Safety net: clear any pending "room is empty, delete it soon" schedule
 * whenever there's message activity, so an actively-used room never gets
 * wiped out from under people due to a stray countdown (e.g. a brief empty
 * window right before someone reconnects). The real countdown is set by
 * startPresenceListener when the room is actually detected as empty — not
 * here; while people are chatting, nothing should be scheduled at all. */
let _extendTimer = null;
let _lastTtlWrite = 0;
let _roomAutoDeleteSet = false;

function _extendRoomTtl() {
  if (!state.roomCode || !db) return;
  if (_extendTimer) return;
  const ttl = _roomExpiryMs > 0 ? _roomExpiryMs : 300000;
  const gap = _roomAutoDeleteSet ? 0 : Math.min(60000, Math.floor(ttl / 5));
  const wait = Math.max(2000, gap - (Date.now() - _lastTtlWrite));
  _extendTimer = setTimeout(() => {
    _extendTimer = null;
    _lastTtlWrite = Date.now();
    db.collection('rooms').doc(state.roomCode)
      .update({ autoDeleteAt: null, lastActivity: ts_now() })
      .catch(() => {});
  }, wait);
}

/**
 * _healRoomSchema — brings an older room document up to the full canonical
 * field set (see room creation for the authoritative list) without
 * clobbering anything it already has. Rooms created before a given field
 * existed in the schema (e.g. msgTtlMs, blockedUsers) are simply missing
 * it entirely rather than having a default value — this patches those in
 * the first time anyone loads the room, so every room converges on the
 * same shape over time instead of staying permanently inconsistent.
 * Safe to call on every join; only writes if something's actually missing.
 */
async function _healRoomSchema(code, roomData) {
  if (!code || !roomData || !db) return;
  const CANONICAL_DEFAULTS = {
    autoDeleteAt:     null,
    inactivityTtlMs:  300000,
    approvalRequired: false,
    emptyAt:          null,
    msgTtlMs:         0,
    blockedUsers:     [],
  };
  const patch = {};
  for (const [key, def] of Object.entries(CANONICAL_DEFAULTS)) {
    if (roomData[key] === undefined) patch[key] = def;
  }
  if (Object.keys(patch).length === 0) return; // already complete
  try { await db.collection('rooms').doc(code).update(patch); }
  catch (e) { _log('warn', '[MIUT] Room schema heal failed (non-fatal):', e); }
}

/** Ask the server to delete an expired room. Non-admins can't do it from the
 *  client (Firestore rules), so this is what actually removes it. Fire-and-forget;
 *  a 501 (no service account configured) is simply ignored. */
function _requestServerExpire(code, mode) {
  try {
    fetch('/api/expire-room', {
      method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(mode ? { code: window.__miutRoomDocId(code), mode } : { code: window.__miutRoomDocId(code) }), keepalive: true,
    }).catch(() => {});
  } catch {}
}

/** Check if room has expired (autoDeleteAt < now) and show expired screen */
/* ── Join speed helpers ─────────────────────────────────────────────────────
 * _readRoomAndMember: the room doc and the caller's own member doc are independent, so they are fetched in ONE round
 * trip instead of two. This is the pattern checkApprovalAndBoot (session resume) already used; handleEnter and
 * joinFromInvite were still doing it serially. `prefetched` = a snapshot read while the code was typed. */
async function _readRoomAndMember(code, db, uid, prefetched) {
  const memberRead = db.collection('rooms').doc(code).collection('members').doc(uid).get().catch(() => null);
  const roomSnap = prefetched || await db.collection('rooms').doc(code).get();
  return { roomSnap, memberRead };
}

/* Join timeline — OFF by default, nothing is stored or sent anywhere. Open the app once with ?perf=1 (and ?perf=0 to turn it
 * off) and every join ends with a toast listing how many ms each step took, so a slow step is visible on a phone with no
 * dev tools. Also kept at window.__miutJoinPerf. */
let _perfT0 = 0, _perfMarks = [];
const _perfOn = () => { try { return localStorage.getItem('miut_perf') === '1'; } catch { return false; } };
function _perfStart() { _perfT0 = performance.now(); _perfMarks = []; }
function _perfMark(label) { _perfMarks.push([label, Math.round(performance.now() - _perfT0)]); }
function _perfDone(kind) {
  if (!_perfT0) return;
  const total = Math.round(performance.now() - _perfT0);
  window.__miutJoinPerf = { kind, total, marks: _perfMarks.slice() };
  if (_perfOn()) {
    let prev = 0;
    toast(`${kind}: ${total} ms`, _perfMarks.map(([l, t]) => { const d = t - prev; prev = t; return `${l} +${d}`; }).join(' · '), 'ok');
  }
  _perfT0 = 0;
}
try {
  const _q = new URLSearchParams(location.search).get('perf');
  if (_q === '1') localStorage.setItem('miut_perf', '1'); else if (_q === '0') localStorage.removeItem('miut_perf');
} catch {}

async function _checkRoomExpiry(code, db, knownSnap) {
  try {
    const snap = knownSnap || await db.collection('rooms').doc(code).get();
    if (!snap.exists) return false;
    const data = snap.data() || {};
    const expiry = data.autoDeleteAt?.toMillis?.() || 0;
    if (expiry && expiry < Date.now()) {
      // Room expired — block entry (for every role: creator, admin or plain
      // member alike) and send the user back to the join screen. Client
      // wipe first — the Firestore rules' roomAutoExpired() check means this
      // now succeeds for anyone once autoDeleteAt has actually passed, admin
      // or not. The server call fires regardless of whether that succeeded:
      // deleting an already-deleted doc is a no-op there, so this is a free
      // backstop against a dropped connection leaving the room half-wiped
      // and rejoinable with its old history intact.
      toast('Room expired', 'This room has expired after inactivity.', 'clock');
      await wipeRoom(code, db);
      _requestServerExpire(code);
      clearCacheForRoom(code).catch(() => {});
      localStorage.removeItem(CONFIG.SESSION_KEY);
      localStorage.removeItem(CONFIG.ROOM_KEY);
      state.me = null; state.roomCode = null;
      showScreen('join-screen');
      return true;
    }
    return false;
  } catch { return false; }
}

/** _ping — anonymous event counter, fire-and-forget. `n` > 1 reports a batch of events in one request.
 *  `dims` are low-cardinality labels (e.g. { ttl: 'm5' }); the server only accepts values from fixed lists. */
function _ping(event, n, dims) {
  try {
    const body = { e: event };
    if (n > 1) body.n = n;
    if (dims) body.d = dims;
    fetch('/api/analytics', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      keepalive: true,
    }).catch(() => {});
  } catch {}
}
/** Public wrapper so the lazy modules (file-transfer, feedback) can report events too. */
export function track(event, n, dims) { _ping(event, n, dims); }

// Message-timer choice → the label the server whitelists (see functions/_lib/analytics-store.js).
function _ttlBucket(sec) { return sec <= 0 ? 'off' : sec <= 30 ? 's30' : sec <= 300 ? 'm5' : sec <= 3600 ? 'h1' : sec <= 86400 ? 'h24' : 'd7'; }

// One app_open per browser tab session (a reload doesn't count again): platform, install mode, version and language.
(function _trackAppOpen() {
  try {
    if (sessionStorage.getItem('miut_ao')) return;
    sessionStorage.setItem('miut_ao', '1');
    const ua = navigator.userAgent || '';
    const plat = /android/i.test(ua) ? 'android' : /iphone|ipad|ipod/i.test(ua) ? 'ios' : /windows/i.test(ua) ? 'windows'
               : /cros/i.test(ua) ? 'chromeos' : /mac/i.test(ua) ? 'mac' : /linux/i.test(ua) ? 'linux' : 'other';
    const mode = (matchMedia('(display-mode: standalone)').matches || navigator.standalone) ? 'pwa' : 'browser';
    _ping('app_open', 1, { plat, mode, ver: APP_VERSION, lang: (navigator.language || '').slice(0, 3) });
  } catch {}
})();


// Message analytics are batched: the ping goes out after every 2nd message (n = 2) instead of after each one. Each ping
// costs the server 2 KV reads + 2 KV writes against a 1,000-writes/day budget, so this halves that cost without losing
// counts. The not-yet-sent remainder is kept in localStorage so a reload doesn't drop it.
//
// A lone odd message (the person sends exactly 1, never a 2nd) used to just
// sit in that pending count forever — if they then closed the tab, it was
// never flushed and silently undercounted real usage. Two independent
// flushes now cover that: a 30s timer (in case they keep the tab open but
// stop sending) and a flush the moment the tab is hidden / the page is
// being left (in case they close it right away) — whichever happens first.
const _ANALYTICS_EVERY = 2;
const _MSG_FLUSH_MS = 30000;
let _msgPending = (() => { try { return Math.min(_ANALYTICS_EVERY - 1, Math.max(0, parseInt(localStorage.getItem('miut_msg_pending'), 10) || 0)); } catch { return 0; } })();
let _msgFlushTimer = null;
function _flushMsgPending() {
  if (_msgFlushTimer) { clearTimeout(_msgFlushTimer); _msgFlushTimer = null; }
  if (_msgPending <= 0) return;
  const n = _msgPending; _msgPending = 0;
  try { localStorage.setItem('miut_msg_pending', '0'); } catch {}
  _ping('message_sent', n);   // keepalive: true (see _ping) — survives the page unload this often fires from
}
function _countMessageForAnalytics() {
  _msgPending++;
  if (_msgPending >= _ANALYTICS_EVERY) { _flushMsgPending(); }
  else {
    try { localStorage.setItem('miut_msg_pending', String(_msgPending)); } catch {}
    if (!_msgFlushTimer) _msgFlushTimer = setTimeout(_flushMsgPending, _MSG_FLUSH_MS);
  }
}
// Leaving: hidden tab (most reliable signal on mobile — a backgrounded tab
// can be killed outright with no further events) and pagehide (covers an
// actual close/navigate that visibilitychange sometimes misses, e.g. some
// desktop browsers on a fast navigation). beforeunload is deliberately NOT
// used for this — it's unreliable on mobile Safari and would duplicate
// pagehide's job anyway.
document.addEventListener('visibilitychange', () => { if (document.hidden) _flushMsgPending(); });
window.addEventListener('pagehide', _flushMsgPending);

// ── Multi-select action bar ─────────────────────────────────────────────────
function _enterSelectMode() {
  if (_selectMode) return;
  _selectMode = true;
  _selectedIds.clear();
  // Show top action bar
  let bar = document.getElementById('msg-select-bar');
  if (!bar) {
    bar = document.createElement('div');
    bar.id = 'msg-select-bar';
    bar.className = 'msg-select-bar';
    bar.innerHTML = `
      <button class="msa-btn msa-cancel" id="msa-cancel">
        <svg viewBox="0 0 20 20" fill="none" width="18" height="18"><path d="M5 5l10 10M15 5L5 15" stroke="currentColor" stroke-width="2" stroke-linecap="round"/></svg>
      </button>
      <span class="msa-count" id="msa-count">0 selected</span>
      <div style="flex:1"></div>
      <button class="msa-btn msa-del-me" id="msa-del-me" title="Delete for me" style="display:none">
        <svg viewBox="0 0 20 20" fill="none" width="18" height="18"><path d="M5 6h10M8 6V4h4v2M7 6l.6 9h4.8L13 6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>
        <span>Me</span>
      </button>
      <button class="msa-btn msa-del-all" id="msa-del-all" title="Delete for everyone" style="display:none">
        <svg viewBox="0 0 20 20" fill="none" width="18" height="18"><path d="M5 6h10M8 6V4h4v2M7 6l.6 9h4.8L13 6" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>
        <span>Everyone</span>
      </button>`;
    // Insert before chat-header content
    const header = document.getElementById('chat-header');
    if (header) header.parentNode.insertBefore(bar, header);
    document.getElementById('msa-cancel').addEventListener('click', _exitSelectMode);
    document.getElementById('msa-del-me').addEventListener('click', () => _deleteSelected(false));
    document.getElementById('msa-del-all').addEventListener('click', () => _deleteSelected(true));
  }
  bar.classList.add('active');
  document.querySelectorAll('.msg-wrapper').forEach(w => w.classList.add('selectable'));
}

function _exitSelectMode() {
  _selectMode = false;
  _selectedIds.clear();
  document.getElementById('msg-select-bar')?.classList.remove('active');
  document.querySelectorAll('.msg-wrapper.selectable').forEach(w => {
    w.classList.remove('selectable','selected');
  });
}

function _updateSelectBar() {
  const count  = _selectedIds.size;
  const countEl = document.getElementById('msa-count');
  if (countEl) countEl.textContent = `${count} selected`;
  // "Delete for everyone" is allowed for your own messages always, and for
  // ANY message if you're the room admin — moderating other people's
  // messages is a normal admin capability, not just self-deletion. This
  // used to require every selected message be your own regardless of
  // admin status, so an admin selecting someone else's message never saw
  // the option at all.
  const canDeleteAll = [..._selectedIds].every(id => {
    const w = document.querySelector(`.msg-wrapper[data-doc-id="${CSS.escape(id)}"]`);
    return _isAdmin || w?.classList.contains('sent');
  });
  const delMe  = document.getElementById('msa-del-me');
  const delAll = document.getElementById('msa-del-all');
  if (delMe)  delMe.style.display  = count ? '' : 'none';
  if (delAll) delAll.style.display = (count && canDeleteAll) ? '' : 'none';
}

function _toggleSelectMsg(docId, el) {
  if (_selectedIds.has(docId)) {
    _selectedIds.delete(docId);
    el.classList.remove('selected');
  } else {
    _selectedIds.add(docId);
    el.classList.add('selected');
    // A floating reaction strip left open for a DIFFERENT message than the
    // one just selected is now stale — it's positioned over a bubble that
    // is no longer the thing being acted on, and leaving it up read as "it
    // doesn't close when I select something else". A strip still open for
    // THIS same message (the long-press that opened it also entered select
    // mode) is left alone.
    const openStrip = document.querySelector('.msg-action-strip');
    if (openStrip && openStrip._forWrap !== el) openStrip.remove();
  }
  // Deselecting your way down to zero should just leave select mode
  // entirely, rather than sitting there showing "0 selected" with the
  // action bar still up and nothing left to act on.
  if (_selectedIds.size === 0) { _exitSelectMode(); return; }
  _updateSelectBar();
}

const _hiddenDocs = new Set();
let _hiddenRoom = '';
let _hiddenObserver = null;

function _hideWrapper(w) {
  if (!_hiddenDocs.has(w.dataset.docId) || w.dataset.hiddenSafety) return;
  const bubble = w.querySelector('.msg-bubble');
  if (!bubble) return;
  w.dataset.hiddenSafety = '1';
  bubble.innerHTML = '<span class="msg-deleted-text">Hidden by MiutChat safety</span>';
}

function _applyHiddenDocs(nodes) {
  if (!_hiddenDocs.size) return;
  if (!nodes) {
    document.querySelectorAll('.msg-wrapper[data-doc-id]').forEach(_hideWrapper);
    return;
  }
  for (const node of nodes) {
    if (node.nodeType !== 1) continue;
    if (node.matches('.msg-wrapper[data-doc-id]')) _hideWrapper(node);
    else if (node.firstElementChild) node.querySelectorAll('.msg-wrapper[data-doc-id]').forEach(_hideWrapper);
  }
}

async function _syncHiddenDocs() {
  if (!state.roomCode) return;
  if (_hiddenRoom !== state.roomCode) { _hiddenDocs.clear(); _hiddenRoom = state.roomCode; }
  const area = document.getElementById('messages-area');
  if (area && !_hiddenObserver) {
    _hiddenObserver = new MutationObserver(records => {
      if (!_hiddenDocs.size) return;
      for (const record of records) _applyHiddenDocs(record.addedNodes);
    });
    _hiddenObserver.observe(area, { childList: true, subtree: true });
  }
  try {
    const r = await fetch('/api/flag?room=' + encodeURIComponent(window.__miutRoomHashId(state.roomCode)), { cache: 'no-store', priority: 'low' });
    if (!r.ok) return;
    const d = await r.json();
    for (const id of d.hidden || []) _hiddenDocs.add(id);
    _applyHiddenDocs();
  } catch {}
}

const _flaggedDocs = new Set();
const _FLAG_CATEGORY = { threat: 'threat', hate: 'hate', csam: 'child-safety', 'illegal-trade': 'illegal' };

function _autoFlag(docId, category, senderId) {
  const cat = _FLAG_CATEGORY[category];
  if (!cat || !docId || !state.roomCode || String(docId).startsWith('local_')) return;
  if (senderId === state.me?.id || _flaggedDocs.has(docId)) return;
  _flaggedDocs.add(docId);
  try {
    fetch('/api/flag', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ roomId: window.__miutRoomHashId(state.roomCode), docId, category: cat, from: state.me?.id || '' }),
      keepalive: true
    })
      .then(r => r.json())
      .then(d => { if (d && d.hidden) { _hiddenDocs.add(docId); _applyHiddenDocs(); } })
      .catch(() => {});
  } catch {}
}
setInterval(() => { if (state.roomCode && !document.hidden) _syncHiddenDocs(); }, 90000);

function closeMsgInfo() {
  const overlay = $('msg-info-modal');
  if (overlay) overlay.style.display = 'none';
}

async function _showMsgInfo(docId) {
  const overlay = $('msg-info-modal');
  if (!overlay || !state.roomCode || !db) return;

  // Open immediately with a loading skeleton, BEFORE the network round-trip
  // — this used to wait for the fetch (and then, for the sender, a second
  // round-trip per reader to resolve names) before showing anything at all,
  // which on a slow connection looked like tapping "Message info" did
  // nothing. Every await below is guarded against the overlay having been
  // closed in the meantime, so a user who dismisses it mid-fetch doesn't
  // have it pop back open once the network call finally resolves.
  const rowsEl = $('mi-rows');
  rowsEl.innerHTML = '<div class="mi-loading"><span class="media-decrypt-spinner"></span></div>';
  $('mi-readby-label').style.display = 'none';
  $('mi-readers').innerHTML = '';
  overlay.style.display = 'flex';

  let data;
  try {
    const snap = await db.collection('rooms').doc(state.roomCode).collection('messages').doc(docId).get();
    data = snap.exists ? snap.data() : null;
  } catch {
    if (overlay.style.display === 'none') return; // closed while the fetch was in flight
    rowsEl.innerHTML = '';
    toast('Message info', "Couldn't load the details. Please try again.", 'err');
    closeMsgInfo();
    return;
  }
  if (overlay.style.display === 'none') return; // closed before the fetch resolved — don't resurrect it
  if (!data) {
    rowsEl.innerHTML = '';
    toast('Message info', 'This message no longer exists.', 'warn');
    closeMsgInfo();
    return;
  }

  const sentMs = _createdMs(data) || data.ts || 0;
  const readBy = data.readBy || {};
  const readerIds = Object.keys(readBy).filter(uid => uid !== data.senderId);
  const kinds = { text: 'Text', image: 'Image', video: 'Video', audio: 'Audio', file: 'File' };
  const rows = [
    ['FROM', data.senderId === state.me?.id ? 'You' : (data.senderName || 'Unknown')],
    ['TYPE', kinds[data.type] || 'Message'],
    ['SENT', sentMs ? new Date(sentMs).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) : 'Unknown'],
    ['STATUS', readerIds.length ? `Read by ${readerIds.length}` : 'Delivered'],
  ];
  if (data.edited && data.editedAt) {
    const editedMs = _createdMs({ createdAt: data.editedAt }) || 0;
    rows.push(['EDITED', editedMs ? new Date(editedMs).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'medium' }) : 'Yes']);
  }
  if (data.replyTo && data.replyTo.senderName) {
    rows.push(['REPLYING TO', data.replyTo.senderName]);
  }
  if (data.fileName) rows.push(['FILE NAME', data.fileName]);
  if (typeof data.fileSize === 'number' && data.fileSize > 0) {
    const kb = data.fileSize / 1024;
    rows.push(['FILE SIZE', kb < 1024 ? `${kb.toFixed(1)} KB` : `${(kb / 1024).toFixed(1)} MB`]);
  }
  if (data.mime) rows.push(['FILE TYPE', data.mime]);
  if (data.reactions && Object.keys(data.reactions).length) {
    const summary = Object.entries(data.reactions)
      .map(([emoji, users]) => `${emoji} ${Object.keys(users || {}).length}`)
      .join('  ');
    if (summary) rows.push(['REACTIONS', summary]);
  }
  rows.push(['MESSAGE ID', docId]);
  rowsEl.innerHTML = rows.map(([k, v]) =>
    `<div class="md-row"><span class="md-row-label">${k}</span><span class="md-row-value">${esc(String(v))}</span></div>`
  ).join('');

  const readersEl = $('mi-readers');
  const label = $('mi-readby-label');
  readersEl.innerHTML = '';
  label.style.display = 'none';
  if (data.senderId === state.me?.id) {
    label.style.display = '';
    if (!readerIds.length) {
      readersEl.innerHTML = '<div class="mi-empty">Nobody has read this yet</div>';
    } else {
      readersEl.innerHTML = '<div class="mi-loading"><span class="media-decrypt-spinner"></span></div>';
      // Earliest reader first — readBy stores {uid: millis}, so this is the
      // actual order people saw it, not an arbitrary object-key order.
      const sortedReaderIds = [...readerIds].sort((a, b) => (readBy[a] || 0) - (readBy[b] || 0));
      const people = await Promise.all(sortedReaderIds.map(async uid => {
        try {
          const m = await db.collection('rooms').doc(state.roomCode).collection('members').doc(uid).get();
          return { name: m.exists ? (m.data().name || 'Member') : 'Left the room', readAt: readBy[uid] };
        } catch { return { name: 'Member', readAt: readBy[uid] }; }
      }));
      if (overlay.style.display === 'none') return; // closed while reader names were loading
      readersEl.innerHTML = people.map(p => {
        const when = p.readAt ? _fmtLastSeen(p.readAt) : '';
        const full = p.readAt ? new Date(p.readAt).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '';
        return `<div class="mi-reader"><span class="mi-reader-avatar" style="background:${avatarColor(p.name)}">${esc(initials(p.name))}</span><span class="mi-reader-name">${esc(p.name)}</span>${when ? `<span class="mi-reader-time" title="${esc(full)}">${esc(when)}</span>` : ''}</div>`;
      }).join('');
    }
  }
}

// ─── Audit log viewer ─────────────────────────────────────────────────────────
// Renders the durable moderation record written by _logModeration(). A plain
// one-time fetch (not a live listener) — this is a "check when I want to look"
// view, not something that needs to update while open.
function closeAuditLog() {
  const overlay = $('audit-log-modal');
  if (overlay) overlay.style.display = 'none';
}

// ─── Themed dropdown selects ──────────────────────────────────────────────────
// A plain <select> pops the OS's own list UI (light on most Android/iOS browsers, breaking the theme), and a row of
// pills wraps on top of its own label on a narrow phone. This is a custom dropdown: a button showing the current
// choice that opens a themed list. The <select> stays in the DOM, invisible, and remains the single source of truth:
// the options are BUILT FROM IT (so the list can never drift from it) and choosing one sets its value and fires a real
// 'change' event, so every existing `on('…-select','change',…)` listener keeps working untouched.
function _wireDropdownSelect(selectId) {
  const sel  = $(selectId);
  const root = document.querySelector(`.dd[data-for="${selectId}"]`);
  if (!sel || !root || root._ddRender) return;
  const mk = (tag, cls, attrs) => {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    for (const k in attrs) n.setAttribute(k, attrs[k]);
    return n;
  };
  const listId = selectId + '-dd';
  const btn  = mk('button', 'dd-btn', { type: 'button', 'aria-haspopup': 'listbox', 'aria-expanded': 'false', 'aria-controls': listId });
  const val  = mk('span', 'dd-val');
  const chev = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  chev.setAttribute('class', 'dd-chev'); chev.setAttribute('viewBox', '0 0 20 20');
  chev.setAttribute('width', '14'); chev.setAttribute('height', '14'); chev.setAttribute('fill', 'none'); chev.setAttribute('aria-hidden', 'true');
  const chevPath = document.createElementNS('http://www.w3.org/2000/svg', 'path');
  chevPath.setAttribute('d', 'M5 8l5 5 5-5'); chevPath.setAttribute('stroke', 'currentColor'); chevPath.setAttribute('stroke-width', '1.8');
  chevPath.setAttribute('stroke-linecap', 'round'); chevPath.setAttribute('stroke-linejoin', 'round');
  chev.appendChild(chevPath);
  btn.append(val, chev);
  const list = mk('ul', 'dd-list', { role: 'listbox', id: listId, tabindex: '-1' });
  list.hidden = true;
  const items = [...sel.options].map((o, i) => {
    const li = mk('li', 'dd-opt', { role: 'option', id: `${listId}-o${i}`, 'data-value': o.value });
    li.textContent = o.textContent;
    return li;
  });
  list.append(...items);

  let open = false, hl = -1;
  const selectedIdx = () => items.findIndex(li => li.dataset.value === sel.value);

  function render() {
    const i = selectedIdx();
    // sel.value can be one that has no option (e.g. a custom expiry set elsewhere) — say so instead of showing nothing
    val.textContent = i >= 0 ? items[i].textContent : 'Custom';
    items.forEach((li, j) => { li.classList.toggle('active', j === i); li.setAttribute('aria-selected', j === i ? 'true' : 'false'); });
    btn.setAttribute('aria-label', (root.dataset.label ? root.dataset.label + ': ' : '') + val.textContent);
  }
  function highlight(j) {
    hl = j;
    items.forEach((li, k) => li.classList.toggle('hl', k === j));
    if (j >= 0) { btn.setAttribute('aria-activedescendant', items[j].id); items[j].scrollIntoView?.({ block: 'nearest' }); }
    else btn.removeAttribute('aria-activedescendant');
  }
  // Open downward unless that would run off the visible part of the settings panel and there is more room above.
  function place() {
    root.classList.remove('dd-up');
    list.style.maxHeight = '';
    const box  = root.closest('.modal');
    const r    = btn.getBoundingClientRect();
    const cr   = box ? box.getBoundingClientRect() : { top: 0, bottom: window.innerHeight };
    const head = box?.querySelector('.modal-header')?.offsetHeight || 0;
    const below = Math.min(cr.bottom, window.innerHeight) - r.bottom - 12;
    const above = r.top - Math.max(cr.top, 0) - head - 12;
    const up = below < Math.min(260, list.scrollHeight) && above > below;
    root.classList.toggle('dd-up', up);
    list.style.maxHeight = Math.max(110, Math.min(260, up ? above : below)) + 'px';
  }
  function outside(e) { if (!root.contains(e.target)) setOpen(false); }
  function setOpen(v) {
    if (v === open) return;
    open = v;
    list.hidden = !v;
    btn.setAttribute('aria-expanded', String(v));
    root.classList.toggle('open', v);
    if (v) {
      render(); place(); highlight(Math.max(0, selectedIdx()));
      document.addEventListener('pointerdown', outside, true);
      window.addEventListener('resize', closeIt);
    } else {
      highlight(-1);
      document.removeEventListener('pointerdown', outside, true);
      window.removeEventListener('resize', closeIt);
    }
  }
  function closeIt() { setOpen(false); }
  function choose(j) {
    const li = items[j];
    if (!li) { setOpen(false); return; }
    if (sel.value !== li.dataset.value) {
      sel.value = li.dataset.value;
      sel.dispatchEvent(new Event('change', { bubbles: true }));
    }
    render(); setOpen(false); btn.focus();
  }

  btn.addEventListener('click', () => setOpen(!open));
  list.addEventListener('click', e => { const li = e.target.closest?.('.dd-opt'); if (li) choose(items.indexOf(li)); });
  btn.addEventListener('keydown', e => {
    const k = e.key;
    if (!open) { if (k === 'ArrowDown' || k === 'ArrowUp') { e.preventDefault(); setOpen(true); } return; }
    if (k === 'Escape')         { e.preventDefault(); e.stopPropagation(); setOpen(false); }   // close the list, not the whole settings panel
    else if (k === 'Tab')       setOpen(false);
    else if (k === 'ArrowDown') { e.preventDefault(); highlight(Math.min(items.length - 1, hl + 1)); }
    else if (k === 'ArrowUp')   { e.preventDefault(); highlight(Math.max(0, hl - 1)); }
    else if (k === 'Home')      { e.preventDefault(); highlight(0); }
    else if (k === 'End')       { e.preventDefault(); highlight(items.length - 1); }
    else if (k === 'Enter' || k === ' ') { e.preventDefault(); choose(hl); }
  });
  // Space activates a <button> on keyup in some browsers; without this it would re-open the list we just closed.
  btn.addEventListener('keyup', e => { if (e.key === ' ') e.preventDefault(); });
  sel.addEventListener('change', render);

  root.textContent = '';
  root.append(btn, list);
  root._ddRender = render;
  render();
}
// Keeps the dropdown in sync whenever code sets sel.value directly (programmatically, not via a click) — setting
// .value alone doesn't fire 'change' and wouldn't otherwise update what the button shows.
function _syncDropdownSelect(selectId) {
  document.querySelector(`.dd[data-for="${selectId}"]`)?._ddRender?.();
}

const _AUDIT_ACTION_TEXT = {
  blocked:     name => `blocked ${name}`,
  declined:    name => `declined ${name}'s join request`,
  promoted:    name => `promoted ${name} to admin`,
  demoted:     name => `demoted ${name} to member`,
  msg_deleted: ()   => `deleted a member's message`,
};

async function openAuditLog() {
  const overlay = $('audit-log-modal');
  if (!overlay || !state.roomCode || !db || !_canManage()) return;
  overlay.style.display = 'flex';
  const rowsEl  = $('audit-log-rows');
  const emptyEl = $('audit-log-empty');
  rowsEl.innerHTML = '';
  emptyEl.style.display = 'none';
  let snap;
  try {
    snap = await db.collection('rooms').doc(state.roomCode).collection('auditLog')
      .orderBy('createdAt', 'desc').limit(100).get();
  } catch (e) {
    toast('Audit log', "Couldn't load the log. Please try again.", 'err');
    return;
  }
  if (snap.empty) { emptyEl.style.display = ''; return; }
  rowsEl.innerHTML = snap.docs.map(d => {
    const e = d.data();
    const when = _createdMs(e) ? new Date(_createdMs(e)).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '';
    // 'note' entries (room created, joined/rejoined/left, key rotations,
    // management-mode changes, …) already carry the full sentence — it
    // names the actor itself (sendSys's callers write "${name} joined the
    // room", etc.), so it's shown as-is rather than re-prefixed with the
    // actor name the way the structured moderation actions below are.
    const line = e.action === 'note'
      ? esc(e.text || '')
      : (() => {
          const describe = _AUDIT_ACTION_TEXT[e.action] || (() => e.action || 'unknown action');
          return `<strong>${esc(e.actorName || 'Someone')}</strong> ${describe(esc(e.targetName || 'a member'))}`;
        })();
    return `<div class="mi-reader">
      <span class="mi-reader-avatar" style="background:${avatarColor(e.actorName || '?')}">${esc(initials(e.actorName || '?'))}</span>
      <span class="mi-reader-name">${line}</span>
      <span class="mi-reader-time">${esc(when)}</span>
    </div>`;
  }).join('');
}

async function _deleteSelected(forEveryone) {
  if (!_selectedIds.size) return;
  const ids = [..._selectedIds];
  _exitSelectMode();
  let deleted = 0;
  for (const id of ids) {
    const w = document.querySelector(`.msg-wrapper[data-doc-id="${CSS.escape(id)}"]`);
    // Admins can delete-for-everyone on any message, not just their own —
    // matches the "Everyone" button's own visibility rule in _updateSelectBar.
    const isOwnMsg = w?.classList.contains('sent');
    if (forEveryone && (_isAdmin || isOwnMsg)) {
      _softDeleteLocal(w);     // instant
      _softDeleteRemote(id);   // background
      // Only log when this is actually moderation — an admin hiding someone
      // ELSE's message. Deleting your own message (own or admin) is routine
      // cleanup, not an action anyone needs accountability for.
      if (_isAdmin && !isOwnMsg) _logModeration('msg_deleted', id, null);
      deleted++;
    } else if (!forEveryone) {
      w?.remove(); // "delete for me" — local-only, doesn't touch Firestore
      deleted++;
    }
  }
  if (deleted) toast(`${deleted} message${deleted>1?'s':''} deleted`, '', forEveryone ? 'trash' : 'ok');
}

// ── Wire long-press to enter select mode ─────────────────────────────────────
function _wireLongPress(wrap, docId) {
  let timer = null;
  const START_EVENTS = ['touchstart','mousedown'];
  const END_EVENTS   = ['touchend','touchcancel','mouseup','mouseleave'];
  // Read docId live off the element rather than the closure — an
  // optimistically-rendered message gets its dataset.docId swapped from a
  // temporary local id to the real Firestore id once the server acks it
  // (see _reconcileSentMessage), and this handler must follow that swap
  // instead of acting on the now-stale id it was first wired with.
  const currentId = () => wrap.dataset.docId || docId;

  START_EVENTS.forEach(ev => wrap.addEventListener(ev, () => {
    timer = setTimeout(() => {
      // A long-press directly on the bubble/media/file (any message type —
      // text, image, sketch, file, voice) also opened the quick-react strip
      // a little earlier, via the shorter 480ms timer wired on those
      // specific elements in renderMsg — that's intentional, one hold now
      // does both at once. _toggleSelectMsg already only closes a strip
      // that belongs to a DIFFERENT message than the one just selected, so
      // a strip opened for THIS same press is left exactly as it is here.
      if (navigator.vibrate) navigator.vibrate(28);
      if (!_selectMode) _enterSelectMode();
      _toggleSelectMsg(currentId(), wrap);
    }, 500);
  }, { passive: true }));
  END_EVENTS.forEach(ev => wrap.addEventListener(ev, () => {
    if (timer) { clearTimeout(timer); timer = null; }
  }, { passive: true }));

  wrap.addEventListener('click', e => {
    if (_selectMode) {
      e.stopPropagation();
      _toggleSelectMsg(currentId(), wrap);
    }
  });
}

// wipeRoom accepts an explicit Firestore instance to avoid using the global `db`
// which may point to a different shard if getDb() was called for another room.
async function wipeRoom(code, fsInstance) {
  const fs = fsInstance || db;
  if (!fs || !code) return false;  // silent guard
  try {
    const batchDelete = async col => {
      let snap;
      do {
        snap = await fs.collection('rooms').doc(code)
                       .collection(col).limit(499).get();
        if (snap.empty) break;
        const b = fs.batch();
        snap.forEach(d => b.delete(d.ref));
        await b.commit();
      } while (!snap.empty);
    };
    await batchDelete('messages');
    await batchDelete('typing');
    await batchDelete('members');
    await batchDelete('auditLog');
    // Firestore rules now require isRoomAdmin() for room doc deletion.
    await fs.collection('rooms').doc(code).delete();
    window.markRoomExpired?.(code);
    return true;
  } catch (e) {
    // This used to fail completely silently. A failed wipe here means the
    // room's messages/members subcollections can be left behind even
    // though the caller believes the room was deleted — and since room
    // creation now refuses to reuse an occupied code (see handleCreate),
    // a silently-failed wipe would otherwise be invisible until someone
    // tries to reuse that exact code and gets a confusing "already in
    // use" error for a room they thought was long gone. Surface it.
    _sysConsole?.warn?.(`[MIUT] wipeRoom(${code}) failed — subcollections or the room doc itself may still exist:`, e);
    return false;
  }
}

function _heartbeatDelay() {
  return _onlineCount > 1 ? CONFIG.HEARTBEAT_MS : CONFIG.HEARTBEAT_SOLO_MS;
}

function startHeartbeat() {
  clearTimeout(_heartbeat);
  const schedule = () => {
    _heartbeat = setTimeout(() => {
      _runBackground(() => {
        if (!state.roomCode || !state.me) return;
        if (document.hidden) return;
        db.collection('rooms').doc(state.roomCode).collection('members').doc(state.me.id)
          .update({ online: true, lastSeen: ts_now() }).catch(() => {});
      });
      schedule();
    }, _heartbeatDelay());
  };
  schedule();
}

// Brief tab/app switches (notification shade, app switcher) don't need the live
// listeners torn down and rebuilt — Firestore's own listener reconnects and
// delivers anything missed. Rebuilding is kept as a safety net for a LONG
// absence, when a mobile OS may have silently killed the socket; it also resets
// the typing indicator, which is why doing it on every switch was noisy.
// ── Panic wipe ──────────────────────────────────────────────────────────
// Five taps on the room name (#chat-name) within 2 seconds instantly and
// irreversibly clears everything stored on this device — no confirmation
// dialog, by design: a panic gesture that stops to ask "are you sure?" has
// already failed at the one job it has. This is local-only and runs even
// offline; it does not (and cannot, by design) also mark the user offline
// server-side, so other members may still briefly show this device as
// online until CONFIG.PRESENCE_STALE_MS elapses (see _isTrulyOnline above) —
// that's an acceptable tradeoff for a wipe that must not depend on a network
// round trip to actually happen.
async function _panicWipe() {
  try { localStorage.clear(); } catch {}
  try { await new Promise(res => {
    const req = indexedDB.deleteDatabase(CONFIG.IDB_NAME);
    req.onsuccess = req.onerror = req.onblocked = () => res();
  }); } catch {}
  try {
    if (window.caches?.keys) {
      const keys = await caches.keys();
      await Promise.all(keys.map(k => caches.delete(k)));
    }
  } catch {}
  location.replace(location.origin + location.pathname.replace(/[^/]*$/, ''));
}

(function _installPanicWipeGesture() {
  const TAPS_NEEDED = 5, WINDOW_MS = 2000;
  let taps = [];
  document.addEventListener('click', e => {
    if (!e.target.closest?.('#chat-name')) return;
    const now = Date.now();
    taps = taps.filter(t => now - t < WINDOW_MS);
    taps.push(now);
    if (taps.length >= TAPS_NEEDED) { taps = []; _panicWipe(); }
  });
})();

const _LISTENER_REBUILD_AFTER_MS = 30000;
// A brief tab/app switch (notification shade, app switcher, alt-tab) used to
// write online:false the instant visibility was lost, making presence flicker
// for everyone else in the room over switches lasting a second or two. Only
// commit the offline write if the tab is still hidden after a short grace
// window — if the user comes back before it fires, cancel it and never write
// anything, so a quick glance away no longer shows as a blip to other members.
const _PRESENCE_HIDE_GRACE_MS = 6000;
let _hiddenAt = 0;
let _hideOfflineTimer = null;
document.addEventListener('visibilitychange', () => {
  if (!state.me || !state.roomCode || !db) return;
  const online = !document.hidden;

  if (!online) {
    _hiddenAt = Date.now();
    clearTimeout(_hideOfflineTimer);
    _hideOfflineTimer = setTimeout(() => {
      if (!document.hidden || !state.me || !state.roomCode || !db) return;
      db.collection('rooms').doc(state.roomCode).collection('members').doc(state.me.id)
        .update({ online: false, lastSeen: ts_now() }).catch(() => {});
    }, _PRESENCE_HIDE_GRACE_MS);
    return;
  }

  clearTimeout(_hideOfflineTimer);
  db.collection('rooms').doc(state.roomCode).collection('members').doc(state.me.id)
    .update({ online: true, lastSeen: ts_now() }).catch(() => {});
  _setUnreadCount(0);
  if (!_hiddenAt || Date.now() - _hiddenAt >= _LISTENER_REBUILD_AFTER_MS || !_unsubMsgs) {
    stopChatListeners(); startChatListeners();
  }
  _hiddenAt = 0;
  try { _runExpirySweep(); } catch {}                 // refresh TTL bars right away
  setTimeout(_markVisibleAsRead, 400); // mark newly visible messages as read
});

// SW update notification: intentionally NOT handled here. sw-bridge.js's
// showUpdateBanner() (triggered via the registration's own updatefound/
// statechange events, a more reliable signal than reacting to the SW's
// own postMessage announcement) is the single owner of this UI. This used
// to ALSO listen here — on window, not navigator.serviceWorker, which per
// spec never actually receives a Client.postMessage() from the SW anyway
// — but even dead/unreachable code duplicating another file's
// responsibility for the same user-facing notification is worth removing
// outright rather than leaving as a latent double-fire risk.

window.addEventListener('beforeunload', () => {
  if (!state.me || !state.roomCode || !db) return;
  clearMyTyping();
  // Best-effort only — an async Firestore write started during beforeunload
  // frequently never completes before the page actually tears down, so this
  // cannot be relied on to flip `online` to false promptly. That's fine: every
  // UI surface that reads presence (_isTrulyOnline) treats `online` as stale
  // once `lastSeen` is older than CONFIG.PRESENCE_STALE_MS regardless of
  // whether this write ever lands, so a closed tab shows offline to everyone
  // else within that window even when this call is silently dropped.
  try {
    db.collection('rooms').doc(state.roomCode).collection('members').doc(state.me.id)
      .update({ online: false, lastSeen: ts_now() }).catch(() => {});
  } catch {}
});


/* Single-flight send. The text is only cleared from the box after several awaits (moderation, hooks), so a second trigger
 * in that window -- a touchstart AND the click that follows it, Enter fired twice by a mobile keyboard, a double tap --
 * used to read the same text and write the same message twice. While one send is between "pressed" and "bubble on screen"
 * every further trigger is ignored; the text is still in the box if it was dropped, so nothing is lost. */
let _sendBusy = false;
async function sendMessage() {
  if (_sendBusy) return;
  _sendBusy = true;
  try { await _sendMessageOnce(); }
  finally { _sendBusy = false; }
}

async function _sendMessageOnce() {
  if (_editingDocId) { submitEdit().catch(() => {}); return; }
  if (!checkSendRateLimit()) return;

  const input = $('msg-input');
  const _typed = (input?.value || '').replace(/[​-‍﻿­]/g, '').trim();
  if (!_typed || !state.roomCode || !db) return;
  const _wait = _loadModeration.peek()?.cooldownLeft() || 0;
  if (_wait > 0) { toast('Slow down', 'Too many blocked messages. Try again in ' + _wait + 's.', 'warn'); return; }
  let _verdict;
  try { _verdict = (await _loadModeration()).screenOutgoing(_typed); }
  catch { toast('Safety check unavailable', 'Please try again in a moment.', 'warn'); return; }
  if (_verdict.action === 'block') { toast('Message not sent', _verdict.message, 'warn'); return; }
  if (_verdict.action === 'mask') toast('Message adjusted', _verdict.message, 'warn');
  const text = _verdict.text;
  input.value = ''; input.style.height = 'auto';
  updateActionBtn();
  clearMyTyping();
  _clearDraft();

  const ts_client = Date.now();

  // PART 5: beforeSend hook — can mutate { text }
  let _sendPayload = { text };
  if (typeof runHooks === 'function') _sendPayload = await runHooks('beforeSend', _sendPayload);
  const _sendText = (_sendPayload && _sendPayload.text !== undefined) ? _sendPayload.text : text;

  // PART 8: replay protection — timestamp validation
  if (typeof validateMessageTimestamp === 'function' && !validateMessageTimestamp(ts_client)) {
    toast('Send error', 'System clock skew detected — please check your device time.', 'warn'); return;
  }

  const encText   = await enc(_sendText, state.roomCode);
  const msgSig    = await signMsg(state.me.id, ts_client, encText);

  const msgData = {
    type:        'text',
    enc:         encText,
    sig:         msgSig,             // D3: ECDSA signature
    senderId:    state.me.id,
    senderName:  state.me.name,
    senderColor: state.me.color,
    createdAt:   ts_now(),
    ts:          ts_client,
  };

  // Attach encrypted reply quote if replying
  if (_replyTo) {
    msgData.replyTo = {
      senderName: _replyTo.senderName,
      enc:        _replyTo.text ? await enc(_replyTo.text, state.roomCode) : '',
      docId:      _replyTo.docId || '',
      mediaType:  _replyTo.mediaType || null,
      fileName:   _replyTo.fileName  || null,
    };
    clearReply();
  }

  // Clear any pending "room is empty" auto-delete schedule — see
  // _extendRoomTtl's own comment for why sending a message should do this.
  _extendRoomTtl();

  // Optimistic render: show the bubble immediately instead of waiting for
  // the Firestore round trip. This matters because createdAt uses
  // serverTimestamp(), which stays unresolved (null) in the local cache
  // until the server acks it — the live listener's `createdAt > since`
  // filter won't surface an unresolved doc, so without this the sender's
  // own message would visibly lag even on a fast connection.
  const _localId = 'local_' + ts_client + '_' + Math.random().toString(36).slice(2, 8);
  _pendingMsgPayloads.set(_localId, msgData); // kept for tap-to-retry on failure
  // The document id is chosen NOW (this is exactly what .add() does internally), and kept for any retry. If the first write
  // reaches the server but its acknowledgement is lost, a retry through .add() would mint a NEW id and the room would get
  // the message twice; with a fixed id the retry can check whether it already exists (see _setOnce).
  const _msgRef = db.collection('rooms').doc(state.roomCode).collection('messages').doc();
  _pendingMsgRefs.set(_localId, _msgRef);
  _pendingByTs.set(ts_client, _localId);
  await renderMsg(msgData, _localId);
  scrollBottom();

  _setOnce(_msgRef, msgData, false)
    .then(ref => {
      _pendingMsgPayloads.delete(_localId);
      _pendingMsgRefs.delete(_localId);
      _pendingByTs.delete(ts_client);
      _reconcileSentMessage(_localId, ref.id, msgData);
      _countMessageForAnalytics();
      // Message-count-based epoch rotation is tracked in the live listener
      // (startChatListeners) instead of here — see the comment there for why.
      // Push permission is opt-in only, from the Settings toggle — no
      // auto-prompt here. See togglePushNotifications().
      _notifyRoomOfNewMessage();
    })
    .catch(e => _handleSendFailure(_localId, state.roomCode, e));
  playSound('send');
}

/** Common failure path for both the first send attempt and tap-to-retry.
 * There is no cross-shard migration in this build (see db-manager.js's
 * header) — a quota-exhausted shard just gets reported as degraded so
 * it's avoided for NEW rooms going forward. The room the person is
 * already in stays on its shard and simply can't send until that
 * project's Firestore quota resets, so the message here is honest about
 * that instead of implying a retry will magically start working. */
function _handleSendFailure(localId, roomCode, e) {
  _markMessageFailed(localId);
  const _dbName = window.getCurrentDbName?.(roomCode);
  if (_dbName) window.reportDbError?.(roomCode, _dbName, e); // no-op unless e is quota-shaped
  const _H = window.MiutHeal;
  _H?.handle(e, { kind: 'send', silent: true }); // diagnostics only — no UI from this call
  // Transient failure (dropped connection, timeout, expired token…): send again on
  // our own — wait for the network, back off, never twice at once — and stay quiet.
  // The person sees the normal "sending" state; only a persistent failure surfaces.
  const _info = _H?.classify(e, { kind: 'send' });
  const _n = (_sendAutoRetries.get(localId) || 0) + 1;
  _sendAutoRetries.set(localId, _n);
  if (_info?.retry && _n <= _SEND_AUTO_RETRY_MAX && _pendingMsgPayloads.has(localId) && !_sendAutoPending.has(localId)
      && !(window.isQuotaError?.(e) || e?.code === 'resource-exhausted')) {
    _sendAutoPending.add(localId);
    (async () => {
      try {
        if (_info.auto === 'reauth') await _H.fix.reauth();
        if (navigator.onLine === false) await _H.waitForOnline(120000);
        else await _H.sleep(_H.backoff(_n, 1200, 10000));
        const wrap = document.querySelector(`.msg-wrapper[data-doc-id="${CSS.escape(localId)}"]`);
        // still failed + still pending ⇒ nobody (manual tap, reconcile, delete) handled it meanwhile
        if (wrap && wrap.classList.contains('send-failed') && _pendingMsgPayloads.has(localId)) _retrySendFailed(localId);
      } finally { _sendAutoPending.delete(localId); }
    })();
    return;
  }
  _sendAutoRetries.delete(localId);
  if (window.isQuotaError?.(e) || e?.code === 'resource-exhausted') {
    toast(
      'This room hit today\'s limit',
      'Its server is out of messages for today — it\'ll work again after the daily reset. If you need to keep chatting now, start a new room; new rooms are placed on a different, unaffected server automatically.',
      'warn'
    );
  } else {
    errToast('Message not sent', e, { kind: 'send', hint: 'Tap the message to try again.' });
  }
}

const _SEND_AUTO_RETRY_MAX = 4;
const _sendAutoRetries = new Map();  // localId → automatic attempts so far
const _sendAutoPending = new Set();  // localIds with an auto-retry already scheduled
const _pendingMsgRefs = new Map();       // localId → the DocumentReference chosen at first send (see _setOnce)
const _pendingMsgPayloads = new Map(); // localId → full msgData, kept only until reconciled (for tap-to-retry)
// ts_client → localId. Lets the live listener recognize a race where its own
// 'added' event for this doc arrives before the add() promise resolves, so it
// reconciles instead of rendering a duplicate bubble.
const _pendingByTs = new Map();

/**
 * _reconcileSentMessage — once the server acks an optimistically-rendered
 * message, swap its temporary local id for the real Firestore docId (so
 * later edit/delete/reply-by-id actions work) and flip its status badge
 * from "sending" to "sent". Also registers the real id so the live
 * listener's own eventual 'added' event for this doc is recognized as
 * already-rendered and skipped instead of duplicating the bubble.
 */
function _reconcileSentMessage(localId, realId, msgData) {
  _renderedIds.add(realId);
  const wrap = document.querySelector(`.msg-wrapper[data-doc-id="${CSS.escape(localId)}"]`);
  if (!wrap) return;
  wrap.dataset.docId = realId; // _wireLongPress reads this live, no re-wiring needed
  const statusEl = wrap.querySelector('.msg-status');
  if (statusEl) statusEl.outerHTML = _readStatusBadge(msgData, realId);
}

/** _markMessageFailed — flip a still-pending optimistic bubble into a
 * visibly failed state with a tap-to-retry affordance. */
function _markMessageFailed(localId) {
  const wrap = document.querySelector(`.msg-wrapper[data-doc-id="${CSS.escape(localId)}"]`);
  if (!wrap) return;
  wrap.classList.add('send-failed');
  const statusEl = wrap.querySelector('.msg-status');
  if (statusEl) {
    statusEl.outerHTML = '<span class="msg-status msg-status-failed" title="Not sent — tap to retry">!</span>';
  }
  // Bind tap-to-retry ONCE per bubble. This function runs again after every failed
  // (auto-)retry; re-binding each time stacked handlers, so one tap fired several sends.
  if (wrap.dataset.retryBound) return;
  wrap.dataset.retryBound = '1';
  const retry = () => { if (wrap.classList.contains('send-failed')) _retrySendFailed(localId); };
  wrap.querySelector('.msg-bubble')?.addEventListener('click', retry);
  wrap.addEventListener('click', ev => { if (ev.target.closest?.('.msg-status-failed')) retry(); });
}

/** _retrySendFailed — re-attempts sending a failed optimistic message
 * using its original (already-encrypted) payload, no re-encryption needed. */
/** Write `data` at a PRE-CHOSEN document, at most once. On a retry the earlier attempt may have reached the server even
 *  though we never saw the acknowledgement — if the document is already there the message WAS sent, so do not write again. */
async function _setOnce(ref, data, isRetry) {
  if (isRetry) {
    let snap = null;
    try { snap = await ref.get(); } catch { /* offline/unreadable → fall through and try to write */ }
    if (snap && snap.exists) return ref;
  }
  await ref.set(data);
  return ref;
}

function _retrySendFailed(localId) {
  const wrap = document.querySelector(`.msg-wrapper[data-doc-id="${CSS.escape(localId)}"]`);
  const msgData = _pendingMsgPayloads.get(localId);
  if (!wrap || !msgData || !state.roomCode || !db) return;

  wrap.classList.remove('send-failed');
  const statusEl = wrap.querySelector('.msg-status');
  if (statusEl) statusEl.outerHTML = '<span class="msg-status msg-status-pending" title="Sending…">Sending…</span>';

  msgData.createdAt = ts_now(); // refresh — the old sentinel already failed once
  const _ref = _pendingMsgRefs.get(localId) || db.collection('rooms').doc(state.roomCode).collection('messages').doc();
  _pendingMsgRefs.set(localId, _ref);
  _setOnce(_ref, msgData, true)
    .then(ref => {
      _pendingMsgPayloads.delete(localId);
      _pendingMsgRefs.delete(localId);
      _sendAutoRetries.delete(localId);
      _pendingByTs.delete(msgData.ts);
      _reconcileSentMessage(localId, ref.id, msgData);
    })
    .catch(e => _handleSendFailure(localId, state.roomCode, e));
}
const _sysRecent = new Map();   // room|uid|text -> last time it was sent
async function sendSys(text, roomCodeOverride, meOverride, opts = {}) {
  // Optional overrides let callers running after global `state` has been
  // cleared (e.g. background leave-room cleanup) still send correctly —
  // see handleLogout / _handoffAdminRole.
  const _roomCode = roomCodeOverride || state.roomCode;
  const _me       = meOverride || state.me;
  if (!_roomCode || !_me?.id) return;
  // The same notice for the same person in the same room within a few seconds is one event reported twice (a double
  // tap, a retried handler), not two events.
  const _sysKey = _roomCode + '\u0000' + _me.id + '\u0000' + text, _sysNow = Date.now();
  if (_sysNow - (_sysRecent.get(_sysKey) || 0) < 5000) return;
  _sysRecent.set(_sysKey, _sysNow);
  if (_sysRecent.size > 50) for (const [k, t] of _sysRecent) if (_sysNow - t > 5000) _sysRecent.delete(k);
  const _sts  = Date.now();
  const _senc = await enc(text, _roomCode, _me.id);
  // senderId required by Firestore rules (hasAll check on messages create)
  await db.collection('rooms').doc(_roomCode).collection('messages').add({
    type:      'system',
    enc:       _senc,
    senderId:  _me.id,   // ← required by security rules
    createdAt: ts_now(),
    ts:        _sts,
    silent:    !!opts.silent,
    icon:      opts.icon || null,
  }).catch(() => {});

  // Also mirror this notice into the durable audit log (see _logModeration
  // below), so room history — created, joined, rejoined, left, key
  // rotations, management-mode changes, … — survives the room's normal
  // message TTL/expiry sweep instead of vanishing along with the chat
  // bubble above, which is just as ephemeral as any other message. Skipped
  // when the caller already writes its own richer, structured entry right
  // after calling sendSys (promote/demote/block all do) so the same event
  // doesn't show up twice in the log.
  if (!opts.skipAuditLog) {
    db.collection('rooms').doc(_roomCode).collection('auditLog').add({
      action:    'note',
      actorUid:  _me.id,
      actorName: _me.name || '',
      text,
      createdAt: ts_now(),
    }).catch(() => {});
  }
}

// ─── Moderation audit log ────────────────────────────────────────────────────
// Durable, admin/manager-visible record of moderation actions — distinct
// from the ephemeral sendSys() chat notice some of these also post (which is
// broadcast to everyone, has no fixed action/actor/target shape, and is
// subject to the room's normal message TTL/cleanup like any other message).
// firestore.rules forbids update/delete entirely on this subcollection, so
// once written an entry can't be edited or hidden later — including by the
// admin who performed the action. Best-effort: a failed write never blocks
// the moderation action itself, since this is a record of what happened,
// not a gate on whether it's allowed to happen.
async function _logModeration(action, targetUid, targetName) {
  if (!state.roomCode || !state.me?.id) return;
  try {
    await db.collection('rooms').doc(state.roomCode).collection('auditLog').add({
      action,                              // 'blocked' | 'declined' | 'promoted' | 'demoted' | 'msg_deleted'
      actorUid:   state.me.id,
      actorName:  state.me.name || '',
      targetUid:  targetUid  || null,       // a message id for 'msg_deleted', a member uid otherwise
      targetName: targetName || null,
      createdAt:  ts_now(),
    });
  } catch { /* best-effort — never block the moderation action itself */ }
}

// ─── Read receipts ────────────────────────────────────────────────────────────
// Architecture: each message doc gets a `readBy` sub-map {uid: timestamp}.
// We batch-write receipts every 1.5s to avoid per-message Firestore writes.
// Senders watch `patchMsg` which detects readBy changes and updates the ✓✓ UI.

let _ackedIds = new Set();

function _queueReadAck(docId) {
  if (!docId || !state.me?.id || _ackedIds.has(docId)) return;
  _pendingReadAcks.add(docId);
  if (_readReceiptTimer) return; // already scheduled
  _readReceiptTimer = setTimeout(_flushReadAcks, 1500);
}

async function _flushReadAcks() {
  _readReceiptTimer = null;
  if (!_pendingReadAcks.size || !state.roomCode || !state.me) return;
  // Bug fix: this used to .clear() the ENTIRE queue up front but only ever
  // batch-write the first 50 of it — anything beyond 50 pending receipts
  // (easy to hit for a new member catching up on 100 history messages) was
  // silently discarded and those messages would never show as read. Now we
  // only remove the ids we're actually about to write, and re-schedule a
  // follow-up flush for whatever's left over.
  const ids = [..._pendingReadAcks].slice(0, 50);
  ids.forEach(id => _pendingReadAcks.delete(id));

  // Batch write — max 499 ops per Firestore batch, but we cap at 50 receipts/flush
  const batch = db.batch();
  let count = 0;
  for (const docId of ids) {
    const ref = db.collection('rooms').doc(state.roomCode)
                  .collection('messages').doc(docId);
    batch.update(ref, { [`readBy.${state.me.id}`]: Date.now() });
    count++;
  }
  ids.forEach(id => _ackedIds.add(id));
  if (count) batch.commit().catch(() => { ids.forEach(id => _ackedIds.delete(id)); });

  if (_pendingReadAcks.size && !_readReceiptTimer) {
    _readReceiptTimer = setTimeout(_flushReadAcks, 300);
  }
}

// Mark all visible messages in the viewport as read
let _readScanTimer = null;
function _markVisibleAsRead() {
  if (_readScanTimer) return;
  _readScanTimer = setTimeout(() => { _readScanTimer = null; _scanVisibleForReads(); }, 150);
}

function _scanVisibleForReads() {
  if (!state.roomCode || !state.me || document.hidden) return;
  const area = $('messages-area');
  if (!area) return;
  const areaRect = area.getBoundingClientRect();
  const kids = area.children;
  for (let i = kids.length - 1; i >= 0; i--) {
    const w = kids[i];
    if (!w.dataset.docId || !w.classList.contains('msg-wrapper')) continue;
    const rect = w.getBoundingClientRect();
    if (rect.height === 0) continue;
    if (rect.bottom <= areaRect.top) break;
    if (w.dataset.senderId === state.me.id) continue;
    if (rect.top < areaRect.bottom) _queueReadAck(w.dataset.docId);
  }
}

// Render read-receipt badge on a sent message
function _renderReadBadge(wrapEl, readBy) {
  if (!wrapEl || !wrapEl.classList.contains('sent')) return;
  const statusEl = wrapEl.querySelector('.msg-status');
  if (!statusEl) return;
  // Filter out own UID and message sender — count other readers
  const senderId = wrapEl.dataset.senderId || '';
  const allReaders = Object.keys(readBy || {}).filter(uid => uid !== senderId);
  if (allReaders.length === 0) {
    statusEl.textContent = '✓';
    statusEl.title = 'Sent';
    statusEl.classList.remove('msg-status-read');
  } else {
    statusEl.textContent = '✓✓';
    statusEl.title = `Read by ${allReaders.length} member${allReaders.length > 1 ? 's' : ''}`;
    statusEl.classList.add('msg-status-read');
  }
}
// ─────────────────────────────────────────────────────────────────────────────


function handleKey(e) {
  // Escape closes mention dropdown or search
  if (e.key === 'Escape') {
    if (_mentionActive) { e.preventDefault(); hideMentionDropdown(); return; }
    if (_searchActive)  { toggleSearch(); return; }
  }
  // Tab selects first mention
  if (e.key === 'Tab' && _mentionActive) {
    e.preventDefault();
    const first = $('mention-dropdown')?.querySelector('.mention-item');
    if (first) first.dispatchEvent(new Event('mousedown'));
    return;
  }
  // Enter behaviour is controlled by the enterToSend pref (Settings toggle).
  // ON (default): Enter sends the message; Shift+Enter inserts a newline instead.
  // OFF: Enter = newline (textarea default — nothing to intercept); send = button only.
  if (e.key === 'Enter' && state.prefs.enterToSend && !e.shiftKey) {
    e.preventDefault();
    sendMessage();
  }
}

// Unsent text is PLAINTEXT. It lives in sessionStorage (gone when the tab closes), never localStorage, which would
// keep it on the device indefinitely in an E2EE app — see docs/IDEAS.md "Draft recovery per room".
const _DRAFT_KEY = 'miut_drafts';
const _DRAFT_MAX = 20; // bounded — most-recently-edited rooms only, never unbounded growth
let _draftSaveTimer = null;

function _readDrafts() {
  try { return JSON.parse(sessionStorage.getItem(_DRAFT_KEY) || '{}') || {}; } catch { return {}; }
}

/**
 * Debounced (400ms) per-room draft save, so a typed-but-unsent message
 * survives a reload, a tab close, or switching rooms — not lost the way a
 * browser's native "leave page" behavior would lose it. Keyed by room code,
 * capped to the _DRAFT_MAX most recently touched rooms so a person who
 * passes through many rooms over time doesn't grow this unboundedly.
 */
function _saveDraftDebounced() {
  clearTimeout(_draftSaveTimer);
  _draftSaveTimer = setTimeout(() => {
    // Skip while editing an existing message — the compose box is reused
    // for that, and edit-in-progress text is not a draft of a new message;
    // saving it here would let an abandoned/cancelled edit reappear later
    // as if it were one.
    if (!state.roomCode || _editingDocId) return;
    const text = $('msg-input')?.value || '';
    try {
      const all = _readDrafts();
      if (text) all[state.roomCode] = { text, ts: Date.now() };
      else delete all[state.roomCode];
      const keys = Object.keys(all);
      if (keys.length > _DRAFT_MAX) {
        keys.sort((a, b) => (all[a].ts || 0) - (all[b].ts || 0));
        for (let i = 0; i < keys.length - _DRAFT_MAX; i++) delete all[keys[i]];
      }
      sessionStorage.setItem(_DRAFT_KEY, JSON.stringify(all));
    } catch {}
  }, 400);
}

/** Restores this room's saved draft into the compose box, if any — called
 *  once on room entry. Resizes the box and updates the send-button state
 *  to match (same visual effect as handleTyping()), but deliberately does
 *  NOT go through handleTyping() itself: that also broadcasts a "typing…"
 *  write, and a restored draft the person hasn't actually touched yet
 *  shouldn't announce them as typing to everyone else in the room. */
function _restoreDraft() {
  if (!state.roomCode) return;
  const saved = _readDrafts()[state.roomCode];
  const input = $('msg-input');
  if (!saved?.text || !input) return;
  input.value = saved.text;
  input.style.height = 'auto';
  input.style.height = Math.min(input.scrollHeight, 120) + 'px';
  updateActionBtn();
}

/** Clears this room's saved draft — called once its text is actually sent. */
function _clearDraft() {
  if (!state.roomCode) return;
  try {
    const all = _readDrafts();
    if (all[state.roomCode]) { delete all[state.roomCode]; sessionStorage.setItem(_DRAFT_KEY, JSON.stringify(all)); }
  } catch {}
}

function handleTyping(el) {
  el.style.height = 'auto';
  el.style.height = Math.min(el.scrollHeight, 120) + 'px';
  handleMentionInput(el);
  updateActionBtn();
  if (!state.roomCode || !state.me) return;
  if (_onlineCount <= 1) return;

  const now = Date.now();
  if (!_isTyping || now - _lastTypeWrite >= CONFIG.TYPING_WRITE_MS) {
    _isTyping = true;
    _lastTypeWrite = now;
    db.collection('rooms').doc(state.roomCode).collection('typing').doc(state.me.id)
      .set({ name: state.me.name, ts: now }).catch(() => {});
  }
  clearTimeout(_typingTimer);
  _typingTimer = setTimeout(clearMyTyping, CONFIG.TYPING_IDLE_MS);
}

function clearMyTyping() {
  clearTimeout(_typingTimer);
  if (!_isTyping) return;
  _isTyping = false;
  if (state.roomCode && state.me) {
    db.collection('rooms').doc(state.roomCode).collection('typing').doc(state.me.id)
      .delete().catch(() => {});
  }
}




let _replyTo = null;  // { senderName, text, docId }

function setReply(senderName, text, docId, mediaType, fileName) {
  _replyTo = { senderName, text, docId, mediaType, fileName };
  const bar   = $('reply-bar');
  const rname = $('reply-sender');
  const rtext = $('reply-preview');
  if (!bar) return;
  rname.textContent = senderName;

  if (mediaType === 'image') {
    rtext.innerHTML = `<span class="rq-media-inline"><svg viewBox="0 0 20 20" fill="none" width="12" height="12"><path d="M2 7a2 2 0 012-2h.5l1-2h5l1 2H17a2 2 0 012 2v8a2 2 0 01-2 2H4a2 2 0 01-2-2V7z" stroke="currentColor" stroke-width="1.4"/><circle cx="10" cy="11" r="2.5" stroke="currentColor" stroke-width="1.4"/></svg> Photo</span>`;
  } else if (mediaType === 'video') {
    rtext.innerHTML = `<span class="rq-media-inline"><svg viewBox="0 0 20 20" fill="none" width="12" height="12"><rect x="2" y="5" width="12" height="10" rx="1.5" stroke="currentColor" stroke-width="1.4"/><path d="M14 9l4-2v6l-4-2V9z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/></svg> Video</span>`;
  } else if (mediaType === 'file') {
    const isPdf = (fileName || '').toLowerCase().endsWith('.pdf');
    const label = isPdf ? 'PDF' : 'File';
    const fname = fileName ? ': ' + (fileName.length > 22 ? fileName.slice(0, 22) + '…' : fileName) : '';
    rtext.innerHTML = `<span class="rq-media-inline"><svg viewBox="0 0 20 20" fill="none" width="12" height="12"><path d="M4 4a2 2 0 012-2h5l5 5v9a2 2 0 01-2 2H6a2 2 0 01-2-2V4z" stroke="currentColor" stroke-width="1.4"/><path d="M11 2v5h5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg> ${esc(label)}${esc(fname)}</span>`;
  } else if (mediaType === 'voice') {
    rtext.innerHTML = `<span class="rq-media-inline">${_MIUT_RQ_ICONS.voice} Voice message</span>`;
  } else if (mediaType === 'sketch') {
    rtext.innerHTML = `<span class="rq-media-inline">${_MIUT_RQ_ICONS.sketch} Sketch</span>`;
  } else if (mediaType === 'poll') {
    rtext.innerHTML = `<span class="rq-media-inline">${_MIUT_RQ_ICONS.poll} Poll</span>`;
  } else if (mediaType === 'location') {
    rtext.innerHTML = `<span class="rq-media-inline">${_MIUT_RQ_ICONS.location} Location</span>`;
  } else {
    const shown = maskSpoilers(text);
    rtext.textContent = shown.length > 80 ? shown.slice(0, 80) + '…' : shown;
  }

  bar.style.display = 'flex';
  requestAnimationFrame(() => bar.classList.add('visible'));
  $('msg-input')?.focus();
}

// Small inline icons shared by the reply-compose preview (setReply, above)
// and the quoted-reply rendered inside an already-sent message (renderMsg's
// replyTo.mediaType switch, below) — kept in one place so both stay in sync.
const _MIUT_RQ_ICONS = {
  voice:    '<svg viewBox="0 0 20 20" fill="none" width="12" height="12"><path d="M10 3a2.4 2.4 0 00-2.4 2.4v4.8a2.4 2.4 0 004.8 0V5.4A2.4 2.4 0 0010 3z" stroke="currentColor" stroke-width="1.4"/><path d="M5.6 9.8a4.4 4.4 0 008.8 0M10 14.2v2" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>',
  sketch:   '<svg viewBox="0 0 20 20" fill="none" width="12" height="12"><path d="M4 16l.7-2.8L13.4 4.6a1.3 1.3 0 011.9 0l.9.9a1.3 1.3 0 010 1.9L7.5 16l-3.5.7z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/></svg>',
  poll:     '<svg viewBox="0 0 20 20" fill="none" width="12" height="12"><path d="M5 15v-3M10 15V7M15 15v-6" stroke="currentColor" stroke-width="1.5" stroke-linecap="round"/><path d="M3 17h14" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg>',
  location: '<svg viewBox="0 0 20 20" fill="none" width="12" height="12"><path d="M10 17s5-4.5 5-8.3A5 5 0 000 8.7C0 12.5 5 17 5 17z" stroke="currentColor" stroke-width="1.4" transform="translate(5)"/></svg>',
};
// sw-bridge.js (a separate <script>) calls this from the notification
// "Reply" action to set up the same quoted-reply bar as swiping a bubble
// does — see the window.state/window.db comment earlier in this file for
// why it must be reached through an explicit window.* property rather
// than sw-bridge.js calling the bare `setReply` name directly: esbuild's
// per-file --minify-identifiers would be free to rename this declaration
// inside app.min.js alone, since it has no idea sw-bridge.js also calls
// it by that exact name, silently breaking the cross-file call in the
// actual deployed build even though it'd look fine un-minified.
window.setReply = setReply;

function clearReply() {
  // If editing, cancel the edit
  if (_editingDocId) { cancelEdit(); return; }
  _replyTo = null;
  const bar = $('reply-bar');
  if (!bar) return;
  bar.classList.remove('visible');
  setTimeout(() => { bar.style.display = 'none'; }, 250);
}

let _memberNames  = [];      // tracked for @mention autocomplete
let _editingDocId = null;    // docId of message currently being edited
let _editingWrap  = null;
let _editingTs    = 0;       // original message timestamp (for 2-min window)
let _editTimer    = null;    // setInterval for the countdown display
let _mentionActive = false;
let _mentionStart  = -1;
let _searchActive  = false;

/**
 * _readStatusBadge — builds the ✓ / ✓✓ span for sent messages.
 * Reads readBy map safely; never throws.
 * docId is checked for the 'local_' prefix used by optimistic sends —
 * those get a pending indicator instead of a real read/sent status
 * until the server ack reconciles them (see sendMessage / _reconcileSentMessage).
 */
function _readStatusBadge(data, docId) {
  if (docId && String(docId).startsWith('local_')) {
    return '<span class="msg-status msg-status-pending" title="Sending…">Sending…</span>';
  }
  try {
    const readBy  = data.readBy || {};
    const sender  = data.senderId || '';
    const readers = Object.keys(readBy).filter(uid => uid !== sender && uid !== state.me?.id);
    // Also count if any uid other than sender has read
    const allReaders = Object.keys(readBy).filter(uid => uid !== sender);
    const hasRead = allReaders.length > 0;
    const cls   = hasRead ? ' msg-status-read' : '';
    const title = hasRead ? `Read by ${allReaders.length} member${allReaders.length !== 1 ? 's' : ''}` : 'Sent';
    const tick  = hasRead ? '✓✓' : '✓';
    return `<span class="msg-status${cls}" title="${title}">${tick}</span>`;
  } catch { return '<span class="msg-status">✓</span>'; }
}

// ─── Transient-decrypt self-heal ─────────────────────────────────────────────
// dec() already does ONE same-tick retry (re-fetching the room's salt) when
// a text message fails to decrypt, but that only fixes a stale _roomSalt —
// it can't fix a decrypt that failed because the crypto worker, key cache,
// or WebCrypto subsystem simply wasn't ready yet on this exact tick (a real
// possibility right after a refresh, when a burst of messages decrypt at
// once). Previously there was no second chance at all: renderMsg marked the
// docId in _renderedIds the moment it rendered ANYTHING, including the
// literal string "[encrypted]", so a one-off transient failure became
// permanent for the rest of the tab's life even though the ciphertext was
// perfectly fine and would have decrypted correctly on the very next try.
// This retries the SAME ciphertext a few times with real delays in between
// (giving the environment time to actually change) and patches the bubble
// in place the moment it succeeds — so "[encrypted]" now means "still
// failing after ~23s of retries", not "failed once, ever."
const _DECRYPT_RETRY_DELAYS_MS = [2000, 6000, 15000];
function _scheduleDecryptRetry(wrap, data, docId, onHealed) {
  let attempt = 0;
  const tryOnce = async () => {
    if (!wrap.isConnected) return; // bubble was removed (deleted, room left) — nothing to patch
    let text;
    try { text = await dec(data.enc, state.roomCode, data.senderId); } catch { text = '[encrypted]'; }
    if (text !== '[encrypted]') text = (await _screenIncomingText(text, docId, data.senderId)).text;
    if (text !== '[encrypted]') {
      const bubbleEl = wrap.querySelector('.msg-bubble');
      if (bubbleEl) {
        const editedTag = data.edited ? '<span class="msg-edited"> ✎</span>' : '';
        bubbleEl.innerHTML = renderTextContent(text) + editedTag;
      }
      onHealed?.(text);
      _log('debug', `[MIUT decrypt] self-healed a transient [encrypted] bubble for ${docId} on retry ${attempt + 1}`);
      return;
    }
    if (attempt < _DECRYPT_RETRY_DELAYS_MS.length - 1) {
      attempt++;
      setTimeout(tryOnce, _DECRYPT_RETRY_DELAYS_MS[attempt]);
    } else {
      _log('warn', `[MIUT decrypt] bubble ${docId} still "${text}" after ${attempt + 1} retries over ~23s — likely a genuinely wrong key, not a transient race`);
    }
  };
  setTimeout(tryOnce, _DECRYPT_RETRY_DELAYS_MS[0]);
}

/* A document is drawn once. Several paths can reach the same doc (cache, history, live listener, optimistic send,
 * re-subscribe after an error); each is guarded by _renderedIds, but those checks happen before an await and a few
 * paths set the id only after it, so two of them could still both draw it. This is the last line: if a bubble for
 * this document id is already on screen, or is being drawn right now, do nothing. */
const _renderInFlight = new Set();
export async function renderMsg(data, docId, insertBeforeEl, renderOpts = {}) {
  const id = docId ? String(docId) : '';
  const isPiece = !data?._assembled && (data?.type === 'chunk' || (data?.groupId && data?.chunkOf > 1));
  if (!id || id.startsWith('local_') || isPiece) return _renderMsgImpl(data, docId, insertBeforeEl, renderOpts);
  if (_renderInFlight.has(id)) return;
  const area = $('messages-area');
  if (area && area.querySelector(`[data-doc-id="${CSS.escape(id)}"]`)) return;
  _renderInFlight.add(id);
  try { return await _renderMsgImpl(data, docId, insertBeforeEl, renderOpts); }
  finally { _renderInFlight.delete(id); }
}

async function _renderMsgImpl(data, docId, insertBeforeEl, renderOpts = {}) {
  if (data?.readBy && state.me?.id && data.readBy[state.me.id]) _ackedIds.add(docId);
  const area = $('messages-area'); if (!area) return;

  // Hide the empty-room welcome/skeleton state as soon as ANY message
  // renders. This used to live only in the live-listener's docChanges
  // handler, which the optimistic-send path (sendMessage calling this
  // directly) never went through — sending your own first message into an
  // empty room left the welcome banner's space still reserved above it,
  // which combined with the mobile keyboard shrinking the visible
  // viewport could push that first message up behind the header, out of
  // view. Centralizing it here means every caller gets it for free.
  $('msg-skeleton')  && ($('msg-skeleton').style.display  = 'none');
  $('room-welcome')  && ($('room-welcome').style.display  = 'none');

  if (!data._assembled && (data.type === 'chunk' || (data.groupId && data.chunkOf > 1))) {
    try { (await _loadFileTransfer()).assembleChunk(data, docId); } catch (e) { _log('error', '[MIUT] chunk assemble unavailable:', e?.message || e); }
    return;
  }

  const isMine = data.senderId === state.me?.id;
  // "Fresh" = either a message actually arriving live right now (the real-time
  // docChanges 'added' handler, same flag used for the system-message toast
  // above) or our own just-sent optimistic bubble (fixed-format 'local_...'
  // id, minted a few lines up in sendMessage before the Firestore round
  // trip) — never a history/backfill load, which would otherwise replay the
  // decrypt animation across an entire reopened room.
  const isFresh = renderOpts.live === true || (!!docId && String(docId).startsWith('local_'));

  if (data.type === 'system') {
    const div = document.createElement('div');
    // Key-rotation / admin-promote-demote / block / member-management-mode
    // events are "silent": still given a DOM node (so the message-TTL sweep
    // below still finds and cleans them up like any other message) but
    // hidden from the chat thread itself via .msg-system-silent — they're
    // reviewable in the room's Audit Log instead. Join/rejoin/leave/create
    // stay visible exactly as before.
    div.className = 'msg-system' + (data.silent ? ' msg-system-silent' : '');
    // data-ts/data-doc-id so _runExpirySweep (message TTL) can find and
    // delete this too — without these, system messages ("X joined",
    // "Key rotated", etc.) were completely invisible to that selector and
    // never got cleaned up even after every regular message had vanished
    // under the same TTL, silently outliving the "vanish" promise.
    div.dataset.docId = docId || '';
    div.dataset.ts    = String(_createdMs(data) || data.ts || '');
    // Always decrypt — never render the raw enc field as plaintext.
    // This blocks injected system messages via direct Firestore REST writes
    // (Attack 4): an injected message without the room code will fail
    // AES-GCM auth tag verification and render as '[encrypted]'.
    const text = await dec(data.enc, state.roomCode, data.senderId);
    div.innerHTML = `<span>${esc(text)}</span>`;
    _placeMsg(area, div, data, insertBeforeEl);
    // Only a message actually arriving live (the real-time docChanges
    // 'added' handler, not a history/cache load or our own optimistic
    // send) toasts — otherwise reopening a room would replay a toast for
    // every system notice in its history. Silent events still get a toast
    // (that's the whole point of "silent" — reviewable but out of the
    // chat flow, not invisible), just no permanent chat bubble.
    if (renderOpts.live && !isMine) {
      toast(text, '', data.icon || (data.silent ? 'dot' : 'user'));
    }
    return;
  }

  const wrap = document.createElement('div');
  wrap.className    = `msg-wrapper ${isMine ? 'sent' : 'received'}`;
  wrap.dataset.docId    = docId || '';
  wrap.dataset.senderId = data.senderId || '';
  wrap.dataset.ts       = String(_createdMs(data) || data.ts || '');
  wrap.dataset.type     = data.type || 'text';
  wrap.dataset.fileName = data.fileName || '';
  wrap.dataset.groupId  = data.groupId || ''; // needed so TTL expiry can clean up ALL chunks of a large file, not just this one doc — see _runExpirySweep
  // Long-press to select (runs once per element)
  if (docId && !wrap.dataset.lpWired) { wrap.dataset.lpWired='1'; _wireLongPress(wrap, docId); }

  // Already-deleted message (e.g. a new member loading history that
  // includes a message someone deleted before they joined) — render the
  // tombstone directly. Its enc/encData is stripped server-side by
  // _softDeleteRemote, so there's nothing to decrypt or build a real
  // bubble from; skip straight past all the type-specific branches below.
  if (data.deleted) {
    wrap.classList.add('deleted');
    wrap.innerHTML = `
      <div class="msg-bubble-wrap">
        <div class="msg-bubble"><span class="msg-deleted-text">This message was deleted</span></div>
      </div>`;
    _placeMsg(area, wrap, data, insertBeforeEl);
    return;
  }

  // Decoded text (used for reply preview)
  // `let` (not `const`) — a transient decrypt failure below schedules a
  // retry that reassigns this once it self-heals, and the reply/react
  // handlers wired further down close over this same binding, so they see
  // the healed text too instead of staying stuck quoting "[encrypted]".
  let plainText = data.type === 'text' ? await dec(data.enc, state.roomCode, data.senderId) : null;
  if (plainText) plainText = (await _screenIncomingText(plainText, docId, data.senderId)).text;

  let bubble = '';
  let replyQuote = '';

  // Render quoted reply if this message has one
  if (data.replyTo) {
    let rqContent = '';
    if (data.replyTo.deleted) {
      rqContent = `<div class="rq-text rq-deleted">This message was deleted</div>`;
    } else {
    const mt = data.replyTo.mediaType;
    if (mt === 'image') {
      rqContent = `<div class="rq-media"><svg viewBox="0 0 20 20" fill="none" width="12" height="12"><path d="M2 7a2 2 0 012-2h.5l1-2h5l1 2H17a2 2 0 012 2v8a2 2 0 01-2 2H4a2 2 0 01-2-2V7z" stroke="currentColor" stroke-width="1.4"/><circle cx="10" cy="11" r="2.5" stroke="currentColor" stroke-width="1.4"/></svg> Photo</div>`;
    } else if (mt === 'video') {
      rqContent = `<div class="rq-media"><svg viewBox="0 0 20 20" fill="none" width="12" height="12"><rect x="2" y="5" width="12" height="10" rx="1.5" stroke="currentColor" stroke-width="1.4"/><path d="M14 9l4-2v6l-4-2V9z" stroke="currentColor" stroke-width="1.4" stroke-linejoin="round"/></svg> Video</div>`;
    } else if (mt === 'file') {
      const isPdf = (data.replyTo.fileName || '').toLowerCase().endsWith('.pdf');
      const label = isPdf ? 'PDF' : 'File';
      const fname = data.replyTo.fileName ? ': ' + esc(data.replyTo.fileName.length > 20 ? data.replyTo.fileName.slice(0, 20) + '…' : data.replyTo.fileName) : '';
      rqContent = `<div class="rq-media"><svg viewBox="0 0 20 20" fill="none" width="12" height="12"><path d="M4 4a2 2 0 012-2h5l5 5v9a2 2 0 01-2 2H6a2 2 0 01-2-2V4z" stroke="currentColor" stroke-width="1.4"/><path d="M11 2v5h5" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/></svg> ${label}${fname}</div>`;
    } else if (mt === 'voice') {
      rqContent = `<div class="rq-media">${_MIUT_RQ_ICONS.voice} Voice message</div>`;
    } else if (mt === 'sketch') {
      rqContent = `<div class="rq-media">${_MIUT_RQ_ICONS.sketch} Sketch</div>`;
    } else if (mt === 'poll') {
      rqContent = `<div class="rq-media">${_MIUT_RQ_ICONS.poll} Poll</div>`;
    } else if (mt === 'location') {
      rqContent = `<div class="rq-media">${_MIUT_RQ_ICONS.location} Location</div>`;
    } else {
      // Plain text (or an older message whose mediaType wasn't recorded) —
      // enc here is the quoted message's own TEXT payload, never poll/
      // location's structured JSON (those are handled above), so a plain
      // dec() is correct and safe only in this branch.
      const qText = data.replyTo.enc ? (await _screenIncomingText(await dec(data.replyTo.enc, state.roomCode, data.senderId))).text : '';
      const qShown = maskSpoilers(qText);
      rqContent = `<div class="rq-text">${esc(qShown.length > 60 ? qShown.slice(0, 60) + '…' : qShown)}</div>`;
    }
    }
    replyQuote = `
      <div class="reply-quote" data-goto="${esc(data.replyTo.docId || '')}">
        <div class="rq-sender">${esc(data.replyTo.senderName || '')}</div>
        ${rqContent}
      </div>`;
  }

  if (data.type === 'text') {
    bubble = renderTextContent(plainText) + (data.edited ? '<span class="msg-edited"> ✎</span>' : '');
  } else if (data.type === 'image' || data.type === 'video' || data.type === 'file' || data.type === 'voice' || data.type === 'sketch') {
    if (data.encData) {
      const uid = 'med_' + (data.ts||Date.now()) + '_' + Math.random().toString(36).slice(2,5);
      bubble = buildMediaPlaceholder(uid, data);
      // Lazy decrypt: only run when placeholder scrolls into view
      _lazyDecrypt(uid, data);
    } else {
      bubble = `<div class="msg-media-err">Media unavailable</div>`;
    }
  } else if (data.type === 'poll') {
    try {
      const parsed = JSON.parse(await dec(data.enc, state.roomCode, data.senderId));
      bubble = _renderPollBody(docId, parsed.q, parsed.o, data.votes);
    } catch { bubble = `<div class="msg-media-err">Poll unavailable</div>`; }
  } else if (data.type === 'location') {
    try {
      const parsed = JSON.parse(await dec(data.enc, state.roomCode, data.senderId));
      bubble = _renderLocationBody(parsed.lat, parsed.lng, data, isMine, docId);
    } catch { bubble = `<div class="msg-media-err">Location unavailable</div>`; }
  }

  const senderLine = !isMine
    ? `<div class="msg-sender" style="color:${esc(data.senderColor||'#4ecdc4')}">${esc(data.senderName||'')}</div>`
    : '';

  // Reply icon (shows on hover/touch)
  const replyBtn = `<button class="msg-reply-btn" aria-label="Reply" tabindex="-1">
    <svg viewBox="0 0 20 20" fill="none" width="14" height="14">
      <path d="M8 5L4 9l4 4M4 9h8a4 4 0 010 8h-2" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
    </svg>
  </button>`;

  // Emoji react button
  const reactBtn = `<button class="msg-reply-btn msg-react-btn" aria-label="React" tabindex="-1">
    <svg viewBox="0 0 20 20" fill="none" width="14" height="14">
      <circle cx="10" cy="10" r="7.5" stroke="currentColor" stroke-width="1.5"/>
      <path d="M7 12c.5 1.5 5.5 1.5 6 0" stroke="currentColor" stroke-width="1.4" stroke-linecap="round"/>
      <circle cx="7.8" cy="8.5" r="1" fill="currentColor"/>
      <circle cx="12.2" cy="8.5" r="1" fill="currentColor"/>
    </svg>
  </button>`;

  wrap.innerHTML = `
    <div class="msg-swipe-wrapper">
      <div class="msg-reply-indicator">
        <svg viewBox="0 0 20 20" fill="none" width="18" height="18">
          <path d="M8 5L4 9l4 4M4 9h8a4 4 0 010 8h-2" stroke="var(--teal)" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/>
        </svg>
      </div>
      <div class="msg-bubble-wrap">
        ${!isMine ? `<div class="msg-small-avatar" style="background:${esc(data.senderColor||'#4ecdc4')}">${esc(initials(data.senderName||'?'))}</div>` : ''}
        <div class="msg-inner">
          ${senderLine}
          ${replyQuote}
          <div class="msg-bubble">${bubble}</div>
          <div class="msg-meta">
            <span class="msg-time-sm">${fmtTime(data.ts)}</span>
            ${isMine ? _readStatusBadge(data, docId) : ''}
          </div>
          <div class="msg-reactions" data-rid="${esc(docId || '')}"></div>
        </div>
        <div class="msg-actions">
          ${replyBtn}
          ${reactBtn}
        </div>
      </div>
    </div>`;

  // Lazy, non-blocking link preview — see _attachLinkPreview() above.
  if (data.type === 'text' && plainText) _attachLinkPreview(wrap, plainText);

  // Decrypt-reveal animation — only for a message that's genuinely new right
  // now (see isFresh above), and only the text bubble itself (reactions/
  // timestamp/link-preview card are unaffected, since those are siblings of
  // .msg-bubble, not descendants of it).
  if (isFresh && data.type === 'text') {
    const bubbleEl = wrap.querySelector('.msg-bubble');
    _decryptReveal(bubbleEl);
  }

  // Wire reply button — supports text and media messages
  wrap.querySelector('.msg-reply-btn:not(.msg-react-btn)')?.addEventListener('click', e => {
    e.stopPropagation();
    // Toggle: tapping the arrow again on the message you're ALREADY
    // replying to cancels the reply, instead of just re-running setReply
    // on itself — which looked identical on screen and read as "tapping it
    // again doesn't close it".
    if (_replyTo && !_editingDocId && _replyTo.docId === wrap.dataset.docId) {
      clearReply();
      return;
    }
    if (plainText !== null) {
      setReply(data.senderName || 'Someone', plainText, wrap.dataset.docId);
    } else if (data.type && data.type !== 'system') {
      // Every non-text type (image/video/file/voice/sketch/poll/location) —
      // setReply's own mediaType switch (above) knows how to label each one.
      setReply(data.senderName || 'Someone', '', wrap.dataset.docId, data.type, data.fileName);
    }
  });

  // Wire react button
  wrap.querySelector('.msg-react-btn')?.addEventListener('click', e => {
    e.stopPropagation();
    showInlineActions(wrap, wrap.dataset.docId, plainText, data.ts, isMine);
  });

  // Wire reply-quote click → scroll to original message
  wrap.querySelector('.reply-quote[data-goto]')?.addEventListener('click', e => {
    e.stopPropagation();
    scrollToMsg(e.currentTarget.dataset.goto);
  });

  // Long-press → inline action strip (emoji bar + reply + edit + delete)
  // Works on own AND other messages. Delete only shown for own messages.
  {
    const targets = [
      wrap.querySelector('.msg-bubble'),
      wrap.querySelector('.msg-media'),
      wrap.querySelector('.msg-file'),
      wrap.querySelector('.video-thumb'),
    ].filter(Boolean);

    targets.forEach(el => {
      let pressTimer = null;
      let touchDown = false;
      let pressFired = false;
      el.addEventListener('touchstart', () => {
        touchDown = true;
        pressFired = false;
        pressTimer = setTimeout(() => {
          pressTimer = null;
          pressFired = true;
          if (wrap.classList.contains('deleted')) return; // no react/reply/edit on a tombstone
          if (navigator.vibrate) navigator.vibrate(18);
          // This fires mid-hold — the finger is still down — so give
          // showInlineActions a promise that resolves once THIS touch
          // actually lifts, so its close listener isn't armed against the
          // touchend we're about to generate ourselves.
          const releaseP = touchDown ? new Promise(res => {
            const done = () => { touchDown = false; res(); };
            el.addEventListener('touchend', done, { once: true, passive: true });
            el.addEventListener('touchcancel', done, { once: true, passive: true });
          }) : null;
          showInlineActions(wrap, docId, plainText, data.ts, isMine, releaseP);
        }, 480);
      }, { passive: true });
      el.addEventListener('touchend',  () => { touchDown = false; if (pressTimer) { clearTimeout(pressTimer); pressTimer = null; } }, { passive: true });
      el.addEventListener('touchmove', () => { if (pressTimer) { clearTimeout(pressTimer); pressTimer = null; } }, { passive: true });
      el.addEventListener('contextmenu', e => {
        e.preventDefault();
        if (wrap.classList.contains('deleted')) return;
        showInlineActions(wrap, docId, plainText, data.ts, isMine);
      });

      // Double-tap (or double-click) → quick 👍 react, the same gesture
      // most chat apps use. Works off 'click', which fires once for both
      // a real mouse click and a completed tap (the viewport's
      // user-scalable=no/maximum-scale=1.0 already disables the browser's
      // own double-tap-to-zoom, so this sees two clean, separate clicks
      // rather than having the second one swallowed as a zoom gesture).
      // Skips the click that follows a long-press on the same touch —
      // that gesture already did its own thing (opened the action strip).
      let lastTapTs = 0;
      el.addEventListener('click', () => {
        if (pressFired) { pressFired = false; return; }
        const now = Date.now();
        if (now - lastTapTs < 300) {
          lastTapTs = 0;
          if (wrap.classList.contains('deleted')) return;
          if (navigator.vibrate) navigator.vibrate(14);
          toggleReaction(wrap.dataset.docId || docId, '👍');
        } else {
          lastTapTs = now;
        }
      });
    });
  }

  // Render any existing reactions (e.g. loaded from cache)
  if (data.reactions && Object.keys(data.reactions).length > 0) {
    const reactRow = wrap.querySelector('.msg-reactions');
    if (reactRow) renderReactionsInto(reactRow, data.reactions, docId);
  }

  // Swipe-left-to-reply gesture on the bubble
  addSwipeReply(wrap, data, plainText);

  if (data.type === 'poll') {
    wrap.querySelectorAll('.msg-poll-opt').forEach(optEl => {
      optEl.addEventListener('click', () => {
        const current = data.votes?.[state.me?.id];
        votePoll(docId, Number(optEl.dataset.opt), current);
      });
    });
  }
  if (data.type === 'location') {
    wrap.querySelector('.msg-loc-stop-btn')?.addEventListener('click', e => {
      e.preventDefault(); e.stopPropagation();
      stopLiveLocation(docId);
    });
  }

  _placeMsg(area, wrap, data, insertBeforeEl);
  if (data.sig && data.type === 'text') {
    // D3: verify signature after DOM paint (async, non-blocking)
    requestAnimationFrame(() => verifyAndBadge(data, docId));
  }

  if (data.type === 'text') {
    if (plainText === '[encrypted]' && typeof data.enc === 'string' && data.enc.startsWith('x1:')) {
      // Self-heal a transient decrypt failure instead of leaving
      // "[encrypted]" on screen permanently — see _scheduleDecryptRetry's
      // own comment. Only for genuine x1: envelopes that failed decryption;
      // a non-x1: payload was never even attempted (see the legacy branch
      // below) and retrying it would just confirm the same permanent fact.
      _scheduleDecryptRetry(wrap, data, docId, healedText => { plainText = healedText; });
    } else if (
      typeof data.enc === 'string' && data.enc && !data.enc.startsWith('x1:') &&
      docId && !String(docId).startsWith('local_') && db &&
      (isMine || _isAdmin)
    ) {
      // Permanently-undecryptable pre-unification message (see dec()'s own
      // comment — there is no retry or rejoin that fixes this one, the old
      // cipher format itself no longer exists in this codebase). Rather
      // than let it sit forever as clutter nobody can ever read, clean it
      // up now that whoever's looking at it actually has delete rights
      // (their own message, or an admin) — firestore.rules already allows
      // this exact delete. Fire-and-forget; a failed delete just leaves it
      // for next time, same as before this existed.
      db.collection('rooms').doc(state.roomCode).collection('messages').doc(docId).delete()
        .then(() => { wrap.remove(); _renderedIds.delete(docId); })
        .catch(() => {});
    }
  }
}

// ── Lazy decrypt via IntersectionObserver ──────────────────────────────────
// Only decrypts media when the placeholder element enters the viewport.
// Falls back to setTimeout on browsers without IntersectionObserver.
// Use Map to store encData — avoids huge DOM dataset attributes that break large files
export const _lazyDataMap = new Map(); // uid → {encData,mime,type,fileName}

const _lazyIO = typeof IntersectionObserver !== 'undefined'
  ? new IntersectionObserver((entries, obs) => {
      entries.forEach(en => {
        if (!en.isIntersecting) return;
        obs.unobserve(en.target);
        const uid  = en.target.dataset.lazyUid;
        const data = uid && _lazyDataMap.get(uid);
        if (data) {
          _lazyDataMap.delete(uid);
          _loadFileTransfer().then(ft => ft.decryptAndShow(data.encData, data.mime, data.type, data.fileName, uid, { durationSec: data.durationSec })).catch(() => {});
        }
      });
    }, { rootMargin: '400px' })  // pre-load 400px ahead
  : null;

function _lazyDecrypt(uid, data) {
  const _do = () => {
    _log('debug', '[MIUT media] decrypting now (poll gave up or no IntersectionObserver):', uid, { type: data.type, hasEncData: !!data.encData });
    _loadFileTransfer().then(ft => ft.decryptAndShow(data.encData, data.mime || 'application/octet-stream', data.type, data.fileName, uid, { durationSec: data.durationSec })).catch(() => {});
  };
  if (!data.encData) {
    _log('warn', '[MIUT media] _lazyDecrypt called with no encData at all — this message will show "Media unavailable":', uid, data);
  }
  if (!_lazyIO) { setTimeout(_do, 60); return; }
  // Store in Map (NOT dataset) to avoid attribute size limits on large base64
  _lazyDataMap.set(uid, {
    encData:     data.encData || '',
    mime:        data.mime    || 'application/octet-stream',
    type:        data.type    || 'file',
    fileName:    data.fileName || '',
    durationSec: data.durationSec, // voice notes only — see decryptAndShow's 'voice' branch
  });
  // Poll until placeholder DOM element exists, then observe
  let tries = 0;
  const poll = setInterval(() => {
    const el = document.getElementById(uid);
    if (el) {
      clearInterval(poll);
      el.dataset.lazyUid = uid; // tiny marker only
      _lazyIO.observe(el);
      _log('debug', '[MIUT media] placeholder found, now observing for scroll-into-view:', uid);
    }
    if (++tries > 40) {
      clearInterval(poll);
      _lazyDataMap.delete(uid);
      // This used to silently fall back with no trace of WHY the poll gave
      // up — if the placeholder element genuinely never mounted (e.g. its
      // wrap got removed/replaced by something else before this fired), the
      // fallback _do() below still fires but writes into a domId that may
      // no longer exist, meaning decryptAndShow's own `if (!el) return;`
      // silently no-ops and the media never appears at all — exactly the
      // "disappears, doesn't render" symptom with zero clue why. Logging
      // here at least tells you whether THIS was the failure point.
      _log('warn', '[MIUT media] placeholder element never appeared in the DOM after 2s of polling:', uid, '— falling back to immediate decrypt, but if the element truly never mounts this will still fail silently in decryptAndShow');
      setTimeout(_do, 60);
    }
  }, 50);
}


// ─── Chunk-group progress UI ───────────────────────────────────────────────
// A multi-chunk file/image/video previously rendered NOTHING at all until
// every chunk had arrived — no placeholder, no progress, nothing. If even
// one chunk never arrived (sender's upload failed partway, a chunk write
// was denied, etc.) the message just silently never appeared, forever,
// with no indication anything was ever sent. This shows a real, visible
// "receiving N/M parts" bubble the moment the first chunk of a group is
// seen, keeps it updated as more parts arrive, and — if the group stalls
// past CHUNK_STALL_MS without completing — replaces it with an explicit
// "didn't finish uploading" message instead of leaving it stuck forever.





/** Called when a chunk group has gone CHUNK_STALL_MS without completing —
 * replaces its progress bubble (if still showing) with an explicit failure
 * state so viewers aren't left staring at a "Receiving…" bubble that will
 * never resolve, with no way to tell a slow upload from a dead one. */


/**
 * _healIncompleteChunkGroups — large images/videos are split across many
 * small Firestore documents (one per chunk, see sendFile). History is
 * fetched in pages (see _HISTORY_PAGE) ordered by time, so it's entirely
 * possible for a file's chunk set to straddle a page boundary — e.g. a new
 * member's initial 100-message fetch contains chunks 0–30 of a 43-chunk
 * video but not 31–42. Without this, assembleChunk's part count never
 * reaches g.total and the media silently never renders — exactly the
 * "image/video doesn't work" symptom. This runs after each history fetch
 * and directly queries by groupId (unrestricted by the page window) for
 * any group still missing pieces, so the file completes regardless of
 * where its chunks happen to fall relative to a page cutoff.
 */

function addSwipeReply(wrap, data, plainText) {
  if (data.type !== 'text') return;  // only swipe-reply on text messages

  const bubbleWrap = wrap.querySelector('.msg-swipe-wrapper');
  const indicator  = wrap.querySelector('.msg-reply-indicator');
  if (!bubbleWrap) return;

  let startX = 0, startY = 0, dx = 0, triggered = false, tracking = false;
  const THRESHOLD = 60;

  bubbleWrap.addEventListener('touchstart', e => {
    if (e.target.closest('button')) return;
    if (wrap.classList.contains('deleted')) return; // can't reply to a tombstone
    startX   = e.touches[0].clientX;
    startY   = e.touches[0].clientY;
    dx       = 0;
    triggered = false;
    tracking  = true;
  }, { passive: true });

  bubbleWrap.addEventListener('touchmove', e => {
    if (!tracking) return;
    dx = e.touches[0].clientX - startX;
    const dy = e.touches[0].clientY - startY;

    // Only swipe LEFT (negative dx) and only if horizontal
    if (Math.abs(dy) > Math.abs(dx) * 0.8 || dx > 0) {
      tracking = false;
      bubbleWrap.style.transform = '';
      if (indicator) indicator.style.opacity = '0';
      return;
    }

    const pull = Math.min(Math.abs(dx), THRESHOLD + 20);
    bubbleWrap.style.transform = `translateX(${-pull}px)`;
    bubbleWrap.style.transition = 'none';
    if (indicator) indicator.style.opacity = String(Math.min(1, pull / THRESHOLD));

    if (pull >= THRESHOLD && !triggered) {
      triggered = true;
      if (navigator.vibrate) navigator.vibrate(20);
    }
  }, { passive: true });

  bubbleWrap.addEventListener('touchend', () => {
    if (!tracking) return;
    tracking = false;
    bubbleWrap.style.transition = 'transform 0.25s cubic-bezier(0.4,0,0.2,1)';
    bubbleWrap.style.transform  = '';
    if (indicator) {
      indicator.style.transition = 'opacity 0.2s';
      indicator.style.opacity    = '0';
    }
    if (triggered && plainText !== null) {
      setReply(data.senderName || 'Someone', plainText, wrap.dataset.docId);
    }
    setTimeout(() => { bubbleWrap.style.transition = ''; }, 260);
  }, { passive: true });
}

/**
 * Soft-delete: replaces a message with a "This message was deleted"
 * tombstone that every member sees, instead of a hard Firestore delete —
 * which used to vanish the doc with zero trace, leaving nobody else in the
 * room any indication a message had even been there.
 *
 * The local bubble updates INSTANTLY (no network wait); the actual
 * Firestore write happens in the background via _softDeleteRemote so
 * deleting never feels like it's blocked on a round trip.
 */
function _softDeleteLocal(wrap) {
  if (!wrap || wrap.classList.contains('deleted')) return;
  wrap.classList.add('deleted');
  const bubble = wrap.querySelector('.msg-bubble');
  if (bubble) {
    bubble.innerHTML = '<span class="msg-deleted-text">This message was deleted</span>';
  }
  wrap.querySelector('.msg-reactions')?.remove();
  // A deleted message shouldn't be reactable, replyable, or re-editable —
  // remove the reply/react icon buttons that normally sit beside every
  // bubble (these are separate DOM elements from .msg-bubble itself, so
  // clearing the bubble's content alone left them behind and still
  // clickable on an already-rendered message).
  wrap.querySelector('.msg-actions')?.remove();
}

/**
 * Finds any messages that reply-quote the given (now-deleted) message and
 * strips their embedded snapshot. Without this, a reply's quote preview
 * embeds a full separately-encrypted COPY of the original text at reply
 * time — deleting or letting the original expire never touched that copy,
 * so "deleted" content stayed fully readable forever via any reply that
 * quoted it. Called from every message-delete path (manual soft-delete,
 * TTL expiry, chunked-media TTL expiry).
 */
async function _sanitizeRepliesTo(docId) {
  if (!docId || !db || !state.roomCode) return;
  try {
    const snap = await db.collection('rooms').doc(state.roomCode)
      .collection('messages').where('replyTo.docId', '==', docId).get();
    if (snap.empty) return;
    const batch = db.batch();
    snap.forEach(d => batch.update(d.ref, {
      'replyTo.enc': null, 'replyTo.deleted': true,
    }));
    await batch.commit();
    // Any of these replies rendered on THIS client right now still show
    // the stale embedded text until re-rendered — patch the DOM directly
    // too, not just Firestore, so it disappears immediately rather than
    // only on next reload.
    snap.forEach(d => {
      const quoteEl = document.querySelector(`.reply-quote[data-goto="${CSS.escape(docId)}"]`);
      const container = quoteEl?.closest(`.msg-wrapper[data-doc-id="${CSS.escape(d.id)}"]`) ? quoteEl : null;
      if (container) {
        const textEl = container.querySelector('.rq-text, .rq-media');
        if (textEl) textEl.outerHTML = '<div class="rq-text rq-deleted">This message was deleted</div>';
      }
    });
  } catch (e) { _log('warn', '[MIUT] Reply-quote sanitization failed (quoted snapshots of a deleted message may still show stale content):', docId, e); }
}

async function _softDeleteRemote(docId) {
  if (!docId || !state.roomCode || !db) return;
  try {
    await db.collection('rooms').doc(state.roomCode).collection('messages').doc(docId).update({
      deleted: true,
      deletedBy: state.me?.id || null,
      deletedAt: ts_now(),
      enc: null, encData: null, fileName: null, mime: null, groupId: null, reactions: null,
    });
  } catch (e) { _log('warn', '[MIUT] Soft-delete failed:', e); }
  _sanitizeRepliesTo(docId);
  // Local IDB cache no longer needs the (now-stripped) content either
  try {
    const db2 = await openIDB();
    await new Promise(res => {
      const tx = db2.transaction('msgs', 'readwrite');
      tx.objectStore('msgs').delete(docId);
      tx.oncomplete = res;
    });
  } catch {}
}

async function confirmDeleteMsg(docId, wrapEl) {
  if (!docId || !state.roomCode) return;
  const ok = await showConfirm('Delete message?', 'This removes it for everyone — replaced with "This message was deleted".', 'DELETE');
  if (!ok) return;
  _softDeleteLocal(wrapEl);     // instant — no network wait
  _softDeleteRemote(docId);     // background
  // Same moderation-vs-routine-cleanup distinction as the bulk-select path
  // in _deleteSelected() — only log when an admin is hiding someone ELSE's
  // message, not when deleting their own.
  if (_isAdmin && !wrapEl?.classList.contains('sent')) _logModeration('msg_deleted', docId, null);
  _renderedIds.delete(docId);
}

function scrollToMsg(docId) {
  if (!docId) return;
  const el = document.querySelector(`.msg-wrapper[data-doc-id="${CSS.escape(docId)}"]`);
  if (!el) { toast('Message not in view', 'Scroll up to find it.', 'up'); return; }
  el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  el.classList.add('msg-highlight');
  setTimeout(() => el.classList.remove('msg-highlight'), 2000);
}

async function patchMsg(id, data) {
  const wrapEl = document.querySelector(`.msg-wrapper[data-doc-id="${CSS.escape(id)}"]`);
  if (!wrapEl) return;
  if (data.deleted) { _softDeleteLocal(wrapEl); return; } // tombstone — nothing else to patch
  const reactRow = wrapEl.querySelector('.msg-reactions');
  if (reactRow) renderReactionsInto(reactRow, data.reactions || {}, id);
  if (data.readBy) _renderReadBadge(wrapEl, data.readBy);
  if (data.edited && data.type === 'text') {
    const bubble = wrapEl.querySelector('.msg-bubble');
    if (bubble) bubble.innerHTML = renderTextContent((await _screenIncomingText(await dec(data.enc, state.roomCode, data.senderId), id, data.senderId)).text) + '<span class="msg-edited"> ✎</span>';
    if (data.sig) requestAnimationFrame(() => verifyAndBadge(data, id));
  }
  // Someone (possibly us, from another tab) voted — re-render the tally in
  // place. Re-decrypting the question/options on every vote is wasteful but
  // simple and still cheap (same symmetric key, no network call); polls
  // don't get enough traffic for this to matter.
  if (data.type === 'poll') {
    const bubble = wrapEl.querySelector('.msg-bubble');
    if (bubble) {
      try {
        const parsed = JSON.parse(await dec(data.enc, state.roomCode, data.senderId));
        bubble.innerHTML = _renderPollBody(id, parsed.q, parsed.o, data.votes);
        bubble.querySelectorAll('.msg-poll-opt').forEach(optEl => {
          optEl.addEventListener('click', () => votePoll(id, Number(optEl.dataset.opt), data.votes?.[state.me?.id]));
        });
      } catch {}
    }
  }
  // A live location ticks its position (and eventually its `live` flag) via
  // plain .update() calls from the sharer's own watchPosition callback — see
  // startLiveLocation below — so every other member sees it move here the
  // same way an edited text message or a poll re-tally shows up.
  if (data.type === 'location') {
    const bubble = wrapEl.querySelector('.msg-bubble');
    if (bubble) {
      try {
        const parsed = JSON.parse(await dec(data.enc, state.roomCode, data.senderId));
        const isMine = data.senderId === state.me?.id;
        bubble.innerHTML = _renderLocationBody(parsed.lat, parsed.lng, data, isMine, id);
        bubble.querySelector('.msg-loc-stop-btn')?.addEventListener('click', e => {
          e.preventDefault(); e.stopPropagation();
          stopLiveLocation(id);
        });
        // The server has now confirmed sharing actually stopped (or was
        // never live for this update), so the local "I already stopped it"
        // override has done its job — drop it so a stale entry can't mask
        // a legitimate re-share of the same message id later.
        if (data.live === false) _liveLocStopped.delete(id);
      } catch {}
    }
  }
}
/**
 * Block-level pass: groups consecutive "- "/"* " lines into a <ul>, and
 * "> " lines into a <blockquote>. When allowHeadings is true, "# "/"## "
 * lines also become a heading/subheading div — gated because regular chat
 * messages use "#" casually (hashtags, "#1", etc.) and treating every
 * leading "#" as a heading there would misrender normal prose. Headings
 * are opt-in, used only for the admin-authored announcement popup, where
 * "#" really does mean "format this as a heading". Runs on already-
 * esc()-escaped text, line by line, before \n becomes <br> — list/quote/
 * heading grouping needs real line boundaries, which <br>-joined text no
 * longer has. Lines that aren't part of a list/quote/heading run are left
 * untouched (still containing literal \n, which the caller's existing
 * \n → <br> pass still handles normally).
 */
function _renderBlocks(escapedText, allowHeadings) {
  const lines = escapedText.split('\n');
  const out = [];
  let list = null;   // accumulating <li> items, or null
  let quote = null;  // accumulating blockquote lines, or null

  const flushList  = () => { if (list)  { out.push('<ul class="msg-list">' + list.join('') + '</ul>'); list = null; } };
  const flushQuote = () => { if (quote) { out.push('<blockquote class="msg-quote">' + quote.join('<br>') + '</blockquote>'); quote = null; } };

  for (const line of lines) {
    const h1M    = allowHeadings ? /^# (.+)$/.exec(line)  : null;
    const h2M    = allowHeadings ? /^## (.+)$/.exec(line) : null;
    const listM  = /^[-*] (.+)$/.exec(line);
    const quoteM = /^&gt; (.+)$/.exec(line); // esc() already turned '>' into '&gt;'
    if (h1M) {
      flushList(); flushQuote();
      out.push('<div class="msg-heading">' + h1M[1] + '</div>');
    } else if (h2M) {
      flushList(); flushQuote();
      out.push('<div class="msg-subheading">' + h2M[1] + '</div>');
    } else if (listM) {
      flushQuote();
      (list || (list = [])).push('<li>' + listM[1] + '</li>');
    } else if (quoteM) {
      flushList();
      (quote || (quote = [])).push(quoteM[1]);
    } else {
      flushList(); flushQuote();
      out.push(line);
    }
  }
  flushList(); flushQuote();
  return out.join('\n');
}

// ── Decrypt reveal animation ─────────────────────────────────────────────────
// Purely cosmetic, matches the app's "ENCRYPTED · E2E" / terminal aesthetic:
// a freshly-arrived text bubble briefly shows scrambled glyphs that resolve
// into the real (already-decrypted) text, left-to-right, instead of just
// appearing. It never delays or gates the real content — `dec()` has already
// run by the time this is called, this only re-paints the text nodes that are
// already sitting in the DOM. Only played for messages that are actually new
// right now (see the `isFresh` check at each call site) — never replayed for
// history/backfill, or every room reopen would scramble the whole thread.
const _SCRAMBLE_GLYPHS = '01!@#$%^&*_-+=<>[]{}/\\|~ABCDEFGHIJKLMNOPQRSTUVWXYZ';
function _decryptReveal(root) {
  if (!root) return;
  if (window.matchMedia?.('(prefers-reduced-motion: reduce)')?.matches) return;
  const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const nodes = [];
  let n;
  while ((n = walker.nextNode())) { if (n.nodeValue && /\S/.test(n.nodeValue)) nodes.push(n); }
  if (!nodes.length) return;
  const totalChars = nodes.reduce((s, nd) => s + nd.nodeValue.length, 0);
  if (totalChars > 1500) return; // an absurdly long message — skip rather than animate for a second+
  const STEPS = 10, STEP_MS = 32;
  // Unicode-safe split (Array.from, not raw indexing) so emoji/surrogate
  // pairs scramble and resolve as single glyphs instead of being torn in half.
  const jobs = nodes.map(node => {
    const chars = Array.from(node.nodeValue);
    const len = chars.length || 1;
    // Reveal time ramps left-to-right (earlier chars settle sooner) so it
    // reads as a sweep, not random flicker — with a little jitter so it
    // doesn't look mechanically uniform. Whitespace never scrambles: it
    // reveals on step 0, which keeps word-wrapping stable throughout.
    // Clamped to STEPS: the last char's "ramp" position (len-1)/len * STEPS
    // plus jitter can land one step PAST the final tick, which — before this
    // clamp — left exactly that character stuck on a random glyph forever
    // (never resolved to the real one, e.g. "hello guys" rendering as
    // "hello guy\"). Every char must be revealed no later than step STEPS.
    const revealAt = chars.map((c, i) => /\s/.test(c) ? 0 : Math.min(STEPS, 1 + Math.floor((i / len) * STEPS) + ((Math.random() * 2) | 0)));
    return { node, chars, revealAt };
  });
  root.classList.add('msg-decrypting');
  let step = 0;
  const tick = () => {
    step++;
    const atEnd = step >= STEPS;
    for (const job of jobs) {
      // Belt-and-suspenders: on the final tick, write the exact original
      // string back regardless of the per-char reveal-time math above, so a
      // message can NEVER end up permanently showing a scrambled glyph.
      if (atEnd) { job.node.nodeValue = job.chars.join(''); continue; }
      let out = '';
      for (let i = 0; i < job.chars.length; i++) {
        out += step >= job.revealAt[i] ? job.chars[i] : _SCRAMBLE_GLYPHS[(Math.random() * _SCRAMBLE_GLYPHS.length) | 0];
      }
      job.node.nodeValue = out;
    }
    if (!atEnd) setTimeout(tick, STEP_MS);
    else root.classList.remove('msg-decrypting');
  };
  tick();
}

// ── Link previews ────────────────────────────────────────────────────────────
// Server-side only (/api/link-preview — see functions/api/link-preview.js):
// the preview fetch happens on OUR backend, never directly from the client,
// so opening a chat with a link in it never itself tells the linked site the
// reader's IP, and the HTML it returns is never executed — just title/
// description/image strings read back as JSON and escaped like anything else.
// Cached by URL for the life of the tab so the same link repeated across a
// room's history (or re-rendered on scroll) only ever triggers one request.
const _linkPreviewCache = new Map(); // url -> result object | null (null = failed/no-preview, still cached)

function _firstPreviewableUrl(text) {
  const m = /\bhttps?:\/\/[^\s<]+/i.exec(text || '');
  if (!m) return null;
  return m[0].replace(/[.,;:!?)\]]+$/, ''); // trim trailing prose punctuation, same trim renderTextContent's linkifier uses
}

function _renderLinkPreviewCard(wrap, data) {
  if (!data || !wrap.isConnected) return;               // message scrolled out / removed before the fetch resolved
  if (wrap.querySelector('.msg-link-preview')) return;   // already attached (e.g. a re-render of the same message)
  const host = wrap.querySelector('.msg-inner');
  if (!host) return;
  const card = document.createElement('a');
  card.href = data.url;
  card.target = '_blank';
  card.rel = 'noopener noreferrer nofollow';
  card.className = 'msg-link-preview';
  card.innerHTML = `
    ${data.image ? `<div class="mlp-image" style="background-image:url('${esc(data.image)}')"></div>` : ''}
    <div class="mlp-body">
      ${data.siteName ? `<div class="mlp-site">${esc(data.siteName)}</div>` : ''}
      ${data.title ? `<div class="mlp-title">${esc(data.title)}</div>` : ''}
      ${data.description ? `<div class="mlp-desc">${esc(data.description)}</div>` : ''}
    </div>`;
  host.appendChild(card);
}

// Fire-and-forget — never awaited by the caller. A slow or failing preview
// (blocked host, timeout, no metadata, rate-limited) just means no card ever
// appears; it never delays or breaks rendering the message itself.
async function _attachLinkPreview(wrap, text) {
  const url = _firstPreviewableUrl(text);
  if (!url) return;
  if (_linkPreviewCache.has(url)) { _renderLinkPreviewCard(wrap, _linkPreviewCache.get(url)); return; }
  try {
    const res = await fetch('/api/link-preview', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    });
    const data = await res.json().catch(() => null);
    const ok = data && data.ok ? data : null;
    _linkPreviewCache.set(url, ok);
    _renderLinkPreviewCard(wrap, ok);
  } catch {
    _linkPreviewCache.set(url, null);
  }
}

export function renderTextContent(text, allowHeadings) {
  // Multi-line code blocks (```like this```) are pulled out and stashed
  // FIRST, before esc()/_renderBlocks() even run — their content must
  // never be treated as list/blockquote lines, never have other inline
  // formatting applied inside it (a literal "**not bold**" in a pasted
  // snippet should stay literal), and must keep real newlines instead of
  // <br>, which is what a <pre> needs to render correctly. Escaped
  // explicitly and separately right here — the one place this touches esc().
  const blockStash = [];
  const textWithBlockTokens = text.replace(/```([\s\S]*?)```/g, (_, code) => {
    const token = `\u0001${blockStash.length}\u0001`;
    blockStash.push(`<pre class="msg-codeblock"><code>${esc(code.replace(/^\n/, '').replace(/\n$/, ''))}</code></pre>`);
    return token;
  });

  let html = _renderBlocks(esc(textWithBlockTokens), allowHeadings).replace(/\n/g, '<br>');

  // Lightweight markdown-style formatting: **bold**, *italic*, __underline__,
  // ~~strike~~, `code`. Runs on the already-`esc()`-escaped HTML, so the
  // delimiters can only ever produce these fixed tags — there's no way for
  // a message to inject arbitrary markup through them. Code spans are
  // converted first so a *, ~ or _ typed inside backticks renders literally
  // instead of being eaten by the bold/strike/italic/underline passes
  // below; bold runs before italic so **text** is consumed as a pair
  // before any lone '*' is left for the italic regex to (correctly) pick up.
  html = html.replace(/`([^`\n]+)`/g, '<code class="msg-inline-code">$1</code>');
  html = html.replace(/\*\*([^\n]+?)\*\*/g, '<strong>$1</strong>');
  html = html.replace(/~~([^\n]+?)~~/g, '<del>$1</del>');
  html = html.replace(/__([^\n_]+?)__/g, '<u>$1</u>');
  html = html.replace(/(?<![*\w])\*([^\s*][^\n*]*?)\*(?!\w)/g, '<em>$1</em>');
  html = _spoilerize(html);

  // Linkify URLs before the @mention pass below, stashing them behind
  // placeholder tokens first. Without this, a URL containing "@" (e.g. a
  // mailto: or user@host link) would get its own text mangled by the
  // mention regex mid-substitution, since both operate on the same string.
  //
  // Matches http(s)/www URLs AND bare domains typed with no prefix at all
  // (e.g. "highwayrush.pages.dev") — the latter needs a curated TLD list to
  // avoid false-positiving on ordinary prose like "e.g." or "Mr. Smith".
  // List favors common gTLDs, a handful of ccTLDs, and popular free-hosting
  // second-level suffixes (pages.dev, vercel.app, etc).
  const _TLDS = '(?:com|org|net|edu|gov|mil|int|io|dev|app|co|me|xyz|info|biz|name|pro|tech|online|site|store|space|club|live|life|world|art|blog|shop|cloud|ai|to|gg|tv|fm|so|sh|it|ly|is|us|uk|ca|in|au|de|fr|jp|cn|nl|se|no|ru|br|es|it|ch|pages\\.dev|vercel\\.app|netlify\\.app|github\\.io|web\\.app|firebaseapp\\.com|workers\\.dev)';
  const urlRe = new RegExp(
    '\\b(?:https?:\\/\\/[^\\s<]+' +                                                    // scheme-prefixed
    '|www\\.[^\\s<]+' +                                                                // www.-prefixed
    '|(?<!@)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+' + _TLDS + '(?:\\/[^\\s<]*)?' + // bare domain, curated TLDs, not an email's domain half
    ')\\b', 'gi'
  );
  const stash = [];
  html = html.replace(urlRe, raw => {
    // Trim common trailing prose punctuation that isn't really part of the URL
    let url = raw, trail = '';
    const m = url.match(/([.,;:!?)\]]+)$/);
    if (m) { trail = m[1]; url = url.slice(0, -trail.length); }
    if (!url) return raw;
    const href = /^https?:\/\//i.test(url) ? url : 'https://' + url;
    const token = `\u0000${stash.length}\u0000`;
    stash.push(`<a href="${href}" target="_blank" rel="noopener noreferrer nofollow" class="msg-link">${url}</a>${trail}`);
    return token;
  });

  // ── @mentions ─────────────────────────────────────────────────────
  // @all is always valid, styled distinctly (notify-everyone). Named
  // mentions only highlight actual room members (_memberNames — the same
  // list the autocomplete dropdown uses), not any arbitrary "@Word" in
  // prose — this is deliberately stricter than the old blind regex here,
  // so "@gmail.com" or "@2 things" in a pasted message no longer gets
  // styled as a mention just because it happens to match the shape.
  // Longest name first so "COLD KAI" matches before the "COLD KAI62"
  // prefix check would otherwise grab just "COLD KAI".
  html = html.replace(/@all\b/gi, '<span class="mention mention-all">@all</span>');
  if (typeof _memberNames !== 'undefined' && _memberNames.length) {
    const sorted = [..._memberNames].sort((a, b) => b.length - a.length);
    for (const name of sorted) {
      const escaped = esc(name).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      html = html.replace(
        new RegExp('@(' + escaped + ')(?=[\\s<.,;:!?]|$)', 'gi'),
        '<span class="mention">@$1</span>'
      );
    }
  }

  html = html.replace(/\u0000(\d+)\u0000/g, (_, i) => stash[+i]);
  // Code blocks restored last, after every other pass — their content
  // must never pass back through any of the formatting above.
  return html.replace(/\u0001(\d+)\u0001/g, (_, i) => blockStash[+i]);
}
// Last known reactions per message, keyed by docId — single source of truth
// used both to actually render and as the base state for optimistic toggles
// below (so a reaction toggle doesn't need to wait on a Firestore round trip
// to know what to render immediately).
const _lastReactionsCache = new Map();

/** Shared double-fire guard for tap targets that wire both touchend and click
 * (some mobile browsers don't reliably suppress the synthetic click after
 * touchend's preventDefault(), firing both for one physical tap). */
function _debounceFire(el) {
  const now = Date.now();
  if (now - (el._miutLastFire || 0) < 500) return true; // already handled this tap
  el._miutLastFire = now;
  return false;
}

async function toggleReaction(docId, emoji) {
  if (!docId || !state.roomCode || !state.me) return;

  // Optimistic: show the toggle immediately using the last known reaction
  // state, instead of waiting for the transaction below to round-trip.
  // Runs in the background; the live listener → patchMsg reconciles with
  // the authoritative result once it lands (or this rolls back on failure).
  const wrap     = document.querySelector(`.msg-wrapper[data-doc-id="${CSS.escape(docId)}"]`);
  const reactRow = wrap?.querySelector('.msg-reactions');
  if (reactRow) {
    const optimistic = Object.assign({}, _lastReactionsCache.get(docId) || {});
    const users = Object.assign({}, optimistic[emoji] || {});
    if (users[state.me.id]) delete users[state.me.id];
    else users[state.me.id] = state.me.name;
    if (Object.keys(users).length === 0) delete optimistic[emoji];
    else optimistic[emoji] = users;
    renderReactionsInto(reactRow, optimistic, docId);
  }

  try {
    const ref = db.collection('rooms').doc(state.roomCode).collection('messages').doc(docId);
    await db.runTransaction(async tx => {
      const snap = await tx.get(ref);
      if (!snap.exists) return;
      const reactions = Object.assign({}, snap.data().reactions || {});
      const users     = Object.assign({}, reactions[emoji] || {});
      if (users[state.me.id]) delete users[state.me.id];
      else users[state.me.id] = state.me.name;
      if (Object.keys(users).length === 0) delete reactions[emoji];
      else reactions[emoji] = users;
      tx.update(ref, { reactions });
    });
  } catch (e) {
    // Roll back the optimistic guess to whatever's actually in Firestore
    if (reactRow) {
      db.collection('rooms').doc(state.roomCode).collection('messages').doc(docId).get()
        .then(s => renderReactionsInto(reactRow, s.exists ? (s.data()?.reactions || {}) : {}, docId))
        .catch(() => {});
    }
  }
}

function renderReactionsInto(container, reactions, docId) {
  _lastReactionsCache.set(docId, reactions || {});
  container.innerHTML = '';
  const entries = Object.entries(reactions || {}).filter(([, u]) => Object.keys(u).length > 0);
  if (!entries.length) return;
  entries.forEach(([emoji, users]) => {
    const count  = Object.keys(users).length;
    const hasMe  = !!users[state.me?.id];
    const names  = Object.values(users).filter(Boolean).join(', ');
    const btn    = document.createElement('button');
    btn.type      = 'button';
    btn.className = 'reaction-chip' + (hasMe ? ' mine' : '');
    btn.title     = names || emoji;
    // Emoji span — use system emoji font explicitly
    const espan   = document.createElement('span');
    espan.className   = 'reaction-emoji';
    espan.textContent = emoji;
    // Count span
    const rcnt    = document.createElement('span');
    rcnt.className    = 'reaction-count';
    rcnt.textContent  = count;
    btn.appendChild(espan);
    btn.appendChild(rcnt);
    btn.addEventListener('click',    e => { e.stopPropagation(); if (!_debounceFire(btn)) toggleReaction(docId, emoji); });
    btn.addEventListener('touchend', e => { e.preventDefault(); e.stopPropagation(); if (!_debounceFire(btn)) toggleReaction(docId, emoji); }, { passive: false });
    container.appendChild(btn);
  });
}
function showInlineActions(wrap, docId, plainText, msgTs, isMine, readyPromise) {
  // Toggle: tapping the React button again while ITS OWN strip is already
  // open should close it. Before this, any open strip was unconditionally
  // thrown away and a fresh (identical-looking) one opened in its place,
  // which — for a repeat tap on the same message — read as "the button
  // doesn't close it" since nothing visibly changed.
  const existing = document.querySelector('.msg-action-strip');
  if (existing) {
    const wasForThisWrap = existing._forWrap === wrap;
    existing.remove();
    if (wasForThisWrap) return;
  }
  if (navigator.vibrate) try { navigator.vibrate(18); } catch {}

  // docId is a snapshot from the moment this strip opened. If the message
  // was still using its temporary optimistic ID at that instant (sent only
  // seconds ago, not yet reconciled to the real Firestore doc ID — see
  // _reconcileSentMessage), every handler below that closed over `docId`
  // directly kept using that now-stale temporary ID forever, even though
  // wrap.dataset.docId gets updated to the real one as soon as the server
  // acks. Editing (or replying to, or reacting to) a message edited/acted
  // on shortly after sending it would then fail with "No document to
  // update" — the temporary ID was never a real Firestore document at all.
  // Reading it live here, at the moment each action actually fires, fixes
  // all of them at once.
  const currentId = () => wrap.dataset.docId || docId;

  const strip = document.createElement('div');
  strip.className = 'msg-action-strip';
  strip._forWrap = wrap; // identity used by the toggle check above

  // ── Emoji row — familiar chat-app style ─────────────────────────
  const emojiRow = document.createElement('div');
  emojiRow.className = 'strip-emojis';

  // Unified reaction handler — works for both click and touch
  function _reactWith(emoji) {
    toggleReaction(currentId(), emoji);
    strip.remove();
    // Used to also exit multi-select here. Now that one long-press on a
    // message opens both the strip AND selects it (any message type — text,
    // image, sketch, file), that would undo the selection half the instant
    // you reacted. Leaving select mode is now purely an explicit action
    // (the Cancel button), not a side effect of reacting.
  }

  // Makes a quick-react OR grid emoji button
  function makeEmojiBtn(emoji, isGrid) {
    const btn = document.createElement('button');
    btn.type = 'button';
    btn.className = isGrid ? 'strip-emoji-grid-btn' : 'strip-emoji';
    btn.textContent = emoji;
    btn.setAttribute('aria-label', 'React with ' + emoji);
    let _touched = false;
    // Guard against double-fire: touchend calls preventDefault() specifically
    // to suppress the browser's synthetic click that normally follows a tap,
    // but some mobile browsers (notably some Android WebViews) don't reliably
    // honor that, firing both handlers for one physical tap. Since reacting
    // is a TOGGLE, a double-fire adds the reaction then immediately removes
    // it again — which looked like tapping an emoji "only selected" it
    // instead of reacting, and cost an extra round trip on top (the "slow"
    // report). This timestamp guard makes whichever event fires first win.
    btn.addEventListener('touchstart', () => { _touched = false; }, { passive: true });
    btn.addEventListener('touchmove',  () => { _touched = true;  }, { passive: true });
    btn.addEventListener('touchend',   e => {
      e.preventDefault(); e.stopPropagation();
      if (!_touched && !_debounceFire(btn)) _reactWith(emoji); // only fire if not a scroll
    }, { passive: false });
    btn.addEventListener('click', e => {
      e.stopPropagation();
      if (!_debounceFire(btn)) _reactWith(emoji);
    });
    return btn;
  }

  // 8 quick emojis
  REACTION_EMOJIS.forEach(e2 => emojiRow.appendChild(makeEmojiBtn(e2, false)));

  // ➕ More button
  const moreBtn = document.createElement('button');
  moreBtn.type = 'button';
  moreBtn.className = 'strip-emoji-more';
  moreBtn.setAttribute('aria-label', 'More reactions');
  moreBtn.innerHTML = '<svg viewBox="0 0 20 20" fill="none" width="14" height="14"><path d="M10 4v12M4 10h12" stroke="currentColor" stroke-width="2.2" stroke-linecap="round"/></svg>';

  let _gridOpen = false;
  let _grid = null;

  function _openGrid() {
    if (_grid && strip.contains(_grid)) return; // already open
    _grid = document.createElement('div');
    // Add 'open' (which adds the extra padding) BEFORE measuring height,
    // not after — measuring without that padding then adding it mid-animation
    // made the animated max-height ceiling too short, clipping the last
    // emoji row via overflow:hidden once the padding kicked in.
    _grid.className = 'strip-emoji-grid open';
    EXTENDED_EMOJIS.forEach(e2 => _grid.appendChild(makeEmojiBtn(e2, true)));
    const divider = strip.querySelector('.strip-divider');
    if (divider) strip.insertBefore(_grid, divider);
    else strip.appendChild(_grid);
    // Animate open — measured height now correctly includes final padding
    const h = _grid.scrollHeight;
    _grid.style.maxHeight = '0';
    requestAnimationFrame(() => requestAnimationFrame(() => {
      _grid.style.maxHeight = h + 'px';
    }));
    moreBtn.classList.add('active');
    _gridOpen = true;
  }

  function _closeGrid() {
    if (!_grid) return;
    _grid.style.maxHeight = '0';
    _grid.classList.remove('open');
    moreBtn.classList.remove('active');
    _gridOpen = false;
    setTimeout(() => { if (_grid && _grid.parentNode) _grid.remove(); _grid = null; }, 240);
  }

  function _toggleGrid() {
    _gridOpen ? _closeGrid() : _openGrid();
  }

  let _moreTouched = false;
  moreBtn.addEventListener('touchstart', () => { _moreTouched = false; }, { passive: true });
  moreBtn.addEventListener('touchmove',  () => { _moreTouched = true;  }, { passive: true });
  moreBtn.addEventListener('touchend', e => {
    e.preventDefault(); e.stopPropagation();
    if (!_moreTouched) _toggleGrid();
  }, { passive: false });
  moreBtn.addEventListener('click', e => { e.stopPropagation(); _toggleGrid(); });

  emojiRow.appendChild(moreBtn);
  strip.appendChild(emojiRow);

  // Divider
  const div = document.createElement('div');
  div.className = 'strip-divider';
  strip.appendChild(div);

  // Action buttons row
  const actRow = document.createElement('div');
  actRow.className = 'strip-actions';

  const replyBtn = document.createElement('button');
  replyBtn.className = 'strip-action';
  replyBtn.innerHTML = `<svg viewBox="0 0 20 20" fill="none" width="15" height="15"><path d="M8 5L4 9l4 4M4 9h8a4 4 0 010 8h-2" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg><span>Reply</span>`;
  replyBtn.addEventListener('click', e => {
    e.stopPropagation();
    strip.remove();
    const senderName = wrap.querySelector('.msg-sender')?.textContent?.trim() || 'Someone';
    if (plainText !== null) setReply(senderName, plainText, currentId());
    else {
      const mediaType = wrap.dataset.type || null;
      const fileName  = wrap.dataset.fileName || null;
      setReply(senderName, '', currentId(), mediaType, fileName);
    }
  });
  actRow.appendChild(replyBtn);

  if (isMine) {
    const canEdit = plainText !== null && (Date.now() - (msgTs || 0)) < CONFIG.EDIT_WINDOW_MS;
    if (canEdit) {
      const secsLeft = Math.floor((CONFIG.EDIT_WINDOW_MS - (Date.now() - (msgTs || 0))) / 1000);
      const editBtn = document.createElement('button');
      editBtn.className = 'strip-action';
      editBtn.innerHTML = `<svg viewBox="0 0 20 20" fill="none" width="15" height="15"><path d="M13.5 3.5l3 3L7 16H4v-3L13.5 3.5z" stroke="currentColor" stroke-width="1.5" stroke-linejoin="round"/></svg><span>Edit <small>${fmtEditSecs(secsLeft)}</small></span>`;
      editBtn.addEventListener('click', e => {
        e.stopPropagation();
        strip.remove();
        startEdit(currentId(), plainText, wrap, msgTs);
      });
      actRow.appendChild(editBtn);
    }
  }

  const _detailsId = currentId();
  if (!wrap.classList.contains('deleted') && !String(_detailsId).startsWith('local_')) {
    const detailsBtn = document.createElement('button');
    detailsBtn.className = 'strip-action';
    detailsBtn.innerHTML = `<svg viewBox="0 0 20 20" fill="none" width="15" height="15"><circle cx="10" cy="10" r="7.5" stroke="currentColor" stroke-width="1.6"/><path d="M10 9v5M10 6.2v.1" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg><span>Details</span>`;
    detailsBtn.addEventListener('click', e => {
      e.stopPropagation();
      strip.remove();
      _showMsgInfo(_detailsId);
    });
    actRow.appendChild(detailsBtn);
  }

  strip.appendChild(actRow);

  // "Delete for me" is always available (local-only, no confirm needed —
  // it never touches Firestore or affects anyone else's view). "Delete for
  // everyone" needs your own message OR admin standing, since admins can
  // moderate others' messages too (see _updateSelectBar for the same rule
  // in the bulk-select toolbar).
  const canDeleteForEveryone = isMine || _isAdmin;
  if (isMine || _isAdmin) {
    const delRow = document.createElement('div');
    delRow.className = 'strip-delete-row';

    const delMeBtn = document.createElement('button');
    delMeBtn.className = 'strip-action danger';
    delMeBtn.innerHTML = `<svg viewBox="0 0 20 20" fill="none" width="15" height="15"><path d="M4 6h12M8 6V4h4v2M7 6v9a1 1 0 001 1h4a1 1 0 001-1V6" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg><span>Delete for Me</span>`;
    delMeBtn.addEventListener('click', e => {
      e.stopPropagation();
      strip.remove();
      wrap.remove(); // local-only — doesn't touch Firestore, no confirm needed
    });
    delRow.appendChild(delMeBtn);

    if (canDeleteForEveryone) {
      const delAllBtn = document.createElement('button');
      delAllBtn.className = 'strip-action danger';
      delAllBtn.innerHTML = `<svg viewBox="0 0 20 20" fill="none" width="15" height="15"><path d="M4 6h12M8 6V4h4v2M7 6v9a1 1 0 001 1h4a1 1 0 001-1V6" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg><span>Delete for Everyone</span>`;
      delAllBtn.addEventListener('click', e => {
        e.stopPropagation();
        strip.remove();
        confirmDeleteMsg(currentId(), wrap);
      });
      delRow.appendChild(delAllBtn);
    }

    strip.appendChild(delRow);
  }

  // Positioned and appended to document.body rather than inside `wrap`, and
  // in viewport px (position:fixed) rather than CSS percentages relative to
  // the message. .msg-wrapper carries content-visibility:auto for long-list
  // scroll performance, which implies strict paint containment — anything
  // positioned to visually overflow a contained ancestor's own box (exactly
  // what this strip does, appearing above/below the bubble) gets silently
  // clipped to nothing inside it: built, marked .visible, present in the
  // DOM, zero visible pixels. Portaling it out to body sidesteps that
  // entirely, without giving up containment (and its real perf win) on
  // every message in the list just for this one popup.
  strip.style.position = 'fixed';
  document.body.appendChild(strip);

  // Smart positioning: right/left based on sender, above/below based on
  // viewport space. Replicates what used to be the .msg-wrapper.sent/
  // .received descendant-combinator CSS (now dead — see the note where
  // those rules were removed from style.css — since the strip is no
  // longer a descendant of .msg-wrapper at all).
  const place = () => {
    const wrapRect = wrap.getBoundingClientRect();
    const stripH   = strip.offsetHeight || 200;
    const stripW   = strip.offsetWidth  || 248;
    const vpH = window.innerHeight, vpW = window.innerWidth;
    const spaceAbove = wrapRect.top;
    const spaceBelow = vpH - wrapRect.bottom;

    // Flip below whenever below is the better fit — not just when above
    // fails AND below fully fits. The old check left the strip anchored
    // above (its default) whenever below didn't have "enough" room too,
    // even in cases below was still clearly the less-bad option (e.g. a
    // short viewport, or the extended emoji grid open making the strip
    // taller than either gap) — meaning it could still get clipped by
    // #messages-area's own overflow boundary at the top, invisible and
    // unclickable, for a message anywhere near the top of the scroll view.
    strip.style.maxHeight = '';
    strip.style.overflowY = '';
    if (spaceAbove < stripH + 20 && spaceBelow > spaceAbove) {
      strip.style.top    = (wrapRect.bottom + 8) + 'px';
      strip.style.bottom = 'auto';
      strip.style.transformOrigin = isMine ? 'top right' : 'top left';
      // If even the better side can't fully fit it, cap the height and let
      // it scroll internally rather than spill past the viewport edge.
      const fits = Math.max(spaceAbove, spaceBelow);
      if (fits < stripH + 20) {
        strip.style.maxHeight = Math.max(160, fits - 24) + 'px';
        strip.style.overflowY = 'auto';
      }
    } else {
      strip.style.top    = Math.max(8, wrapRect.top - stripH - 10) + 'px';
      strip.style.bottom = 'auto';
      strip.style.transformOrigin = isMine ? 'bottom right' : 'bottom left';
    }

    // Horizontal: anchor to the message's side, then clamp into viewport.
    let left = isMine ? wrapRect.right - stripW : wrapRect.left;
    left = Math.min(Math.max(left, 8), vpW - stripW - 8);
    strip.style.left  = left + 'px';
    strip.style.right = 'auto';
  };

  place(); // initial placement, before any paint
  requestAnimationFrame(() => {
    strip.classList.add('visible');
    place(); // re-measure — .visible's real padding/size can shift stripH/stripW
  });

  const close = e => {
    // On mobile, touchstart fires (and bubbles to document) BEFORE click
    // does. Re-tapping the react button itself to close an already-open
    // strip would otherwise hit this generic "tap outside" listener on
    // that same touchstart FIRST — removing the strip before the button's
    // own click-driven toggle logic above ever runs — so by the time that
    // click fires, there's no existing strip left to recognize as "mine"
    // and it opens a brand-new one instead of staying closed. Exempting
    // just the react button (not the bubble/media/etc.) preserves the
    // ordinary behavior where a quick tap on a different message still
    // closes a stray open strip via this same listener.
    if (e.target.closest?.('.msg-react-btn')) return;
    if (strip.isConnected && !strip.contains(e.target)) {
      strip.remove();
      document.removeEventListener('click', close);
      document.removeEventListener('touchstart', close);
      document.removeEventListener('keydown', closeKey);
    }
  };
  const closeKey = e => { if (e.key === 'Escape') { strip.remove(); document.removeEventListener('keydown', closeKey); } };
  // Arm the "tap outside to close" listeners once it's actually safe to.
  // For the ordinary ways of opening this (a plain click, a contextmenu
  // event) the triggering event has fully finished dispatching by the
  // time we get here, so a short buffer is enough. A long-press is
  // different: it fires mid-hold, with the finger that triggered it
  // usually still down — so the close listener, armed on a flat timer,
  // would catch THAT SAME finger's eventual lift (a touchend's
  // synthesized click) as "tapped outside" and close the strip the
  // instant it appeared. The long-press caller passes a promise that only
  // resolves once its triggering touch has actually ended, so we wait
  // that out first; every other caller gets the old short-buffer timing.
  const arm = () => {
    document.addEventListener('click', close);
    document.addEventListener('touchstart', close, { passive: true });
    document.addEventListener('keydown', closeKey);
  };
  if (readyPromise && typeof readyPromise.then === 'function') {
    readyPromise.then(() => setTimeout(arm, 60));
  } else {
    setTimeout(arm, 60);
  }
}

function fmtEditSecs(s) {
  if (s <= 0) return '0s';
  return s >= 60 ? `${Math.floor(s/60)}m ${s%60}s` : `${s}s`;
}

function startEdit(docId, currentText, wrapEl, msgTs) {
  // Clear any existing edit first
  if (_editingDocId) cancelEdit();
  // Editing repurposes the same reply-bar UI a pending reply uses — can't
  // show both, and entering edit mode is a deliberate action that should
  // supersede a queued reply, not silently keep it around to reattach to
  // whatever's sent next after the edit is cancelled/submitted.
  _replyTo = null;

  _editingDocId = docId;
  _editingWrap  = wrapEl;
  _editingTs    = msgTs || 0;

  const input = $('msg-input');
  if (input) {
    input.value = currentText;
    input.style.height = 'auto';
    input.style.height = Math.min(input.scrollHeight, 120) + 'px';
    input.focus();
  }

  // Show the reply-bar repurposed as edit bar
  const bar = $('reply-bar'), rname = $('reply-sender'), rtext = $('reply-preview');
  if (bar) {
    rname.innerHTML = `✎ Editing message <span id="edit-countdown" class="edit-countdown" title="Edit window closes after 2 minutes"></span>`;
    rtext.textContent = currentText.length > 70 ? currentText.slice(0, 70) + '…' : currentText;
    bar.style.display = 'flex';
    requestAnimationFrame(() => bar.classList.add('visible'));
  }

  wrapEl?.querySelector('.msg-bubble')?.classList.add('editing-highlight');

  // Start the countdown ticker
  clearInterval(_editTimer);
  _editTimer = setInterval(() => {
    const remaining = CONFIG.EDIT_WINDOW_MS - (Date.now() - _editingTs);
    const el = $('edit-countdown');
    if (remaining <= 0) {
      clearInterval(_editTimer); _editTimer = null;
      if (el) el.textContent = '';
      toast('Edit window closed', 'The 2-minute edit window has passed.', 'clock');
      cancelEdit();
      return;
    }
    const secs = Math.ceil(remaining / 1000);
    if (el) {
      el.textContent = fmtEditSecs(secs);
      // Turn red below 20 seconds
      el.classList.toggle('urgent', secs <= 20);
    }
  }, 500);
}

function cancelEdit() {
  clearInterval(_editTimer); _editTimer = null;
  _editingWrap?.querySelector('.msg-bubble')?.classList.remove('editing-highlight');
  _editingDocId = null; _editingWrap = null; _editingTs = 0;
  const bar = $('reply-bar'); if (!bar) return;
  bar.classList.remove('visible'); setTimeout(() => { bar.style.display = 'none'; }, 250);
  const input = $('msg-input'); if (input) { input.value = ''; input.style.height = 'auto'; }
  updateActionBtn();
}

async function submitEdit() {
  const docId = _editingDocId, input = $('msg-input');
  const text = (input?.value || '').trim();
  if (!text || !docId || !state.roomCode) { cancelEdit(); return; }
  //   request.time < resource.data.createdAt + duration.value(120, 's')
  // The client check below is a UX guard only — it cannot be relied on for security.
  const age = Date.now() - _editingTs;
  if (_editingTs > 0 && age > CONFIG.EDIT_WINDOW_MS + 5000) {
    toast('Edit window closed', 'The 2-minute edit window has passed.', 'clock');
    cancelEdit(); return;
  }

  // Capture everything needed to restore the edit BEFORE tearing down the
  // UI state — cancelEdit() used to run first, clearing the input and
  // _editingDocId/_editingWrap/_editingTs immediately, so if the write
  // below failed for ANY reason (network blip, permissions, wrong
  // database — as happened here), the person's edited text was gone with
  // no way back, on top of the failure itself.
  let _editText = text;
  try {
    const _v = (await _loadModeration()).screenOutgoing(text);
    if (_v.action === 'block') { toast('Edit not saved', _v.message, 'warn'); return; }
    _editText = _v.text;
  } catch { toast('Safety check unavailable', 'Please try again in a moment.', 'warn'); return; }
  const _wrap = _editingWrap, _ts = _editingTs;
  cancelEdit();
  try {
    const _ets   = Date.now();
    const _eenc  = await enc(_editText, state.roomCode);
    const _esig  = await signMsg(state.me.id, _ets, _eenc);
    await db.collection('rooms').doc(state.roomCode).collection('messages').doc(docId).update({
      enc: _eenc, edited: true, editedAt: ts_now(), sig: _esig, ts: _ets,
    });
  } catch(e) {
    errToast('Edit failed — your text is restored', e, { hint: 'Try again.' });
    startEdit(docId, _editText, _wrap, _ts); // put the person right back where they were, text intact
  }
}

function handleMentionInput(input) {
  const val = input.value, pos = input.selectionStart;
  let atIdx = -1;
  for (let i = pos - 1; i >= 0; i--) {
    if (val[i] === '@') { atIdx = i; break; }
    if (val[i] === ' ' || val[i] === '\n') break;
  }
  if (atIdx === -1) { hideMentionDropdown(); return; }
  const query = val.slice(atIdx + 1, pos).toUpperCase();
  // @all is always offered as a match when it fits the typed query, in
  // addition to the usual per-member name matches.
  const allMatch = 'ALL'.startsWith(query);
  const matches  = _memberNames.filter(n => n.toUpperCase().startsWith(query));
  if (!matches.length && !allMatch) { hideMentionDropdown(); return; }
  _mentionActive = true; _mentionStart = atIdx;
  showMentionDropdown(allMatch ? ['@all', ...matches] : matches, input);
}

function showMentionDropdown(names, input) {
  let dd = $('mention-dropdown');
  if (!dd) {
    dd = document.createElement('div'); dd.id = 'mention-dropdown'; dd.className = 'mention-dropdown';
    $('input-area')?.insertAdjacentElement('beforebegin', dd);
  }
  dd.innerHTML = '';
  names.slice(0, 6).forEach(name => {
    const btn = document.createElement('button');
    btn.className = name === '@all' ? 'mention-item mention-item-all' : 'mention-item';
    if (name === '@all') {
      btn.innerHTML = `<div class="mention-av mention-av-all">&#10022;</div><span>@all <small>&#8212; notify everyone</small></span>`;
    } else {
      btn.innerHTML = `<div class="mention-av" style="background:${avatarColor(name)}">${esc(initials(name))}</div><span>${esc(name)}</span>`;
    }
    btn.addEventListener('mousedown', e => { e.preventDefault(); insertMention(name, input); });
    dd.appendChild(btn);
  });
  dd.style.display = 'flex';
}

function hideMentionDropdown() {
  _mentionActive = false; _mentionStart = -1;
  const dd = $('mention-dropdown'); if (dd) dd.style.display = 'none';
}

function insertMention(name, input) {
  const val    = input.value, pos = input.selectionStart;
  // @all arrives pre-formatted as the literal string '@all' from the
  // dropdown; every other name is a plain member name needing the '@' added.
  const insert = name === '@all' ? '@all ' : '@' + name + ' ';
  const before = val.slice(0, _mentionStart) + insert;
  input.value  = before + val.slice(pos);
  const np = before.length; input.setSelectionRange(np, np);
  hideMentionDropdown(); input.focus();
}

function toggleSearch() {
  _searchActive = !_searchActive;
  const bar = $('search-bar'); if (!bar) return;
  if (_searchActive) {
    bar.style.display = 'flex'; requestAnimationFrame(() => bar.classList.add('visible'));
    bar.querySelector('input')?.focus(); $('search-btn')?.classList.add('active');
  } else {
    bar.classList.remove('visible'); setTimeout(() => { bar.style.display = 'none'; }, 250);
    clearSearch(); $('search-btn')?.classList.remove('active');
  }
}

let _searchDebounceTimer = null;
function doSearch(query) {
  clearTimeout(_searchDebounceTimer);
  _searchDebounceTimer = setTimeout(() => {
    const q = (query || '').toLowerCase().trim();
    let matchCount = 0;
    document.querySelectorAll('.msg-wrapper').forEach(w => {
      if (!q) { w.style.display = ''; return; }
      const txt = (w.querySelector('.msg-bubble')?.textContent || '').toLowerCase();
      const match = txt.includes(q);
      w.style.display = match ? '' : 'none';
      if (match) matchCount++;
    });
    const c = $('search-count');
    if (c) c.textContent = q ? `${matchCount} result${matchCount !== 1 ? 's' : ''}` : '';
  }, 120);
}

function clearSearch() {
  document.querySelectorAll('.msg-wrapper').forEach(w => w.style.display = '');
  const inp = $('search-bar')?.querySelector('input'); if (inp) inp.value = '';
  const c = $('search-count'); if (c) c.textContent = '';
}

export function showScrollFab() {
  const area = $('messages-area');
  const fab   = $('scroll-fab');
  if (!area || !fab) return;
  const fromBottom = area.scrollHeight - area.scrollTop - area.clientHeight;
  if (fromBottom > 120) {
    fab.style.display = 'flex';
    requestAnimationFrame(() => fab.classList.add('visible'));
    const badge = $('scroll-fab-badge');
    if (badge) {
      badge.textContent = _unreadCount > 0 ? (_unreadCount > 9 ? '9+' : _unreadCount) : '';
      badge.style.display = _unreadCount > 0 ? 'flex' : 'none';
    }
  }
}

function hideScrollFab() {
  const fab = $('scroll-fab');
  if (!fab) return;
  fab.classList.remove('visible');
  setTimeout(() => { if (!fab.classList.contains('visible')) fab.style.display = 'none'; }, 250);
}

function initScrollFab() {
  const area = $('messages-area');
  const fab  = $('scroll-fab');
  if (!area || !fab) return;
  let _scrollFrame = 0;
  area.addEventListener('scroll', () => {
    if (_scrollFrame) return;
    _scrollFrame = requestAnimationFrame(() => {
      _scrollFrame = 0;
      const fromBottom = area.scrollHeight - area.scrollTop - area.clientHeight;
      if (fromBottom < 60) {
        hideScrollFab();
        _setUnreadCount(0);
      } else if (fromBottom > 120) {
        showScrollFab();
      }
      // Scanning for newly-visible unread messages must NOT be gated on
      // being near the bottom — scrolling UP into history (or never
      // scrolling at all, in a short room) is exactly when a message
      // becomes visible without ever being "near the bottom", and it still
      // needs its read receipt acknowledged.
      _markVisibleAsRead();
    });
  }, { passive: true });
  fab.addEventListener('click', () => { scrollBottom(); hideScrollFab(); });
}


let _scrollDebounce = null;
export function scrollBottom() {
  // Debounce: during a batch of message renders only scroll once at the end
  if (_scrollDebounce) return;
  _scrollDebounce = requestAnimationFrame(() => {
    _scrollDebounce = null;
    const a = $('messages-area');
    if (!a) return;
    const dist = a.scrollHeight - a.scrollTop - a.clientHeight;
    const calm = window.matchMedia('(prefers-reduced-motion: reduce)').matches || dist > a.clientHeight * 1.5;
    a.scrollTo({ top: a.scrollHeight, behavior: calm ? 'auto' : 'smooth' });
    hideScrollFab();
    _setUnreadCount(0);
  });
}

// Re-scroll whenever the mobile on-screen keyboard opens/closes. The
// keyboard shrinks the visual viewport without necessarily triggering a
// normal 'resize' event the same way — without this, a message sent right
// as the keyboard opens (e.g. the very first message in an empty room,
// composed with the keyboard already up) could render at a scroll
// position that was correct for the pre-keyboard viewport, leaving it
// hidden above the now-smaller visible area, behind the header.
if (window.visualViewport) {
  let _vvResizeTimer = null;
  window.visualViewport.addEventListener('resize', () => {
    clearTimeout(_vvResizeTimer);
    _vvResizeTimer = setTimeout(() => {
      if ($('app')?.classList.contains('active')) scrollBottom();
    }, 80); // small debounce — keyboard resize fires several times while animating open/closed
  });
}


function copyRoomCode() {
  if (!state.roomCode) return;
  const code = state.roomCode, cb = () => toast('Code copied!', code, 'ok');
  if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(code).then(cb).catch(() => fbCopy(code, cb));
  else fbCopy(code, cb);
}

/* INVITE-TAG-BEGIN */
const _inviteTagCache = new Map();

// `epoch` defaults to the currently-joined room's live invite epoch
// (_roomInviteEpoch) so every existing call site that doesn't care about
// epochs keeps working unchanged. joinFromInvite() passes the TARGET room's
// epoch explicitly, since at that point the user hasn't joined it yet and
// _roomInviteEpoch would still reflect whatever room (if any) they were
// previously in. Folding the epoch into the PBKDF2 salt means rotating it
// (rotateInviteLink()) changes every tag this produces for that room, which
// is the entire revocation mechanism — no separate "revoked" list needed.
//
// Caches the in-flight PROMISE, not just the resolved tag — two concurrent
// callers for the same (code, epoch) (e.g. startChatListeners' prewarm
// racing a share-button tap) share one PBKDF2 computation (200,000
// iterations isn't free) instead of each running it separately.
function _inviteTagOf(code, epoch = _roomInviteEpoch) {
  const key = `${code}|${epoch}`;
  let pending = _inviteTagCache.get(key);
  if (!pending) {
    pending = (async () => {
      const enc = new TextEncoder();
      const material = await crypto.subtle.importKey('raw', enc.encode(String(code)), 'PBKDF2', false, ['deriveBits']);
      const bits = await crypto.subtle.deriveBits(
        { name: 'PBKDF2', hash: 'SHA-256', salt: enc.encode(`miut-invite-tag-v1:${epoch}`), iterations: 200000 },
        material, 48
      );
      let bin = '';
      for (const b of new Uint8Array(bits)) bin += String.fromCharCode(b);
      return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    })();
    _inviteTagCache.set(key, pending);
    pending.catch(() => _inviteTagCache.delete(key));
  }
  return pending;
}
/* INVITE-TAG-END */

let _inviteTag = '';
// True for a tag parsed from a current-format "#j=" link (joinFromInvite()
// enforces the epoch-aware match). False for a legacy ("#r="/"?r=") link,
// which predates inviteEpoch entirely and never carried a real tag to
// begin with — see _detectInviteParam()/_scrubLegacyInvite().
let _inviteTagStrict = false;

/* One QR look for the whole app (invite sheet, share fallback, key fingerprint): teal modules on the dark surface.
 * Generated on-device by window.MiutQR — the data never goes to a third-party QR service. Styled by .link-qr. */
const _QR_FG = '#4ecdc4', _QR_BG = '#091413';
function _qrSrc(data) { return window.MiutQR?.dataUrl(data, { fg: _QR_FG, bg: _QR_BG }) || ''; }

async function shareRoomLink() {
  if (!state.roomCode) return;
  const base = window.location.origin + window.location.pathname.replace('index.html', '');
  let tag;
  try { tag = await _inviteTagOf(state.roomCode); }
  catch { toast('Invite link', "Couldn't create the link. Please try again.", 'err'); return; }
  const url = `${base}#j=${tag}`;

  if (navigator.share) {
    navigator.share({
      title: 'Join my MIUT room',
      text:  "Tap to join — you'll need the room code to get in.",
      url,
    }).catch(() => {});
    return;
  }
  showLinkPanel();   // no native share sheet (desktop): the same invite sheet the 🔗 button opens
}

/** The apps an invite can be sent to, as plain links — no SDKs, no tracking, nothing is sent anywhere until the person taps
 *  one. Pure (link in, URLs out) so it can be tested. The room CODE is never part of any prefilled message: the link alone
 *  does not get anyone in, and the code is the secret that has to travel separately. */
function _shareTargets(url) {
  const text = 'Join my MIUT room \u2014 you\u2019ll need the room code to get in.';
  const full = text + ' ' + url, e = encodeURIComponent;
  return [
    { id: 'whatsapp', label: 'WhatsApp', href: 'https://wa.me/?text=' + e(full), newTab: true },
    { id: 'telegram', label: 'Telegram', href: 'https://t.me/share/url?url=' + e(url) + '&text=' + e(text), newTab: true },
    { id: 'sms',      label: 'Messages', href: 'sms:?&body=' + e(full) },
    { id: 'email',    label: 'Email',    href: 'mailto:?subject=' + e('Join my MIUT room') + '&body=' + e(full) },
  ];
}

/** 🔗 button: the in-app invite panel — QR, the link itself, one-tap sharing to apps, the room code, and (for admins)
 *  revoking every link handed out so far. The Share button next to it still opens the phone's native share sheet. */
async function showLinkPanel() {
  if (!state.roomCode) return;
  document.querySelectorAll('.link-sheet').forEach(n => n.remove());
  const base = window.location.origin + window.location.pathname.replace('index.html', '');
  const makeUrl = async () => `${base}#j=${await _inviteTagOf(state.roomCode)}`;
  let url;
  try { url = await makeUrl(); }
  catch { toast('Invite link', 'Couldn\u2019t create the link. Please try again.', 'err'); return; }

  const opener = document.activeElement;
  const mk = (tag, cls, text) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = text; return n; };
  const copy = (text, title, msg) => {
    const ok = () => toast(title, msg, 'link');
    if (navigator.clipboard && window.isSecureContext) navigator.clipboard.writeText(text).then(ok).catch(() => fbCopy(text, ok));
    else fbCopy(text, ok);
  };

  // Built from the app's standard modal parts (.modal-overlay > .modal > .modal-header + .modal-body), so it looks and
  // behaves like every other dialog; .link-sheet / .link-sheet-inner only add what is specific to this one.
  const root = mk('div', 'modal-overlay link-sheet');
  root.setAttribute('role', 'dialog'); root.setAttribute('aria-modal', 'true'); root.setAttribute('aria-label', 'Invite link');
  const box = mk('div', 'modal link-sheet-inner');
  const header = mk('div', 'modal-header');
  const closeBtn = mk('button', 'icon-btn'); closeBtn.type = 'button'; closeBtn.setAttribute('aria-label', 'Close');
  closeBtn.innerHTML = '<svg viewBox="0 0 20 20" fill="none" width="16" height="16" aria-hidden="true"><path d="M15 5L5 15M5 5l10 10" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg>';
  header.append(mk('h3', null, 'INVITE LINK'), closeBtn);
  const body = mk('div', 'modal-body');

  // QR + link
  const qr = mk('img', 'link-qr'); qr.alt = 'QR code for the invite link'; qr.width = 150; qr.height = 150;
  const qrNote = mk('p', 'link-note', 'Scan to open the invite. The room code is not in the link \u2014 send it separately.');
  const urlInput = mk('input', 'link-url'); urlInput.type = 'text'; urlInput.readOnly = true; urlInput.setAttribute('aria-label', 'Invite link');
  urlInput.addEventListener('focus', () => urlInput.select());
  const copyBtn = mk('button', 'link-btn', 'COPY'); copyBtn.type = 'button';
  const row = mk('div', 'link-row'); row.append(urlInput, copyBtn);

  // Share to apps
  const appsTitle = mk('div', 'link-sec-title', 'SEND VIA');
  const apps = mk('div', 'link-apps');
  const anchors = _shareTargets(url).map(t => {
    const a = mk('a', 'link-app', t.label); a.dataset.app = t.id;
    if (t.newTab) { a.target = '_blank'; a.rel = 'noopener noreferrer'; }
    apps.appendChild(a); return [t.id, a];
  });
  let nativeBtn = null;
  if (navigator.share) {
    nativeBtn = mk('button', 'link-app', 'More apps\u2026'); nativeBtn.type = 'button';
    nativeBtn.addEventListener('click', () => navigator.share({ title: 'Join my MIUT room', text: 'Tap to join \u2014 you\u2019ll need the room code to get in.', url }).catch(() => {}));
    apps.appendChild(nativeBtn);
  }

  // Room code (the secret that must travel separately)
  const codeTitle = mk('div', 'link-sec-title', 'ROOM CODE');
  const codeBtn = mk('button', 'link-btn secondary wide', 'COPY ROOM CODE'); codeBtn.type = 'button';
  const codeFine = mk('p', 'link-fine', 'Send the code in a different message or app from the link \u2014 anyone who has both can join.');

  // Revoke
  const revTitle = mk('div', 'link-sec-title', 'REVOKE');
  const resetBtn = mk('button', 'link-btn danger', 'RESET INVITE LINK'); resetBtn.type = 'button';
  const canManage = _canManage();
  resetBtn.disabled = !canManage;
  const revFine = mk('p', 'link-fine', canManage
    ? 'Makes every invite link shared so far stop working. People already in the room are not affected, and the encryption key is unchanged.'
    : 'Only room admins can reset the invite link.');
  const status = mk('p', 'link-status'); status.setAttribute('role', 'status'); status.setAttribute('aria-live', 'polite');

  body.append(qr, qrNote, row, appsTitle, apps, codeTitle, codeBtn, codeFine, revTitle, resetBtn, revFine, status);
  box.append(header, body);
  root.appendChild(box);
  document.body.appendChild(root);

  const refresh = () => {
    urlInput.value = url;
    qr.src = _qrSrc(url);
    qr.style.display = qr.src ? '' : 'none';
    const targets = _shareTargets(url);
    for (const [id, a] of anchors) a.href = targets.find(t => t.id === id).href;
  };
  refresh();

  let closed = false;
  const onKey = e => { if (e.key === 'Escape' && !$('nx-confirm')) { e.preventDefault(); closeSheet(); } };   // a confirm dialog on top gets Escape first
  function closeSheet() {
    if (closed) return; closed = true;
    document.removeEventListener('keydown', onKey);
    root.remove();
    try { opener && opener.focus && opener.focus(); } catch {}
  }
  document.addEventListener('keydown', onKey);
  closeBtn.addEventListener('click', closeSheet);
  root.addEventListener('click', e => { if (e.target === root) closeSheet(); });

  copyBtn.addEventListener('click', () => copy(url, 'Invite link copied', 'Send the room code separately.'));
  codeBtn.addEventListener('click', () => copy(state.roomCode, 'Room code copied', 'Send it separately from the link.'));
  resetBtn.addEventListener('click', async () => {
    if (!_canManage()) return;
    const before = _roomInviteEpoch;
    resetBtn.disabled = true;
    try { await rotateInviteLink(); } finally { resetBtn.disabled = !_canManage(); }
    if (_roomInviteEpoch !== before && !closed) {          // it really was reset → show the NEW link/QR, never the dead one
      try { url = await makeUrl(); refresh(); status.textContent = 'New link ready \u2713 \u2014 the old one no longer works.'; }
      catch { status.textContent = 'Link reset. Close and reopen this panel for the new link.'; }
    }
  });
  setTimeout(() => closeBtn.focus(), 30);
}

function _legacyInviteCode() {
  const hm = /^#r=(.+)$/.exec(window.location.hash || '');
  const r = hm ? hm[1] : new URLSearchParams(window.location.search).get('r');
  if (!r) return null;
  try {
    const decoded = decodeURIComponent(r);
    if (/^[a-zA-Z0-9 _\-@#!?+*=.]{6,64}$/.test(decoded)) return decoded;
  } catch {}
  try { return decodeURIComponent(escape(atob(r))); } catch { return null; }
}

async function _scrubLegacyInvite(code) {
  try {
    _inviteTag = await _inviteTagOf(code);
    window.history.replaceState({}, '', window.location.pathname + '#j=' + _inviteTag);
  } catch {
    window.history.replaceState({}, '', window.location.pathname);
  }
}

function _detectInviteParam() {
  try {
    const hm = /^#j=([A-Za-z0-9_-]{8})$/.exec(window.location.hash || '');
    if (hm) { _inviteTag = hm[1]; _inviteTagStrict = true; return hm[1]; }
    const legacy = _legacyInviteCode();
    if (!legacy) return null;
    _inviteTagStrict = false; // legacy links predate inviteEpoch — never enforced
    _scrubLegacyInvite(legacy);
    return 'legacy';
  } catch { return null; }
}

function showInviteScreen() {
  const inp = $('invite-code-input');
  if (inp) { inp.value = ''; inp.type = 'password'; }
  const err = $('invite-error'); if (err) err.textContent = '';
  const btn = $('invite-join-btn'); if (btn) btn.disabled = true;
  showScreen('invite-screen');
}

function cancelInvite() {
  _inviteTag = '';
  window.history.replaceState({}, '', window.location.pathname);
  showScreen('join-screen');
}

let _invPfT = 0, _invPfPasted = false;
// Called from the 'paste' binding below — a pasted invite/room code arrives
// whole in one 'input' event, so there's no "still typing" to debounce for;
// see the matching comment on input-room-code's own paste handling.
function _markInviteCodePasted() { _invPfPasted = true; }
function checkInviteCode(el) {
  clearTimeout(_invPfT); window.cancelPrefetch?.();
  const wasPaste = _invPfPasted; _invPfPasted = false;
  // Once the code already looks complete (same test the Join button uses to
  // enable itself), a further pause means "about to tap Join", not "still
  // typing" — shrink the wait so prefetch isn't racing the tap. Below that
  // length almost nothing passes this check, so it doesn't add extra
  // registry lookups on ordinary mid-typing pauses — see the matching
  // comment on input-room-code's own handler.
  { const v = el.value; const trimmed = v.trim();
    const looksDone = _ROOM_CODE_RE.test(trimmed) && trimmed.length >= 8;
    const delay = wasPaste ? 0 : (looksDone ? 150 : 450);
    _invPfT = setTimeout(() => window.prefetchRoom?.(v), delay); }
  const btn = $('invite-join-btn');
  const err = $('invite-error'); if (err) err.textContent = '';
  const code = el.value.trim();
  if (btn) btn.disabled = !_ROOM_CODE_RE.test(code) || code.length < 8;
}

async function joinFromInvite() {
  const inp  = $('invite-code-input');
  const code = (inp?.value || '').trim();
  const err  = $('invite-error');
  if (!validateRoomCode(code)) {
    if (err) err.textContent = 'Room code contains invalid characters.';
    return;
  }
  // The edge rate-limit call used to be awaited BEFORE anything else (a full serial round trip). Start it now and let it
  // overlap the shard lookup, exactly like handleEnter. A purely local refusal (token bucket empty) settles instantly,
  // so it still stops the join before any lookup is made; the slower edge verdict is applied before any room access.
  const _rl = checkRateLimit('enter');
  _rl.catch(() => {});
  const _setJoinBtn = (on) => { const b = $('invite-join-btn'); if (!b) return; b.disabled = on; const sp = b.querySelector('span'); if (sp) sp.textContent = on ? 'Joining…' : 'JOIN ROOM'; };
  if ((await Promise.race([_rl, Promise.resolve(null)])) === false) return;

  const btn = $('invite-join-btn');
  _setJoinBtn(true);
  _perfStart();

  try {
    // Resolve the room's SHARD first, then authenticate against THAT
    // project — see ensureAuth's comment for why order matters here.
    db = await getDb(code);
    _perfMark('shard');
    const _dbName = window.getCurrentDbName?.(code) || 'miut-db0';
    const [uid, _allowed] = await Promise.all([getUID(_dbName), _rl.catch(() => true)]);
    if (!_allowed) { _setJoinBtn(false); return; }
    _perfMark('auth');
    // Room doc + the caller's member doc in one round trip (the member read used to wait for the room read).
    const _rm = await _readRoomAndMember(code, db, uid, window.takePrefetchSnap?.(code));
    const roomSnap = _rm.roomSnap;
    _perfMark('room+member');
    if (!roomSnap.exists) {
      if (window.isRoomExpired?.(code)) {
        _ping('join_failed', 1, { why: 'expired' });
        if (err) err.textContent = 'This room has expired and was deleted.';
        if (btn) { btn.disabled = false; const sp = btn.querySelector('span'); if (sp) sp.textContent = 'Join Room'; }
        return;
      }
      _ping('join_failed', 1, { why: 'not_found' });
      _recordWrongCode();
      if (err) err.textContent = 'Room not found — check the code and try again.';
      if (btn) { btn.disabled = false; const sp = btn.querySelector('span'); if (sp) sp.textContent = 'Join Room'; }
      return;
    }

    // Moved here from before the shard/snapshot resolution above — this check
    // now needs the room's CURRENT inviteEpoch from Firestore, since rotating
    // it (rotateInviteLink()) intentionally changes what tag a given room
    // code produces, invalidating any link generated before the rotation.
    // Skipped entirely for legacy-format (#r=/?r=) links — see
    // _detectInviteParam()/_inviteTagStrict.
    if (_inviteTag && _inviteTagStrict) {
      const liveEpoch = roomSnap.data()?.inviteEpoch || 0;
      if ((await _inviteTagOf(code, liveEpoch)) !== _inviteTag) {
        if (err) err.textContent = 'This invite link is no longer valid — ask for a fresh one.';
        if (btn) { btn.disabled = false; const sp = btn.querySelector('span'); if (sp) sp.textContent = 'Join Room'; }
        return;
      }
    }

    _saveWrongState({ wrongCount: 0, lockedUntil: 0 });
    if ((roomSnap.data()?.blockedUsers || []).includes(uid)) {
      _ping('join_failed', 1, { why: 'blocked' });
      if (err) err.textContent = 'You have been blocked from this room by an admin.';
      if (btn) { btn.disabled = false; const sp = btn.querySelector('span'); if (sp) sp.textContent = 'Join Room'; }
      return;
    }
    _roomEpoch = roomSnap.data()?.epoch || 0;
    _roomInviteEpoch = roomSnap.data()?.inviteEpoch || 0;
    _roomSalt  = roomSnap.data()?.salt  || null;
    _roomTtlMs = Number(roomSnap.data()?.msgTtlMs) > 0 ? Number(roomSnap.data().msgTtlMs) : 0;
      _membersCanManage = roomSnap.data()?.membersCanManage === true;
    { const _iv = roomSnap.data()?.inactivityTtlMs; _roomExpiryMs = _iv !== undefined ? _iv : 300000; }
    _healRoomSchema(code, roomSnap.data()).catch(() => {});
    _primeCrypto(code, _roomEpoch, _roomSalt);
    const memberSnap = (await _rm.memberRead) || await db.collection('rooms').doc(code).collection('members').doc(uid).get();
    const prevData   = memberSnap.exists ? memberSnap.data() : null;
    const wasApproved = prevData?.approved === true;

    state.me = await buildMe(resolveName(), _dbName); state.roomCode = code;
    saveSession(); saveRoom(code);

    window.history.replaceState({}, '', window.location.pathname);

    if (wasApproved) {
      await registerPresence(prevData.role || 'member', true, false, prevData);
      sendSys(`${state.me.name} rejoined the room`).catch(() => {});
      _ping('room_joined', 1, { kind: 'rejoin' });
      bootApp();
    } else {
      const approvalRequired = roomSnap.data()?.approvalRequired === true;
      _setRoomPush(roomSnap.data());
      if (approvalRequired) {
        await registerPresence('member', false, !prevData, prevData);
        _notifyRoomEvent('join-request'); // admins only — see functions/api/notify.js
        _ping('room_joined', 1, { kind: 'pending' });
        showWaitingScreen();
      } else {
        await registerPresence('member', true, !prevData, prevData);
        sendSys(`${state.me.name} joined the room`).catch(() => {});
        _notifyRoomEvent('member-joined'); // everyone else already in the room
        _ping('room_joined', 1, { kind: 'new' });
        bootApp();
      }
    }
  } catch(e) {
    const { title, detail } = _classifyError(e, { kind: 'enter' });
    if (err) err.textContent = `${title} — ${detail}`;
    if (btn) { btn.disabled = false; btn.querySelector('span').textContent = 'JOIN ROOM'; }
  }
}
function fbCopy(text, cb) {
  const el = Object.assign(document.createElement('textarea'), { value: text });
  el.style.cssText = 'position:fixed;left:-9999px;opacity:0';
  document.body.appendChild(el); el.focus(); el.select();
  try { document.execCommand('copy'); cb(); } catch {}
  document.body.removeChild(el);
}

function toggleVis(inputId, btnId) {
  const inp = $(inputId), btn = $(btnId); if (!inp || !btn) return;
  inp.type = inp.type === 'text' ? 'password' : 'text';
  btn.querySelector('.eye-open').style.display  = inp.type === 'password' ? 'block' : 'none';
  btn.querySelector('.eye-closed').style.display = inp.type === 'password' ? 'none'  : 'block';
}

async function _handoffAdminRole(roomCodeOverride, meOverride) {
  // Optional overrides let this run safely in background cleanup after
  // handleLogout has already cleared the global `state` — every reference
  // below uses these captured values, not `state.*`.
  const _roomCode = roomCodeOverride || state.roomCode;
  const _me       = meOverride || state.me;
  if (!_roomCode || !_me) return;
  try {
    const snap = await db.collection('rooms').doc(_roomCode)
      .collection('members')
      .where('online', '==', true)
      .where('approved', '==', true)
      .get();

    let nextUid = null, nextName = null;

    // First try online members
    snap.forEach(doc => {
      if (doc.id !== _me.id && doc.data().role !== 'admin' && !nextUid) {
        nextUid  = doc.id;
        nextName = doc.data().name;
      }
    });

    // If no online members found, fall back to any approved member (even offline)
    if (!nextUid) {
      const allSnap = await db.collection('rooms').doc(_roomCode)
        .collection('members')
        .where('approved', '==', true)
        .get();
      allSnap.forEach(doc => {
        if (doc.id !== _me.id && doc.data().role !== 'admin' && !nextUid) {
          nextUid  = doc.id;
          nextName = doc.data().name;
        }
      });
    }

    if (nextUid) {
      await db.collection('rooms').doc(_roomCode)
        .collection('members').doc(nextUid)
        .update({ role: 'admin' });
      await sendSys(`${nextName} is now an admin ◆`, _roomCode, _me, { silent: true, icon: 'star' });
    }
  } catch {}
}

let _logoutBusy = false;
async function handleLogout() {
  if (_logoutBusy) return;   // a double tap would otherwise run the whole leave flow, and its "left the room" notice, twice
  _logoutBusy = true;
  try { await _handleLogoutOnce(); }
  finally { _logoutBusy = false; }
}

async function _handleLogoutOnce() {
  // Note: this only warns about expiry if leaving would empty the room —
  // if others are still online, the room stays alive regardless of the
  // expiry setting (expiry only counts once everyone has left).
  const _leavingRoomCode = state.roomCode;
  const _leavingMe       = state.me;
  const _othersLive = _leavingRoomCode && _leavingMe ? await _liveOthersCount(_leavingRoomCode, _leavingMe.id) : null;
  const _leavingEmptiesRoom = _othersLive === null ? _onlineCount <= 1 : _othersLive === 0;
  let _rejoinNote;
  if (!_leavingEmptiesRoom) {
    _rejoinNote = 'You can rejoin using the room code — others are still in the room, so it stays open.';
  } else if (_roomExpiryMs === -1) {
    _rejoinNote = 'You can rejoin at any time using the room code — this room never auto-expires.';
  } else if (_roomExpiryMs === 0) {
    _rejoinNote = "You'll be the last one out — this room deletes instantly once you leave (Room Expiry: Instant).";
  } else {
    _rejoinNote = `You'll be the last one out — this room auto-deletes ${_fmtRoomTtl(_roomExpiryMs)} after you leave, unless someone rejoins first.`;
  }
  const ok = await showConfirm('Leave Room?', _rejoinNote, 'LEAVE');
  if (!ok) return;

  // Snapshot everything the background cleanup below will need — state.*
  // gets cleared in the next few lines so the UI can close instantly.
  const _wasAdmin        = state.me?.role === 'admin';

  clearMyTyping();
  clearInterval(_heartbeat);

  // D7: stop approval listener if pending
  if (_unsubApproval) { try { _unsubApproval(); } catch {} _unsubApproval = null; }
  _isAdmin = false;
  _membersCanManage = false;
  _lastMembersSnap = null;

  // ── Instant local close ────────────────────────────────────────────────
  // Everything below is local-only (no network waits), so the room view
  // closes and the feedback prompt appears immediately, instead of waiting
  // on the Firestore round trips below.
  try {
    stopListeners();
    localStorage.removeItem(CONFIG.SESSION_KEY);
    localStorage.removeItem(CONFIG.ROOM_KEY);
    state.me = null; state.roomCode = null;
    _renderedIds.clear(); _lastCachedTs = 0;

    // PART 4: tear down screen protection on logout
    if (typeof destroyScreenProtection === 'function') {
      try { destroyScreenProtection(); } catch (_e) {}
    }

    const ma = $('messages-area'); if (ma) ma.innerHTML = '';
    const ml = $('members-list');  if (ml) ml.innerHTML = '';
    const oc = $('online-count');  if (oc) oc.textContent = '0';

    closeSidebar();
    showScreen('join-screen');

    [$('input-create-code'), $('input-room-code')].forEach(el => { if (el) el.value = ''; });
    const je = $('join-error'); if (je) je.textContent = '';
    switchJoinTab('create');
  } catch (e) {
    _log('warn', '[MIUT] Logout teardown hit an error (continuing):', e);
  } finally {
    // Ask how the session went — anonymous, skippable, stored in /feedback
    // (a sibling of /rooms in Firestore). Runs even if a step above failed,
    // so a network hiccup never silently swallows the prompt.
    _loadFeedback().then(m => m.showFeedbackModal(_leavingRoomCode)).catch(() => {});
  }

  // ── Background network cleanup (fire-and-forget) ───────────────────────
  // Runs after the UI has already closed. Each step is independently
  // caught — a failure here never affects what the person already sees.
  if (_leavingRoomCode && _leavingMe) {
    (async () => {
      try {
        if (_wasAdmin) await _handoffAdminRole(_leavingRoomCode, _leavingMe);
      } catch (e) { _log('warn', '[MIUT] Admin handoff failed:', e); }

      try {
        await sendSys(`${_leavingMe.name} left the room`, _leavingRoomCode, _leavingMe);
      } catch (e) { _log('warn', '[MIUT] Leave system message failed:', e); }

      try {
        await db.collection('rooms').doc(_leavingRoomCode).collection('members').doc(_leavingMe.id)
          .update({ online: false });
      } catch (e) { _log('warn', '[MIUT] Marking offline failed:', e); }

      // This is the critical piece that makes Room Expiry (Instant, 5 min,
      // etc.) actually take effect: startPresenceListener's empty-room
      // detection only runs on a client that still has an active presence
      // listener, but stopListeners() above already tore this client's
      // down as part of closing instantly. If you're the last person out,
      // nobody's listener is left running to ever notice the room emptied
      // — so without calling this directly here, Instant (and every other
      // Room Expiry setting) silently never fired, and the room stayed
      // rejoinable indefinitely. Calling it explicitly from the leaving
      // client closes that gap regardless of whether anyone else happens
      // to be watching.
      if (_leavingEmptiesRoom) {
        try { await _handleRoomBecameEmpty(_leavingRoomCode); }
        catch (e) { _log('warn', '[MIUT] Empty-room expiry check failed:', e); }
      }
    })();
  }
}

function openSettings() {
  const st = $('sound-toggle'), et = $('enter-to-send-toggle');
  const ap = $('approval-toggle'), approvalRow = $('approval-setting-row');
  if (st) st.checked = state.prefs.sound;
  if (et) et.checked = !!state.prefs.enterToSend;
  _syncAppearanceControls();

  const alt = $('applock-toggle'), altSub = $('applock-setting-sublabel');
  if (alt) {
    alt.checked = !!state.prefs.appLock && !!localStorage.getItem(APPLOCK_CRED_KEY);
    _appLockSupported().then(supported => {
      if (!supported) {
        alt.disabled = true;
        if (altSub) altSub.textContent = 'Not supported on this device or browser';
      } else {
        alt.disabled = false;
        if (altSub) altSub.textContent = 'Require fingerprint or Face ID to open MIUT';
      }
    });
  }

  // Checked state is the AND of two different things: the browser's own
  // Notification.permission (can only ever go from 'default' -> 'granted'
  // or 'denied' via JS, never back — only the person can undo "denied" in
  // their browser's own site settings) and state.prefs.pushEnabled (our
  // own record of whether THEY last chose on or off via this toggle).
  // Using permission alone was the bug: it can never report "off" once
  // granted, so the box silently re-checked itself open every time this
  // panel re-rendered, no matter what the person had just switched it to.
  const pt = $('push-toggle'), ptSub = $('push-setting-sublabel');
  if (pt) {
    const supported = ('Notification' in window) && ('serviceWorker' in navigator);
    const perm = supported ? Notification.permission : 'unsupported';
    pt.checked  = perm === 'granted' && !!state.prefs.pushEnabled;
    pt.disabled = perm === 'denied' || !supported;
    if (ptSub) {
      ptSub.textContent =
        perm === 'denied'      ? 'Blocked in your browser’s site settings — re-enable it there first' :
        !supported             ? 'Not supported in this browser' :
                                  'Alerts when the app is closed or backgrounded';
    }
  }

  const rotateRow = $('rotate-key-row');
  const inviteRotateRow = $('invite-rotate-row');
  const auditLogRow = $('audit-log-row');
  if (approvalRow) approvalRow.style.display = _canManage() ? 'flex' : 'none';
  if (rotateRow)   rotateRow.style.display   = _canManage() ? 'flex' : 'none';
  if (inviteRotateRow) inviteRotateRow.style.display = _canManage() ? 'flex' : 'none';
  if (auditLogRow) auditLogRow.style.display = _canManage() ? 'flex' : 'none';
  const manageRow = $('members-manage-row');
  if (manageRow) {
    manageRow.style.display = _isAdmin ? 'flex' : 'none';
    const mt = $('members-manage-toggle');
    if (mt) mt.checked = _membersCanManage;
  }
  const ttlRow = $('ttl-row');
  if (ttlRow) {
    ttlRow.style.display = _canManage() ? 'flex' : 'none';
    const sel = $('ttl-select');
    if (sel) {
      const opts = [...sel.options].map(o => +o.value);
      const best = opts.reduce((a, b) => Math.abs(b - _roomTtlMs) < Math.abs(a - _roomTtlMs) ? b : a, 0);
      sel.value = String(best);
      _syncDropdownSelect('ttl-select');
    }
    const ttlEl = $('ttl-display'); if (ttlEl) ttlEl.textContent = _fmtTtl(_roomTtlMs);
  }
  const roomTtlRow = $('room-ttl-row');
  if (roomTtlRow) {
    roomTtlRow.style.display = _canManage() ? 'flex' : 'none';
    const rSel = $('room-ttl-select');
    if (rSel) { rSel.value = String(_roomExpiryMs); _syncDropdownSelect('room-ttl-select'); }
    const rTtlEl = $('room-ttl-sublabel'); if (rTtlEl) rTtlEl.textContent = _fmtRoomExpirySentence(_roomExpiryMs);
  }
  const epochEl = $('epoch-display');
  if (epochEl) epochEl.textContent = String(_roomEpoch);

  if (ap && _canManage() && state.roomCode) {
    ap.checked = false;
    _setApprovalWarning(false);
    db.collection('rooms').doc(state.roomCode).get()
      .then(s => {
        const required = s.data()?.approvalRequired === true;
        if (ap) ap.checked = required;
        _setApprovalWarning(required);
      })
      .catch(() => {});
  }
  $('settings-modal').style.display = 'flex';
}

function closeSettings() { $('settings-modal').style.display = 'none'; }
function closeModal(e)   { if (e.target.classList.contains('modal-overlay')) closeSettings(); }

function toggleSoundAlerts()   { state.prefs.sound         = $('sound-toggle').checked; _persistPrefs(); }
// Push isn't a plain stored pref like the others — flipping it has to
// actually call the browser's permission/subscription APIs (in
// sw-bridge.js), and the box can get flipped back by openSettings() on
// next open if the browser denies/revokes it underneath us.
async function togglePushNotifications() {
  const pt = $('push-toggle');
  if (!pt) return;
  if (pt.checked) {
    const result = await window.requestPushPermission?.();
    if (result !== 'granted') {
      pt.checked = false;
      // requestPushPermission() used to collapse every failure into a
      // silent 'granted', so this toggle always reported success even
      // when nothing had actually been subscribed or saved. It now
      // returns a specific reason — surface it instead of guessing.
      const detail = window._pushLastError || '';
      if (result === 'denied') {
        toast('Notifications blocked', 'Allow them in your browser’s site settings', 'err');
      } else if (result === 'unsupported') {
        toast('Not supported', 'This browser doesn’t support push notifications', 'err');
      } else if (result === 'no-room') {
        toast('Couldn’t save', 'Join a room first, then try the toggle again', 'err');
      } else if (result === 'subscribe-failed') {
        toast('Couldn’t subscribe', detail || 'Your browser rejected the push subscription — try again or reload the app', 'err');
      } else if (result === 'save-failed') {
        // Shows the real Firestore error code/message (e.g.
        // "permission-denied") instead of a guess, so whatever's actually
        // wrong is visible right on the phone without needing devtools.
        // `detail` carries the raw server code for maintainers — classify it so the
        // person sees what it means and what to do, not "permission-denied".
        const _pi = window.MiutHeal?.classify({ message: detail || '' }, { kind: 'push' });
        toast('Couldn’t turn on notifications', _pi ? _pi.detail : 'The server couldn’t save your notification setup. Try again in a moment.', 'err');
      }
    } else {
      state.prefs.pushEnabled = true;
      try { localStorage.setItem(CONFIG.PREFS_KEY, JSON.stringify(state.prefs)); } catch {}
      toast('Notifications on', '', 'ok');
    }
  } else {
    state.prefs.pushEnabled = false;
    try { localStorage.setItem(CONFIG.PREFS_KEY, JSON.stringify(state.prefs)); } catch {}
    await window.disablePush?.();
  }
}
function toggleEnterToSend()   { state.prefs.enterToSend   = $('enter-to-send-toggle').checked; _persistPrefs(); }

// App Lock asks the OS for a fingerprint/Face ID (or device PIN, as a
// fallback) prompt before MIUT shows anything. Turning it on registers a
// WebAuthn "platform authenticator" credential right here in the browser —
// nothing is sent to our own server, so there's no backend attestation
// step, just a credential id kept in localStorage that we challenge against
// on every launch.
async function toggleAppLock() {
  const at = $('applock-toggle');
  if (!at) return;
  if (at.checked) {
    const ok = await enableAppLock();
    at.checked = ok;
  } else {
    disableAppLock();
  }
}

function toggleMembersManage() {
  if (!_isAdmin || !state.roomCode) return;
  const on = $('members-manage-toggle')?.checked ?? false;
  db.collection('rooms').doc(state.roomCode)
    .update({ membersCanManage: on })
    .then(() => {
      toast(
        on ? 'Member controls ON' : 'Member controls OFF',
        on ? 'Every member can now remove users and edit settings' : 'Only admins can manage the room',
        on ? 'lock' : 'shield'
      );
      sendSys(
        on ? `${state.me.name} let every member manage the room` : `${state.me.name} limited room management to admins`,
        null, null, { silent: true, icon: 'shield' }
      ).catch(() => {});
    })
    .catch(() => { const t = $('members-manage-toggle'); if (t) t.checked = !on; });
}

// Shows/hides the "anyone can join without approval" warning in the
// settings panel. `required` mirrors approvalRequired: true (gate on) ->
// hidden, false (gate off) -> shown, since that's exactly the state
// where an admin could join-link-share without realizing approval isn't
// actually gating entry.
function _setApprovalWarning(required) {
  const w = $('approval-warning');
  if (w) w.style.display = required ? 'none' : 'flex';
}

function toggleApprovalGate() {
  if (!_canManage() || !state.roomCode) return;
  const on = $('approval-toggle')?.checked ?? false;
  _setApprovalWarning(on); // optimistic — flip immediately, don't wait on the network round-trip
  db.collection('rooms').doc(state.roomCode)
    .update({ approvalRequired: on })
    .then(() => toast(
      on ? 'Approval gate ON' : 'Approval gate OFF',
      on ? 'New members must be approved' : 'Anyone with the code can join freely',
      on ? 'lock' : '🔓'
    ))
    .catch(() => {
      // revert on failure — both the toggle and the warning it drives
      const t = $('approval-toggle');
      if (t) t.checked = !on;
      _setApprovalWarning(!on);
    });
}


function showConfirm(title, msg, confirmLabel = 'CONFIRM') {
  return new Promise(resolve => {
    $('nx-confirm')?.remove();
    const ov = document.createElement('div');
    ov.id = 'nx-confirm';
    ov.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,0.92);z-index:9999;display:flex;align-items:center;justify-content:center;padding:24px';
    const box = document.createElement('div');
    // Was --surface2 / --teal-border — neither var exists in style.css, so this
    // card rendered fully transparent and invisible (e.g. the Leave Room dialog).
    // Real tokens: --surf2 (card surface) and --teal-b (teal-tinted border).
    box.className = 'ann-glass-pop';
    box.style.cssText = 'background:var(--glass2);border:1px solid var(--teal-b);border-radius:14px;padding:28px 24px;max-width:320px;width:100%;display:flex;flex-direction:column;gap:18px;box-shadow:var(--sh-glass),0 16px 48px rgba(0,0,0,0.6)';
    const h = document.createElement('div'); h.style.cssText = 'font-family:var(--fui);font-size:.9rem;font-weight:700;color:#fff;letter-spacing:1px'; h.textContent = title;
    const m = document.createElement('div'); m.style.cssText = 'font-size:.75rem;color:var(--text2);line-height:1.7;font-family:var(--fmono)'; m.textContent = msg;
    const row = document.createElement('div'); row.style.cssText = 'display:flex;gap:10px;justify-content:flex-end';
    const no  = document.createElement('button'); no.textContent = 'CANCEL'; no.style.cssText = 'padding:10px 20px;border-radius:8px;background:transparent;border:1px solid var(--border);color:var(--text2);font-family:var(--fui);font-size:.68rem;font-weight:700;letter-spacing:2px;cursor:pointer';
    const yes = document.createElement('button'); yes.textContent = confirmLabel;  yes.style.cssText = 'padding:10px 20px;border-radius:8px;background:var(--danger);border:1px solid var(--danger);color:#fff;font-family:var(--fui);font-size:.68rem;font-weight:700;letter-spacing:2px;cursor:pointer';
    const done = v => { ov.remove(); resolve(v); };
    no.addEventListener('click', () => done(false));
    yes.addEventListener('click', () => done(true));
    ov.addEventListener('click', e => { if (e.target === ov) done(false); });
    row.append(no, yes); box.append(h, m, row); ov.appendChild(box); document.body.appendChild(ov);
    setTimeout(() => no.focus(), 40);
  });
}

// #join-error is one shared element used by BOTH the Create and Enter/Join
// tabs (see src/index.html). Every error shown through it is inherently
// about whichever tab was active when it fired — there's no such thing as
// a "global" error here — so switchJoinTab() uses this tag to clear a
// stale error left over from the OTHER tab instead of leaving it visible
// after switching away and back.
function _activeJoinTab() {
  return document.querySelector('.join-tab-panel.active')?.id === 'tab-create' ? 'create' : 'enter';
}

function showError(msg, type) {
  const el = $('join-error'); if (!el) return;
  el.textContent = msg;
  el.className = 'error-msg' + (type ? ' error-' + type : '');
  el.dataset.tab = _activeJoinTab();
  if (msg) {
    el.style.animation = 'none';
    requestAnimationFrame(() => { el.style.animation = 'shake .3s ease'; });
  }
}

function showSmartError(e, context) {
  // ── Debug logging for "access denied on a correct room code" reports ──
  // Every path that shows the user an error funnels through here (both
  // handleCreate's and handleEnter's entire bodies are wrapped in one
  // try/catch that lands here). Up to now this discarded the actual
  // Firebase error the instant it got classified into a generic string —
  // "Access denied — You don't have permission" told nobody, including
  // us, which Firestore path was denied, which shard it happened on, or
  // what uid was signed in at the time. Logging all of that here, in one
  // place, means the next report can carry real evidence instead of just
  // the generic message the user already told us about.
  try {
    const _code       = ($('input-room-code')?.value || $('input-create-code')?.value || '').trim();
    const _roomForLog = state.roomCode || _code || '(unknown)';
    const _dbForLog    = window.getCurrentDbName?.(_roomForLog) || '(unresolved)';
    _log('error', `[MIUT access] showSmartError context=${context} room=${_roomForLog} shard=${_dbForLog} uid=${state.me?.id || '(none)'} code=${e?.code || '(none)'} message=${e?.message || String(e)}`);
    if (e?.stack) _log('debug', '[MIUT access] stack:', e.stack);
  } catch {}
  const { title, detail, icon, type, retry: _retryable, auto: _autoFix } = _classifyError(e, { kind: context });
  // Build error with SVG icon in a span
  const _errSvg = _toastIcon(icon);
  const errEl2 = $('join-error');
  if (errEl2) {
    errEl2.innerHTML = `<span class="err-icon">${_errSvg}</span>${esc(title + ' — ' + detail)}`;
    errEl2.className = 'error-msg' + (type ? ' error-' + type : '');
    errEl2.dataset.tab = context === 'create' ? 'create' : 'enter';
    errEl2.style.animation = 'none';
    requestAnimationFrame(() => { errEl2.style.animation = 'shake .3s ease'; });
    _healInBackground(errEl2, _autoFix, context);
    return;
  }
  showError(title + ' — ' + detail, type);
  // For anything a retry can plausibly fix, inject a Retry button below the error message
  if (_retryable || type === 'network' || type === 'auth') {
    const errEl = $('join-error');
    if (errEl) {
      const retryFn = context === 'create' ? handleCreate : handleEnter;
      const existing = errEl.parentNode.querySelector('.error-retry-btn');
      if (existing) existing.remove();
      const btn = document.createElement('button');
      btn.className = 'error-retry-btn';
      btn.innerHTML = '<svg viewBox="0 0 20 20" fill="none" width="12" height="12"><path d="M4 4v4h4M16 16v-4h-4" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/><path d="M4.3 12A7 7 0 0015.7 8M15.7 8A7 7 0 004.3 12" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"/></svg> RETRY';
      btn.addEventListener('click', () => { btn.remove(); _authReady = null; retryFn(); });
      errEl.insertAdjacentElement('afterend', btn);
    }
  }
}
function setLoading(btn, on, label) {
  if (!btn) return;
  const span = btn.querySelector('span');
  clearTimeout(btn._healT1); clearTimeout(btn._healT2);
  if (on)  {
    if (span) { btn.dataset.orig = span.textContent; span.textContent = label; } btn.disabled = true;
    // Watchdog: a promise that never settles used to leave this button on
    // "Creating…/Connecting…" forever. Say so honestly at 25 s, unlock at 40 s.
    btn.dataset.healSince = String(Date.now());
    btn._healT1 = setTimeout(() => {
      if (btn.disabled) window.MiutHeal?.handle({ code: 'heal/timeout', message: 'timed out' }, { kind: 'wait', dedupeMs: 60000 });
    }, 25000);
    btn._healT2 = setTimeout(() => {
      if (btn.disabled && btn.dataset.healSince) window.MiutHeal?.unstickUI();
    }, 40000);
  }
  else     { if (span && btn.dataset.orig) span.textContent = btn.dataset.orig; btn.disabled = false; delete btn.dataset.healSince; }
}

function setupClipboardPaste() {
  document.addEventListener('paste', async e => {
    if (!state.roomCode || !state.me) return;
    const items = e.clipboardData?.items;
    if (!items) return;
    for (const item of items) {
      if (item.type.startsWith('image/')) {
        e.preventDefault();
        const file = item.getAsFile();
        if (file) { try { await (await _loadFileTransfer()).handleFileAttach({ target: { files: [file], value: '' } }); } catch {} }
        return;
      }
    }
  });
}

export function updateActionBtn() {
  const btn = $('send-btn');
  if (!btn) return;
  const hasText = ($('msg-input')?.value || '').trim().length > 0;
  btn.classList.toggle('has-input', hasText);
}

function setupActionBtn() {
  const btn = $('send-btn');
  if (!btn) return;
  let _lastTouchSend = 0;
  btn.addEventListener('click', () => {
    if (Date.now() - _lastTouchSend < 800) return;   // the click a browser synthesizes after the touch we already handled
    sendMessage();
  });
  btn.addEventListener('touchstart', e => {
    e.preventDefault();
    _lastTouchSend = Date.now();
    sendMessage();
  }, { passive: false });
}
/* ──────────────────────────────────────────
   PUSH NOTIFICATIONS — triggering (sending side)
   Opt-in only: there is no auto-prompt anywhere in the send path. The
   ONLY way notification permission ever gets requested is the person
   turning on the "PUSH NOTIFICATIONS" toggle in Settings themselves —
   see togglePushNotifications() and window.requestPushPermission() in
   sw-bridge.js. Once granted, it just stays on (synced per room via
   window.syncPushSubscriptionForRoom() after joining — see
   startChatListeners()); nothing here asks again.

   _notifyRoomOfNewMessage(): fire-and-forget POST to /api/notify, called
   right after a message successfully lands in Firestore (both text send
   and file send call this), which fans the actual Web Push out
   server-side to every other member of this room who has a saved
   subscription. Only roomCode/shard/senderId/senderName cross the wire —
   never message content, so this never touches E2EE.
────────────────────────────────────────── */
// Generic version of the fire-and-forget /api/notify call — handles three
// event types server-side now (see functions/api/notify.js): 'message'
// (default), 'join-request' (fired when someone asks to join a gated
// room — goes to admins only), and 'member-joined' (fired once a join is
// actually final — goes to everyone else already in the room). `extra`
// can override senderId/senderName, which matters for 'member-joined'
// when an ADMIN's approval is what finalizes someone ELSE's join: the
// notification should be about the new member, not the admin who
// clicked approve.
function _setRoomPush(data) {
  _roomPushUids = Array.isArray(data?.pushUids) ? data.pushUids : null;
}

function _nobodyToPush() {
  if (!Array.isArray(_roomPushUids)) return false;
  const me = state.me?.id;
  return !_roomPushUids.some(u => u !== me);
}

function _notifyRoomEvent(type, extra = {}) {
  if (!state.roomCode) return;
  if (type !== 'sync' && _nobodyToPush()) return;
  try {
    fetch('/api/notify', {
      method:  'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        roomCode:   window.__miutRoomDocId(state.roomCode),
        shard:      db?.app?.name || 'miut-db0',
        type,
        indexCount: Array.isArray(_roomPushUids) ? _roomPushUids.length : null,
        senderId:   state.me?.id   || '',
        senderName: state.me?.name || '',
        ...extra,
      }),
    }).catch(() => {});
  } catch {}
}

window.getRoomPushUids = () => _roomPushUids;
window.syncPushRoomIndex = () => {
  const me = state.me?.id;
  if (!me || !state.roomCode) return;
  _notifyRoomEvent('sync');
};

export function _notifyRoomOfNewMessage() {
  if (!state.me?.id) return;
  _notifyRoomEvent('message');
}

let _audioCtx = null;
function _getAudioCtx() {
  if (!_audioCtx) _audioCtx = new (window.AudioContext || window.webkitAudioContext)();
  if (_audioCtx.state === 'suspended') _audioCtx.resume().catch(() => {});
  return _audioCtx;
}

export function playSound(type) {
  if (!state.prefs.sound) return;
  try {
    const ctx  = _getAudioCtx();
    const osc  = ctx.createOscillator();
    const gain = ctx.createGain();
    osc.connect(gain); gain.connect(ctx.destination);
    const s = { send:{freq:880,dur:.08,vol:.08}, receive:{freq:660,dur:.12,vol:.1} }[type] || {freq:880,dur:.08,vol:.08};
    osc.type = 'sine'; osc.frequency.value = s.freq;
    gain.gain.setValueAtTime(s.vol, ctx.currentTime);
    gain.gain.exponentialRampToValueAtTime(.001, ctx.currentTime + s.dur);
    osc.start(); osc.stop(ctx.currentTime + s.dur);
  } catch {}
}

// SVG icon map for toast notifications
const _TOAST_ICONS = {
  'ok':    '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><path d="M3 8l3.5 3.5 6.5-7" stroke="#4ecdc4" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  'err':   '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><path d="M4 4l8 8M12 4l-8 8" stroke="#ff5f5f" stroke-width="2" stroke-linecap="round"/></svg>',
  'warn':  '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><path d="M8 2L14.5 13.5H1.5L8 2z" stroke="#f7c430" stroke-width="1.5" stroke-linejoin="round"/><path d="M8 6v4M8 11.5v.5" stroke="#f7c430" stroke-width="1.5" stroke-linecap="round"/></svg>',
  'lock':  '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><rect x="3" y="7" width="10" height="7" rx="1.5" stroke="#4ecdc4" stroke-width="1.5"/><path d="M5 7V5a3 3 0 016 0v2" stroke="#4ecdc4" stroke-width="1.5" stroke-linecap="round"/></svg>',
  'key':   '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><circle cx="6" cy="7" r="3.5" stroke="#f7c430" stroke-width="1.5"/><path d="M9 9l5 5M12 11l1.5 1.5" stroke="#f7c430" stroke-width="1.5" stroke-linecap="round"/></svg>',
  'net':   '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><path d="M8 9a2 2 0 100-4 2 2 0 000 4z" fill="#4ecdc4"/><path d="M4.5 12.5a5 5 0 017 0M2 15a8.5 8.5 0 0112 0" stroke="#4ecdc4" stroke-width="1.4" stroke-linecap="round"/></svg>',
  'user':  '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><circle cx="8" cy="5.5" r="2.5" stroke="#4ecdc4" stroke-width="1.5"/><path d="M3 13c0-2.8 2.2-5 5-5s5 2.2 5 5" stroke="#4ecdc4" stroke-width="1.5" stroke-linecap="round"/></svg>',
  'link':  '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><path d="M7 9a3 3 0 004.24.12l1.42-1.42a3 3 0 00-4.24-4.24L7 4.88M9 7a3 3 0 00-4.24-.12L3.34 8.3a3 3 0 004.24 4.24L9 11.12" stroke="#4ecdc4" stroke-width="1.5" stroke-linecap="round"/></svg>',
  'star':  '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><path d="M8 2l1.6 4H14l-3.5 2.8 1.3 4.2L8 10.4l-3.8 2.6 1.3-4.2L2 6h4.4z" stroke="#f7c430" stroke-width="1.3" stroke-linejoin="round"/></svg>',
  'trash': '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><path d="M3 5h10M6 5V3h4v2M5 5l.7 8h4.6L11 5" stroke="#ff5f5f" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  'alert': '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><circle cx="8" cy="8" r="6" stroke="#ff5f5f" stroke-width="1.5"/><path d="M8 5v3M8 10v1" stroke="#ff5f5f" stroke-width="1.5" stroke-linecap="round"/></svg>',
  'shield':'<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><path d="M8 2l5 2v4c0 2.8-2 5-5 6C5 13 3 10.8 3 8V4l5-2z" stroke="#4ecdc4" stroke-width="1.5" stroke-linejoin="round"/></svg>',
  'clock': '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><circle cx="8" cy="9" r="5.5" stroke="#f7c430" stroke-width="1.5"/><path d="M8 6v3.5l2 1.5" stroke="#f7c430" stroke-width="1.5" stroke-linecap="round"/><path d="M6 2h4" stroke="#f7c430" stroke-width="1.5" stroke-linecap="round"/></svg>',
  'up':    '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><path d="M8 12V4M5 7l3-3 3 3" stroke="#4ecdc4" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>',
  'dot':   '<svg viewBox="0 0 16 16" fill="none" width="14" height="14"><circle cx="8" cy="8" r="3" fill="#4ecdc4"/></svg>',
};
function _toastIcon(i) {
  // Accept shortcode ('ok','err') or raw SVG string (starts with '<')
  if (i && i.startsWith('<')) return i;
  return _TOAST_ICONS[i] || _TOAST_ICONS['dot'];
}
export function toast(title, msg, icon='dot') {
  const c = $('toast-container'); if (!c) return null;
  const el = document.createElement('div');
  el.className = 'toast';
  el.innerHTML = `<div class="toast-icon">${_toastIcon(icon)}</div>
    <div class="toast-body">
      <div class="toast-title">${esc(title)}</div>
      ${msg ? `<div class="toast-msg">${esc(msg)}</div>` : ''}
    </div><div class="toast-bar"></div>`;
  el.addEventListener('click', () => rmToast(el));
  // Longer messages (friendly errors explain what to do) get proportionally more time.
  c.appendChild(el); setTimeout(() => rmToast(el), Math.min(12000, Math.max(4500, 2500 + (msg ? String(msg).length * 45 : 0))));
  return el;
}

/** errToast — the ONLY way to toast a caught error. Never prints raw SDK/JS text
 * (e.g. "Missing or insufficient permissions."): shows a plain-language
 * explanation + the first thing to try, and quietly starts any automatic fix
 * (session refresh, reconnect) so the person's next attempt works. */
export function errToast(title, e, ctx) {
  const H = window.MiutHeal;
  const custom = e && typeof e.userMessage === 'string' ? e.userMessage : '';   // errors we wrote ourselves are already friendly
  if (H) {
    const info = H.classify(e, ctx);
    H.handle(e, Object.assign({}, ctx, { silent: true }));                    // diagnostics only
    const step = (ctx && ctx.hint) || (info.steps && info.steps[0]) || '';
    toast(title, custom || (info.detail + (step ? ' ' + step : '')), 'err');
    if (info.auto === 'reauth' || info.auto === 'reconnect') H.fix[info.auto]();
    return info;
  }
  toast(title, custom || 'Something interrupted that. Please try again.', 'err');
  return null;
}
function rmToast(el) {
  if (!el.parentNode) return;
  el.classList.add('removing'); setTimeout(() => el.remove(), 300);
}

let _deferredInstall = null;

function triggerPWAInstall() {
  if (!_deferredInstall) {
    toast('Already installed', 'MIUT is already installed.', 'ok');
    return;
  }
  _deferredInstall.prompt();
  _deferredInstall.userChoice.then(choice => {
    if (choice.outcome === 'accepted') {
      toast('MIUT installed!', 'Find it on your home screen.', 'ok');
    }
    _deferredInstall = null;
    /* Hide install button in settings */
    const row = $('install-app-row');
    if (row) row.style.display = 'none';
  }).catch(() => {});
}

window.addEventListener('beforeinstallprompt', e => {
  e.preventDefault();
  _deferredInstall = e;
  /* Show install button in settings */
  const row = $('install-app-row');
  if (row) row.style.display = 'flex';
  /* Show tap-to-install toast after 3 seconds */
  setTimeout(() => {
    const t = toast('Install Miut Chat', 'Tap to add it to your home screen.', '📲');
    if (t) {
      t.style.cursor = 'pointer';
      /* Remove default dismiss, replace with install trigger */
      t.replaceWith(t.cloneNode(true));
      const fresh = $('toast-container')?.lastElementChild;
      if (fresh) fresh.addEventListener('click', () => { rmToast(fresh); triggerPWAInstall(); });
    }
  }, 3000);
});

window.addEventListener('appinstalled', () => {
  _deferredInstall = null;
  const row = $('install-app-row');
  if (row) row.style.display = 'none';
  toast('MIUT installed!', 'Find it on your home screen.', 'ok');
  _ping('pwa_installed');
});

// ── JSDoc type definitions ────────────────────────────────────────────────────
/**
 * @typedef {{ id:string, name:string, color:string, joinedAt:number, role?:string, approved?:boolean }} UserState
 * @typedef {{ me:UserState|null, roomCode:string|null, prefs:{sound:boolean,approvalRequired:boolean} }} AppState
 * @typedef {{ type:string, enc?:string, senderId?:string, senderName?:string, senderColor?:string, ts?:number, sig?:string, edited?:boolean, reactions?:Object, replyTo?:Object, encData?:string, mime?:string, fileName?:string, fileSize?:number, groupId?:string, chunkIdx?:number, chunkOf?:number }} MsgData
 * @typedef {{ wrongCount:number, lockedUntil:number }} WrongState
 * @typedef {{ tokens:number, lastRefill:number }} RlState
 * @typedef {{ fwd:Uint8Array, rev:Uint8Array }} SubstTable
 */


// ── Wire all static HTML event handlers (CSP-safe: no inline onclick/oninput) ─
// Called from DOMContentLoaded. All functions are already on window via Object.assign.
function _wireAllHandlers() {
  // ── Helper: safe getElementById ──────────────────────────────────────────────
  function el(id) { return document.getElementById(id); }
  function on(id, evt, fn, opts) {
    const e = el(id); if (e) e.addEventListener(evt, fn, opts);
  }
  function onQ(sel, evt, fn) {
    document.querySelectorAll(sel).forEach(e => e.addEventListener(evt, fn));
  }

  // ── Join screen tabs ──────────────────────────────────────────────────────────
  onQ('[data-tab="create"]', 'click', () => switchJoinTab('create'));
  onQ('[data-tab="enter"]',  'click', () => switchJoinTab('enter'));

  // ── Create room ───────────────────────────────────────────────────────────────
  on('input-create-code', 'input',  e => updateEntropyMeter(e.target.value));
  on('input-create-code', 'keyup',  e => updateEntropyMeter(e.target.value));
  on('input-create-code', 'change', e => updateEntropyMeter(e.target.value));
  on('input-create-code', 'compositionend', e => updateEntropyMeter(e.target.value));
  on('create-eye-btn', 'click', () => toggleVis('input-create-code', 'create-eye-btn'));
  on('btn-create',     'click', () => handleCreate());

  // ── Enter room ────────────────────────────────────────────────────────────────
  on('enter-eye-btn', 'click', () => toggleVis('input-room-code', 'enter-eye-btn'));
  on('btn-enter',     'click', () => handleEnter());

  // ── Enter room: Enter key ─────────────────────────────────────────────────────
  on('input-room-code', 'keydown', e => { if (e.key === 'Enter') handleEnter(); });
  // Typing-time prefetch: warm one sign-in on focus (no room data involved); look up the exact code once typing pauses.
  { let _pfT = 0, _pfPasted = false;
    on('input-room-code', 'focus', () => window.warmJoin?.());
    // A paste delivers the whole code in one 'input' event — there's no
    // "still typing" ambiguity to wait out, so debouncing it the same
    // 450ms as normal keystrokes just adds latency for zero benefit. This
    // is the single most common way a room code actually reaches this
    // field (copied from a share sheet or another chat), and it's exactly
    // the case where someone pastes and taps Join right away — leaving
    // the prefetch no time to even start under the old flat debounce.
    on('input-room-code', 'paste', () => { _pfPasted = true; });
    on('input-room-code', 'input', e => {
      clearTimeout(_pfT); window.cancelPrefetch?.();
      const v = e.target.value;
      const wasPaste = _pfPasted; _pfPasted = false;
      // Once the code already looks complete (the same _ROOM_CODE_RE +
      // length check the Join button itself uses to enable), a further pause
      // means "I'm done typing, about to tap Join", not "still typing mid-
      // code" — so shrink the wait from 450ms to 150ms instead of leaving
      // prefetch to race the tap. Left the full 450ms in place for anything
      // shorter: codes are 8-64 free-form characters with no fixed length to
      // detect "done" from, and almost no keystroke passes this check before
      // the minimum length, so ordinary mid-typing pauses on a not-yet-valid
      // partial code still get the original, more conservative delay (no
      // extra load on the registry's request budget for those).
      const trimmed = v.trim();
      const looksDone = _ROOM_CODE_RE.test(trimmed) && trimmed.length >= 8;
      const delay = wasPaste ? 0 : (looksDone ? 150 : 450);
      _pfT = setTimeout(() => window.prefetchRoom?.(v), delay);
    });
  }

  // ── Waiting screen ────────────────────────────────────────────────────────────
  on('btn-waiting-cancel', 'click', () => cancelJoinRequest());

  // ── Invite screen ─────────────────────────────────────────────────────────────
  on('invite-code-input', 'input',   e => checkInviteCode(e.target));
  on('invite-code-input', 'paste',   () => _markInviteCodePasted());
  on('invite-code-input', 'keydown', e => { if (e.key === 'Enter') joinFromInvite(); });
  on('invite-vis-btn',    'click',   () => toggleVis('invite-code-input', 'invite-vis-btn'));
  on('invite-join-btn',   'click',   () => joinFromInvite());

  // ── Invite back / cancel ──────────────────────────────────────────────────────
  const backBtns = document.querySelectorAll('.btn-invite-back');
  backBtns.forEach(b => b.addEventListener('click', () => cancelInvite()));

  // ── Sidebar ───────────────────────────────────────────────────────────────────
  // (room-code-pill's click is wired once, below, via the dataset.wired guard —
  // it used to ALSO be bound here unconditionally, so tapping it fired
  // copyRoomCode() twice and showed two stacked "Code copied!" toasts.)
  // Use data-wired to prevent duplicate listeners from multiple _wireAllHandlers calls
  const wireOnce = (id, evt, fn) => {
    const e = el(id);
    if (!e || e.dataset.wired) return;
    e.dataset.wired = '1';
    e.addEventListener(evt, fn);
  };
  wireOnce('share-room-btn', 'click', () => shareRoomLink());
  wireOnce('link-room-btn',  'click', () => showLinkPanel());
  wireOnce('settings-btn',   'click', () => openSettings());
  wireOnce('btn-logout',     'click', () => handleLogout());
  // room-code-pill may already be wired above — guard it
  const pillEl = el('room-code-pill');
  if (pillEl && !pillEl.dataset.wired) {
    pillEl.dataset.wired = '1';
    pillEl.addEventListener('click', () => copyRoomCode());
  }
  // sidebar-overlay click is wired in setupSidebar() — not here

  // ── Chat header ───────────────────────────────────────────────────────────────
  on('search-btn', 'click', () => toggleSearch());
  // Copy room code button in header (second copy button, no id)
  document.querySelectorAll('.chat-header .icon-btn').forEach(btn => {
    if (btn.id === 'search-btn' || btn.id === 'hamburger-btn') return;
    btn.addEventListener('click', () => copyRoomCode());
  });

  // ── Search bar ────────────────────────────────────────────────────────────────
  const searchInput = document.querySelector('#search-bar input');
  if (searchInput) {
    searchInput.addEventListener('input',   e => doSearch(e.target.value));
    searchInput.addEventListener('keydown', e => { if (e.key === 'Escape') toggleSearch(); });
  }
  const searchClose = document.querySelector('#search-bar .icon-btn');
  if (searchClose) searchClose.addEventListener('click', () => toggleSearch());

  // ── Reply bar ─────────────────────────────────────────────────────────────────
  // reply-bar-close is a button inside reply-bar (a class, not an id) — wired by class
  document.querySelectorAll('.reply-bar-close').forEach(b => {
    b.addEventListener('click', () => clearReply());
  });

  // ── Message input ─────────────────────────────────────────────────────────────
  on('msg-input', 'keydown', e => handleKey(e));
  on('msg-input', 'input',   e => { handleTyping(e.target); _saveDraftDebounced(); });

  // ── Attach button → horizontal Camera/Photo/Video/File tab menu ────────────────
  on('attach-btn', 'click', e => { e.stopPropagation(); toggleAttachTabs(); });
  on('attach-camera', 'click', () => { closeAttachTabs(); $('file-input-camera')?.click(); });
  on('attach-photo',  'click', () => { closeAttachTabs(); $('file-input-photo')?.click(); });
  on('attach-video',  'click', () => { closeAttachTabs(); $('file-input-video')?.click(); });
  on('attach-file',   'click', () => { closeAttachTabs(); $('file-input-file')?.click(); });
  on('attach-voice',  'click', () => { startVoiceRecording(); });
  on('attach-sketch', 'click', () => { closeAttachTabs(); openSketchComposer(); });
  on('attach-poll',   'click', () => { closeAttachTabs(); openPollComposer(); });
  on('voice-cancel-btn', 'click', () => cancelVoiceRecording());
  on('voice-send-btn',   'click', () => stopVoiceRecording());

  on('sketch-close-btn', 'click', () => closeSketchComposer());
  on('sketch-modal', 'click', e => { if (e.target.id === 'sketch-modal') closeSketchComposer(); });
  on('sketch-clear-btn', 'click', () => clearSketch());
  on('sketch-send-btn',  'click', () => sendSketch());
  { const cv = $('sketch-canvas');
    if (cv) {
      cv.addEventListener('pointerdown', _sketchPointerDown);
      cv.addEventListener('pointermove', _sketchPointerMove);
      cv.addEventListener('pointerup',   _sketchPointerUp);
      cv.addEventListener('pointerleave', _sketchPointerUp);
    }
    document.querySelectorAll('#sketch-colors .sketch-color').forEach(b => {
      b.addEventListener('click', () => {
        document.querySelectorAll('#sketch-colors .sketch-color').forEach(x => x.classList.remove('active'));
        b.classList.add('active');
        _sketchColor = b.dataset.color;
      });
    });
  }

  on('poll-close-btn', 'click', () => closePollComposer());
  on('poll-modal', 'click', e => { if (e.target.id === 'poll-modal') closePollComposer(); });
  on('poll-add-option-btn', 'click', () => _pollAddOption());
  on('poll-send-btn', 'click', () => sendPoll());

  on('attach-location', 'click', () => { closeAttachTabs(); openLocationComposer(); });
  on('location-close-btn', 'click', () => closeLocationComposer());
  on('location-modal', 'click', e => { if (e.target.id === 'location-modal') closeLocationComposer(); });
  on('location-once-btn', 'click', () => sendStaticLocation());
  document.querySelectorAll('#location-live-opts .ttl-opt').forEach(btn => {
    btn.addEventListener('click', () => startLiveLocation(Number(btn.dataset.ms)));
  });
  document.addEventListener('click', e => {
    if (e.target.id === 'attach-scrim' || !e.target.closest('.attach-wrap')) closeAttachTabs();
  });

  // ── File inputs ───────────────────────────────────────────────────────────────
  // Camera/photo picks route through the in-app photo editor (crop + draw)
  // first, rather than straight to handleFileAttach — see _interceptImagePick
  // and openPhotoEditor below. Video/file attachments are unaffected.
  on('file-input-camera', 'change', e => _interceptImagePick(e));
  on('file-input-photo', 'change', e => _interceptImagePick(e));
  on('file-input-video', 'change', async e => { try { (await _loadFileTransfer()).handleFileAttach(e); } catch {} });
  on('file-input-file', 'change', async e => { try { (await _loadFileTransfer()).handleFileAttach(e); } catch {} });

  // ── Photo editor (crop + sketch-over-photo) ──────────────────────────────────
  on('photo-edit-close-btn', 'click', () => closePhotoEditor());
  on('photo-edit-skip-btn',  'click', () => skipPhotoEdit());
  on('photo-edit-send-btn',  'click', () => sendPhotoEdit());
  on('photo-edit-reset-crop-btn', 'click', () => {
    _peCrop = { x: 0, y: 0, w: _peCanvasW, h: _peCanvasH };
    _peRenderCropOverlay();
  });
  on('photo-edit-clear-draw-btn', 'click', () => { _peDrawCtx?.clearRect(0, 0, _peCanvasW, _peCanvasH); });
  document.querySelectorAll('#photo-edit-modal .pe-mode-btn').forEach(b => {
    b.addEventListener('click', () => _peSetMode(b.dataset.mode));
  });
  document.querySelectorAll('#photo-edit-modal .pe-color').forEach(sw => {
    sw.addEventListener('click', () => {
      _peColor = sw.dataset.color;
      document.querySelectorAll('#photo-edit-modal .pe-color').forEach(s => s.classList.remove('active'));
      sw.classList.add('active');
    });
  });
  const _peMaskEl = $('photo-edit-mask'), _peDrawEl = $('photo-edit-draw');
  if (_peMaskEl) {
    _peMaskEl.addEventListener('pointerdown', _peCropDown);
    _peMaskEl.addEventListener('pointermove', _peCropMove);
    _peMaskEl.addEventListener('pointerup',   _peCropUp);
    _peMaskEl.addEventListener('pointerleave', _peCropUp);
  }
  if (_peDrawEl) {
    _peDrawEl.addEventListener('pointerdown', _peDrawDown);
    _peDrawEl.addEventListener('pointermove', _peDrawMove);
    _peDrawEl.addEventListener('pointerup',   _peDrawUp);
    _peDrawEl.addEventListener('pointerleave', _peDrawUp);
  }

  // ── Member detail panel ──────────────────────────────────────────────────────
  on('member-detail-close-btn', 'click', () => closeMemberDetail());
  on('member-detail-modal', 'click', e => { if (e.target.id === 'member-detail-modal') closeMemberDetail(); });
  // Full reload rather than re-invoking checkApprovalAndBoot(): at this point
  // whatever actually hung (dead connection, a wedged promise) is unknown,
  // and a reload is the one retry that's guaranteed to start clean instead
  // of possibly re-entering the same stuck state.
  on('splash-retry-btn', 'click', () => window.location.reload());
  on('msg-info-close-btn', 'click', () => closeMsgInfo());
  on('msg-info-modal', 'click', e => { if (e.target.id === 'msg-info-modal') closeMsgInfo(); });
  on('audit-log-open-btn', 'click', () => { closeSettings(); openAuditLog(); });
  on('audit-log-close-btn', 'click', () => closeAuditLog());
  on('audit-log-modal', 'click', e => { if (e.target.id === 'audit-log-modal') closeAuditLog(); });

  // ── Settings modal ────────────────────────────────────────────────────────────
  on('settings-modal', 'click', e => closeModal(e));
  const settingsCloseBtn = document.querySelector('#settings-modal .modal-header .icon-btn');
  if (settingsCloseBtn) settingsCloseBtn.addEventListener('click', () => closeSettings());

  // Create room TTL selector
  document.querySelectorAll('#create-ttl-selector .ttl-opt').forEach(btn => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('#create-ttl-selector .ttl-opt').forEach(b => b.classList.remove('active'));
      btn.classList.add('active');
    });
  });


  on('sound-toggle',         'change', () => toggleSoundAlerts());
  on('enter-to-send-toggle', 'change', () => toggleEnterToSend());
  on('lite-toggle',          'change', () => setLiteMode($('lite-toggle').checked));
  $('text-size-group')?.addEventListener('click', e => {
    const b = e.target.closest('[data-size]');
    if (b) setTextSize(b.dataset.size);
  });
  document.addEventListener('click', _onSpoilerClick, true);
  document.addEventListener('keydown', _onSpoilerKey, true);
  document.addEventListener('keydown', _onSearchShortcut);
  on('push-toggle',          'change', () => togglePushNotifications());
  on('applock-toggle',       'change', () => toggleAppLock());
  on('approval-toggle', 'change', () => toggleApprovalGate());
  on('members-manage-toggle', 'change', () => toggleMembersManage());
  on('ttl-select',      'change', e => setRoomTtl(+e.target.value));
  on('room-ttl-select', 'change', e => setRoomExpiry(+e.target.value));
  _wireDropdownSelect('ttl-select');
  _wireDropdownSelect('room-ttl-select');

  const rotateBtn = document.querySelector('#rotate-key-row .btn-rotate-key');
  if (rotateBtn) rotateBtn.addEventListener('click', () => { rotateKey(); closeSettings(); });

  const inviteRotateBtn = document.querySelector('#invite-rotate-row .btn-rotate-key');
  if (inviteRotateBtn) inviteRotateBtn.addEventListener('click', () => { rotateInviteLink(); closeSettings(); });

  const installBtn = document.querySelector('#install-app-row .btn-rotate-key');
  if (installBtn) installBtn.addEventListener('click', () => triggerPWAInstall());

  // ── Media viewer ──────────────────────────────────────────────────────────────
  on('media-viewer', 'click', e => {
    // Only the backdrop and the close button close it. A tap on the picture or the zoom buttons must not, and neither
    // must the click that ends a pinch / drag / double-tap.
    if (e.target.closest('#mv-img, #mv-video, .mv-zoom')) return;
    const ft = _loadFileTransfer.peek();
    if (ft?.viewerGestureActive?.()) return;
    ft?.closeMediaViewer();
  });

  // ── Post-leave feedback modal ────────────────────────────────────────────────
  on('btn-report-problem', 'click', () => openLiveReportModal());

  // ── Version label (Settings) — single unified source, see version.js ─────────
  const _vLabel = $('app-version-label');
  if (_vLabel) _vLabel.textContent = 'MIUT v' + (typeof APP_VERSION !== 'undefined' ? APP_VERSION : '?');
}

// ── Public API for classic (non-module) scripts that still read these as
// globals — sw-bridge.js, security.js hooks, inline usage, etc. ───────────────
Object.assign(window, {
  switchJoinTab, handleCreate, handleEnter, toggleVis, updateEntropyMeter, _wireEntropyListeners,
  _wireAllHandlers,
  cancelJoinRequest, checkInviteCode, joinFromInvite, cancelInvite,
  handleLogout, openSettings, closeSettings, closeModal,
  toggleSoundAlerts, toggleEnterToSend, toggleApprovalGate, rotateKey, rotateInviteLink,
  triggerPWAInstall, copyRoomCode, shareRoomLink, toggleSearch, doSearch,
  handleKey, handleTyping, clearReply,
  setRoomTtl, toggleSidebar, closeSidebar,
  toast, startChatListeners, stopChatListeners,
  get state() { return state; },
  get db()    { return db; },
});

// Expose security module integration helpers for operator use
if (typeof registerHook === 'function') window.registerHook = registerHook;
if (typeof runHooks     === 'function') window.runHooks     = runHooks;
if (typeof HOOK_EVENTS  !== 'undefined') window.HOOK_EVENTS = HOOK_EVENTS;
if (typeof isEnabled    === 'function') window.isEnabled    = isEnabled;
if (typeof setFlag      === 'function') window.setFlag      = setFlag;
if (typeof enforceRateLimit === 'function') window.enforceRateLimit = enforceRateLimit;

function buildMediaPlaceholder(uid, data) {
  if (data.type === 'file') return `<div class="msg-media loading" id="${uid}"><div class="media-decrypt-spinner"></div><div class="media-decrypt-label">${esc(data.fileName || 'File')} · Decrypting…</div></div>`;
  return `<div class="msg-media loading" id="${uid}"><div class="media-decrypt-spinner"></div><div class="media-decrypt-label">Decrypting ${data.type}…</div></div>`;
}

function openLiveReportModal() {
  closeSidebar();
  _loadFeedback().then(m => m.showFeedbackModal(state.roomCode, 'live')).catch(() => {});
}

function toggleAttachTabs() {
  const tabs = document.getElementById('attach-tabs'), btn = document.getElementById('attach-btn');
  if (!tabs) return;
  const opening = !tabs.classList.contains('open');
  tabs.classList.toggle('open', opening);
  document.getElementById('attach-scrim')?.classList.toggle('open', opening);
  btn?.setAttribute('aria-expanded', opening ? 'true' : 'false');
}

function closeAttachTabs() {
  document.getElementById('attach-tabs')?.classList.remove('open');
  document.getElementById('attach-scrim')?.classList.remove('open');
  document.getElementById('attach-btn')?.setAttribute('aria-expanded', 'false');
}

// ─── Voice note recording ───────────────────────────────────────────────────
// Tap "Voice" to start, tap send to stop+encrypt+send (file-transfer.js's
// sendVoiceNote, reusing the exact same encrypted pipeline as every other
// file type), tap ✕ to discard. No hold-to-record gesture — a plain tap
// toggle is far less fragile on mobile (no risk of losing the recording to
// an accidental early release) and needs no extra touch-cancel handling.
let _voiceRecorder = null, _voiceChunks = [], _voiceStream = null, _voiceStartedAt = 0, _voiceTimerId = null;

function _voiceMimeType() {
  const cands = ['audio/webm;codecs=opus', 'audio/webm', 'audio/mp4'];
  for (const m of cands) if (window.MediaRecorder?.isTypeSupported?.(m)) return m;
  return '';
}

async function startVoiceRecording() {
  if (_voiceRecorder) return;
  if (!navigator.mediaDevices?.getUserMedia || !window.MediaRecorder) {
    toast("Can't record audio", 'Your browser or this context doesn’t support it (needs HTTPS)', 'err');
    return;
  }
  closeAttachTabs();
  try {
    _voiceStream = await navigator.mediaDevices.getUserMedia({ audio: true });
  } catch {
    toast('Microphone blocked', 'Allow microphone access to record a voice note', 'err');
    return;
  }
  const mime = _voiceMimeType();
  _voiceChunks = [];
  _voiceRecorder = new MediaRecorder(_voiceStream, mime ? { mimeType: mime } : undefined);
  _voiceRecorder.ondataavailable = e => { if (e.data?.size) _voiceChunks.push(e.data); };
  _voiceRecorder.start();
  _voiceStartedAt = Date.now();

  document.querySelector('.attach-wrap')?.style && (document.querySelector('.attach-wrap').style.display = 'none');
  document.querySelector('.msg-input-wrap')?.style && (document.querySelector('.msg-input-wrap').style.display = 'none');
  $('send-btn') && ($('send-btn').style.display = 'none');
  $('voice-record-bar') && ($('voice-record-bar').style.display = 'flex');

  const tEl = $('voice-record-time');
  const tick = () => {
    const s = Math.floor((Date.now() - _voiceStartedAt) / 1000);
    if (tEl) tEl.textContent = `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`;
    if (s >= CONFIG.MAX_VOICE_SEC) { toast('Recording stopped', `Voice notes are capped at ${Math.round(CONFIG.MAX_VOICE_SEC / 60)} min`, 'warn'); stopVoiceRecording(true); return; }
  };
  tick();
  _voiceTimerId = setInterval(tick, 500);
}

function _resetVoiceUI() {
  clearInterval(_voiceTimerId); _voiceTimerId = null;
  document.querySelector('.attach-wrap') && (document.querySelector('.attach-wrap').style.display = '');
  document.querySelector('.msg-input-wrap') && (document.querySelector('.msg-input-wrap').style.display = '');
  $('send-btn') && ($('send-btn').style.display = '');
  $('voice-record-bar') && ($('voice-record-bar').style.display = 'none');
  _voiceStream?.getTracks().forEach(t => t.stop());
  _voiceStream = null; _voiceRecorder = null; _voiceChunks = [];
}

function cancelVoiceRecording() {
  if (!_voiceRecorder) return;
  try { _voiceRecorder.stop(); } catch {}
  _resetVoiceUI();
}

// ─── Sketch composer ─────────────────────────────────────────────────────────
// A small finger-drawn canvas sent as its own message type. Reuses the exact
// image pipeline (file-transfer.js's sendSketch mirrors sendVoiceNote, which
// itself mirrors handleFileAttach's non-image path) — a PNG export of a
// simple line drawing is tiny, so this stays just as "cheap" as the other
// media types without needing any dedicated infrastructure.
let _sketchCtx = null, _sketchDrawing = false, _sketchColor = '#eef3f3', _sketchLast = null;

function _sketchResizeCanvas() {
  const cv = $('sketch-canvas'); if (!cv) return;
  const rect = cv.getBoundingClientRect();
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const needW = Math.round(rect.width * dpr), needH = Math.round(rect.height * dpr);
  if (cv.width !== needW || cv.height !== needH) {
    // Canvas resize clears its bitmap — only do it when the on-screen size
    // actually changed (e.g. first open), never mid-drawing.
    cv.width = needW; cv.height = needH;
    _sketchCtx = cv.getContext('2d');
    _sketchCtx.fillStyle = '#1b2224'; _sketchCtx.fillRect(0, 0, cv.width, cv.height);
    _sketchCtx.lineCap = 'round'; _sketchCtx.lineJoin = 'round';
  }
}

function openSketchComposer() {
  const overlay = $('sketch-modal'); if (!overlay) return;
  overlay.style.display = 'flex';
  // Canvas needs real layout size before sizing its drawing buffer — wait a
  // frame for the modal's display:flex to actually take effect.
  requestAnimationFrame(_sketchResizeCanvas);
}
function closeSketchComposer() { const o = $('sketch-modal'); if (o) o.style.display = 'none'; }

function _sketchPointerPos(e) {
  const cv = $('sketch-canvas'); const rect = cv.getBoundingClientRect();
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  return { x: (e.clientX - rect.left) * dpr, y: (e.clientY - rect.top) * dpr };
}
function _sketchPointerDown(e) {
  if (!_sketchCtx) return;
  _sketchDrawing = true;
  _sketchLast = _sketchPointerPos(e);
  $('sketch-canvas')?.setPointerCapture?.(e.pointerId);
}
function _sketchPointerMove(e) {
  if (!_sketchDrawing || !_sketchCtx) return;
  const p = _sketchPointerPos(e);
  _sketchCtx.strokeStyle = _sketchColor;
  _sketchCtx.lineWidth = Math.min(window.devicePixelRatio || 1, 2) * 3.5;
  _sketchCtx.beginPath();
  _sketchCtx.moveTo(_sketchLast.x, _sketchLast.y);
  _sketchCtx.lineTo(p.x, p.y);
  _sketchCtx.stroke();
  _sketchLast = p;
}
function _sketchPointerUp() { _sketchDrawing = false; }

function clearSketch() {
  if (!_sketchCtx) return;
  const cv = $('sketch-canvas');
  _sketchCtx.fillStyle = '#1b2224'; _sketchCtx.fillRect(0, 0, cv.width, cv.height);
}

function sendSketch() {
  const cv = $('sketch-canvas'); if (!cv) return;
  cv.toBlob(blob => {
    if (!blob) return;
    closeSketchComposer();
    _loadFileTransfer().then(ft => ft.sendSketch(blob)).catch(() => {});
  }, 'image/png');
}

// ─── Photo editor (crop + sketch-over-photo) ────────────────────────────────
// Opens between picking a photo and sending it — not a new message type or
// upload path, just a canvas pass that produces a flattened JPEG the same
// 'image' pipeline (file-transfer.js's sendEditedImage, which shares its
// core with handleFileAttach) already knows how to send. Two tools share one
// stacked canvas: a crop rectangle (drag the corners or the middle) and a
// freehand pen laid directly over the photo, reusing the same color set as
// the standalone sketch composer above for a consistent feel.
function _interceptImagePick(e) {
  const file = e.target.files?.[0];
  e.target.value = '';
  if (!file) return;
  if (file.type.startsWith('image/')) { openPhotoEditor(file); return; }
  _loadFileTransfer().then(ft => ft.handleFileAttach({ target: { files: [file], value: '' } })).catch(() => {});
}

let _peFile = null, _peImg = null, _peScale = 1, _peCanvasW = 0, _peCanvasH = 0;
let _peCrop = { x: 0, y: 0, w: 0, h: 0 };
let _peDrawCtx = null, _peDrawing = false, _peColor = '#eef3f3', _peLast = null;
let _peMode = 'crop', _peDragMode = null, _peDragHandle = null, _peDragStart = null, _peCropStart = null;

async function openPhotoEditor(file) {
  const modal = $('photo-edit-modal');
  if (!modal) { // editor markup missing for some reason — fall back to a plain send rather than losing the photo
    _loadFileTransfer().then(ft => ft.handleFileAttach({ target: { files: [file], value: '' } })).catch(() => {});
    return;
  }
  _peFile = file;
  modal.style.display = 'flex';
  try {
    _peImg = await createImageBitmap(file);
  } catch (err) {
    modal.style.display = 'none';
    _loadFileTransfer().then(ft => ft.handleFileAttach({ target: { files: [file], value: '' } })).catch(() => {});
    return;
  }
  _peSetMode('crop');
  // Canvases need real layout size (the modal's display:flex) before sizing
  // their drawing buffers — wait a frame, same reasoning as the sketch
  // composer's own resize-on-open.
  requestAnimationFrame(_peLayout);
}

function _peLayout() {
  const base = $('photo-edit-base'), draw = $('photo-edit-draw'), mask = $('photo-edit-mask');
  const wrap = $('photo-edit-canvas-wrap');
  if (!base || !draw || !mask || !_peImg) return;
  const cssCap = Math.min(360, (wrap?.clientWidth || window.innerWidth - 48));
  const ratio  = Math.min(cssCap / _peImg.width, (window.innerHeight * 0.42) / _peImg.height, 1);
  const cssW = Math.max(1, Math.round(_peImg.width  * ratio));
  const cssH = Math.max(1, Math.round(_peImg.height * ratio));
  const dpr  = Math.min(window.devicePixelRatio || 1, 2);
  [base, draw, mask].forEach(c => {
    c.style.width = cssW + 'px'; c.style.height = cssH + 'px';
    c.width  = Math.round(cssW * dpr);
    c.height = Math.round(cssH * dpr);
  });
  _peCanvasW = base.width; _peCanvasH = base.height;
  _peScale   = _peImg.width / _peCanvasW; // natural image px per editor-canvas px
  base.getContext('2d').drawImage(_peImg, 0, 0, _peCanvasW, _peCanvasH);
  _peDrawCtx = draw.getContext('2d');
  _peDrawCtx.lineCap = 'round'; _peDrawCtx.lineJoin = 'round';
  _peCrop = { x: 0, y: 0, w: _peCanvasW, h: _peCanvasH };
  _peRenderCropOverlay();
}

function _peSetMode(mode) {
  _peMode = mode;
  const mask = $('photo-edit-mask'), draw = $('photo-edit-draw');
  // The dimmed/outlined crop overlay used to be hidden entirely (display:
  // 'none') outside crop mode. That meant drawing happened with the crop
  // boundary invisible — people sketched outside the area that would
  // actually get kept, and at send time the drawing got silently clipped
  // to the crop rect along with the image, looking like the crop was
  // "ignored" or the drawing "lost". Keeping it visible (only toggling
  // which layer receives pointer events) makes it obvious, in both modes,
  // exactly what will be kept.
  if (mask) mask.style.pointerEvents = mode === 'crop' ? 'auto' : 'none';
  if (draw) draw.style.pointerEvents = mode === 'draw' ? 'auto' : 'none';
  document.querySelectorAll('#photo-edit-modal .pe-mode-btn').forEach(b => b.classList.toggle('active', b.dataset.mode === mode));
  const hint = $('photo-edit-hint');
  if (hint) hint.textContent = mode === 'crop' ? 'Drag the corners or the middle to crop' : 'Draw directly on the photo — the dimmed area outside your crop will be cut off';
  const colors = $('photo-edit-colors');
  if (colors) colors.style.display = mode === 'draw' ? '' : 'none';
}

function _peRenderCropOverlay() {
  const mask = $('photo-edit-mask'); if (!mask) return;
  const ctx = mask.getContext('2d');
  ctx.clearRect(0, 0, _peCanvasW, _peCanvasH);
  ctx.fillStyle = 'rgba(2,8,8,.58)';
  ctx.fillRect(0, 0, _peCanvasW, _peCanvasH);
  ctx.clearRect(_peCrop.x, _peCrop.y, _peCrop.w, _peCrop.h);
  ctx.strokeStyle = '#4ecdc4'; ctx.lineWidth = 2;
  ctx.strokeRect(_peCrop.x + 1, _peCrop.y + 1, Math.max(0, _peCrop.w - 2), Math.max(0, _peCrop.h - 2));
  const hs = 18;
  ctx.fillStyle = '#4ecdc4';
  [[_peCrop.x, _peCrop.y], [_peCrop.x + _peCrop.w, _peCrop.y],
   [_peCrop.x, _peCrop.y + _peCrop.h], [_peCrop.x + _peCrop.w, _peCrop.y + _peCrop.h]]
    .forEach(([cx, cy]) => ctx.fillRect(cx - hs / 2, cy - hs / 2, hs, hs));
}

function _peCanvasPos(e, cv) {
  const rect = cv.getBoundingClientRect();
  const dpr = Math.min(window.devicePixelRatio || 1, 2);
  const cx = (e.clientX ?? e.touches?.[0]?.clientX ?? 0) - rect.left;
  const cy = (e.clientY ?? e.touches?.[0]?.clientY ?? 0) - rect.top;
  return { x: Math.max(0, Math.min(cv.width, cx * dpr)), y: Math.max(0, Math.min(cv.height, cy * dpr)) };
}

function _peCropDown(e) {
  if (_peMode !== 'crop') return;
  e.preventDefault();
  const mask = $('photo-edit-mask'); if (!mask) return;
  const p = _peCanvasPos(e, mask);
  const hs = 26; // generous hit-radius — exact corner pixels are hard to hit on a phone
  const corners = {
    tl: { x: _peCrop.x,             y: _peCrop.y },
    tr: { x: _peCrop.x + _peCrop.w, y: _peCrop.y },
    bl: { x: _peCrop.x,             y: _peCrop.y + _peCrop.h },
    br: { x: _peCrop.x + _peCrop.w, y: _peCrop.y + _peCrop.h },
  };
  let hit = null;
  for (const [k, c] of Object.entries(corners)) {
    if (Math.abs(p.x - c.x) <= hs && Math.abs(p.y - c.y) <= hs) { hit = k; break; }
  }
  if (hit) { _peDragMode = 'resize'; _peDragHandle = hit; }
  else if (p.x > _peCrop.x && p.x < _peCrop.x + _peCrop.w && p.y > _peCrop.y && p.y < _peCrop.y + _peCrop.h) { _peDragMode = 'move'; }
  else { _peDragMode = null; return; }
  _peDragStart = p;
  _peCropStart = { ..._peCrop };
  mask.setPointerCapture?.(e.pointerId);
}

function _peCropMove(e) {
  if (!_peDragMode) return;
  e.preventDefault();
  const p = _peCanvasPos(e, $('photo-edit-mask'));
  const dx = p.x - _peDragStart.x, dy = p.y - _peDragStart.y;
  const MIN = Math.min(48, _peCanvasW, _peCanvasH);
  if (_peDragMode === 'move') {
    _peCrop.x = Math.max(0, Math.min(_peCanvasW - _peCropStart.w, _peCropStart.x + dx));
    _peCrop.y = Math.max(0, Math.min(_peCanvasH - _peCropStart.h, _peCropStart.y + dy));
  } else {
    let { x, y, w, h } = _peCropStart;
    if (_peDragHandle === 'br') { w = Math.max(MIN, Math.min(_peCanvasW - x, w + dx)); h = Math.max(MIN, Math.min(_peCanvasH - y, h + dy)); }
    if (_peDragHandle === 'tr') { const nw = Math.max(MIN, Math.min(_peCanvasW - x, w + dx)); const nh = Math.max(MIN, Math.min(y + h, h - dy)); y = y + h - nh; w = nw; h = nh; }
    if (_peDragHandle === 'bl') { const nw = Math.max(MIN, Math.min(x + w, w - dx)); const nh = Math.max(MIN, Math.min(_peCanvasH - y, h + dy)); x = x + w - nw; w = nw; h = nh; }
    if (_peDragHandle === 'tl') { const nw = Math.max(MIN, Math.min(x + w, w - dx)); const nh = Math.max(MIN, Math.min(y + h, h - dy)); x = x + w - nw; y = y + h - nh; w = nw; h = nh; }
    _peCrop = { x, y, w, h };
  }
  _peRenderCropOverlay();
}

function _peCropUp() { _peDragMode = null; _peDragHandle = null; }

function _peDrawDown(e) {
  if (_peMode !== 'draw' || !_peDrawCtx) return;
  e.preventDefault();
  _peDrawing = true;
  const cv = $('photo-edit-draw');
  _peLast = _peCanvasPos(e, cv);
  cv?.setPointerCapture?.(e.pointerId);
}
function _peDrawMove(e) {
  if (!_peDrawing || !_peDrawCtx) return;
  e.preventDefault();
  const p = _peCanvasPos(e, $('photo-edit-draw'));
  _peDrawCtx.strokeStyle = _peColor;
  _peDrawCtx.lineWidth = Math.min(window.devicePixelRatio || 1, 2) * 3.5;
  _peDrawCtx.beginPath();
  _peDrawCtx.moveTo(_peLast.x, _peLast.y);
  _peDrawCtx.lineTo(p.x, p.y);
  _peDrawCtx.stroke();
  _peLast = p;
}
function _peDrawUp() { _peDrawing = false; _peLast = null; }

async function sendPhotoEdit() {
  if (!_peImg || !_peFile) { closePhotoEditor(); return; }
  try {
    const sx = _peCrop.x * _peScale, sy = _peCrop.y * _peScale;
    const sw = _peCrop.w * _peScale, sh = _peCrop.h * _peScale;
    const out = document.createElement('canvas');
    out.width  = Math.max(1, Math.round(sw));
    out.height = Math.max(1, Math.round(sh));
    const octx = out.getContext('2d');
    octx.drawImage(_peImg, sx, sy, sw, sh, 0, 0, out.width, out.height);
    const drawCanvas = $('photo-edit-draw');
    if (drawCanvas) octx.drawImage(drawCanvas, _peCrop.x, _peCrop.y, _peCrop.w, _peCrop.h, 0, 0, out.width, out.height);
    const blob = await new Promise(r => out.toBlob(r, 'image/jpeg', .9));
    const fileName = (_peFile.name || 'photo.jpg').replace(/\.[^.]+$/, '') + '.jpg';
    const ft = await _loadFileTransfer();
    closePhotoEditor();
    if (blob) ft.sendEditedImage(blob, fileName);
  } catch (err) {
    errToast('Couldn’t prepare that photo', err);
  }
}

function skipPhotoEdit() {
  // The editor is a convenience, not mandatory — send the original file
  // untouched, same as picking a photo did before this feature existed.
  const file = _peFile;
  closePhotoEditor();
  if (file) _loadFileTransfer().then(ft => ft.handleFileAttach({ target: { files: [file], value: '' } })).catch(() => {});
}

function closePhotoEditor() {
  const modal = $('photo-edit-modal');
  if (modal) modal.style.display = 'none';
  _peImg?.close?.();
  _peImg = null; _peFile = null; _peDragMode = null; _peDragHandle = null; _peDrawing = false; _peLast = null;
}

// ─── Poll composer ───────────────────────────────────────────────────────────
// Content (question + option labels) is encrypted the exact same way a plain
// text message is (enc()/dec() — same room key, same size budget) rather than
// going through file-transfer.js's byte pipeline, since it's just a small
// piece of structured text. Votes are NOT encrypted: they live in a plain
// `votes: {uid: optionIndex}` map on the message doc so every member's client
// can tally and render results live without re-deriving anything, and so
// firestore.rules can enforce "only your own key, only an option index" on
// the update (see isMemberMessageUpdate()) — the same shape reactions already
// use. Anyone in the room can see who picked what from the room's own message
// history already (sender names are never hidden), so this isn't a change to
// MIUT's privacy model, just the same openness reactions already have.
const MIUT_POLL_MAX_OPTIONS = 8;

function _pollAddOption() {
  const wrap = $('poll-options'); if (!wrap) return;
  if (wrap.children.length >= MIUT_POLL_MAX_OPTIONS) { toast('Poll', `Up to ${MIUT_POLL_MAX_OPTIONS} options`, 'warn'); return; }
  const row = document.createElement('div');
  row.className = 'poll-option-row';
  row.innerHTML = `<input class="poll-option-input" type="text" maxlength="80" placeholder="Option ${wrap.children.length + 1}" autocomplete="off" />
    <button type="button" class="poll-option-remove" aria-label="Remove option">✕</button>`;
  row.querySelector('.poll-option-remove').addEventListener('click', () => {
    if (wrap.children.length > 2) row.remove();
  });
  wrap.appendChild(row);
}

function openPollComposer() {
  const overlay = $('poll-modal'); if (!overlay) return;
  $('poll-question').value = '';
  const wrap = $('poll-options');
  wrap.innerHTML = `<div class="poll-option-row"><input class="poll-option-input" type="text" maxlength="80" placeholder="Option 1" autocomplete="off" /></div>
    <div class="poll-option-row"><input class="poll-option-input" type="text" maxlength="80" placeholder="Option 2" autocomplete="off" /></div>`;
  overlay.style.display = 'flex';
  setTimeout(() => $('poll-question')?.focus(), 50);
}
function closePollComposer() { const o = $('poll-modal'); if (o) o.style.display = 'none'; }

async function sendPoll() {
  const question = $('poll-question')?.value.trim();
  const options = Array.from(document.querySelectorAll('#poll-options .poll-option-input'))
    .map(el => el.value.trim()).filter(Boolean);
  if (!question) { toast('Poll needs a question', '', 'warn'); return; }
  if (options.length < 2) { toast('Add at least 2 options', '', 'warn'); return; }
  if (!checkSendRateLimit()) return;
  try {
    const payload = JSON.stringify({ q: question, o: options });
    const encrypted = await enc(payload, state.roomCode);
    const fts = Date.now();
    await db.collection('rooms').doc(state.roomCode).collection('messages').add({
      type: 'poll', enc: encrypted, votes: {},
      senderId: state.me.id, senderName: state.me.name, senderColor: state.me.color,
      ts: fts, createdAt: ts_now(),
    });
    closePollComposer();
    playSound('send');
    _notifyRoomOfNewMessage();
    track('poll_sent');
  } catch (e) { errToast('Couldn’t send that poll', e); }
}

// Tapping an option toggles your vote: tapping your current pick again
// clears it (so you're never stuck locked into a first tap), tapping a
// different one switches it — a single `votes.{uid}` write either way.
async function votePoll(docId, optIdx, current) {
  if (!state.roomCode || !state.me?.id) return;
  const next = current === optIdx ? firebase.firestore.FieldValue.delete() : optIdx;
  try {
    await db.collection('rooms').doc(state.roomCode).collection('messages').doc(docId)
      .update({ [`votes.${state.me.id}`]: next });
  } catch (e) { errToast('Couldn’t record your vote', e); }
}

// Shared by renderMsg() (first paint) and patchMsg() (live vote updates) so
// the two can never drift into rendering a poll's tally differently.
function _renderPollBody(docId, q, options, votes) {
  votes = votes || {};
  const counts = options.map((_, i) => 0);
  let total = 0;
  for (const uid in votes) {
    const idx = votes[uid];
    if (Number.isInteger(idx) && counts[idx] !== undefined) { counts[idx]++; total++; }
  }
  const myVote = votes[state.me?.id];
  const rows = options.map((opt, i) => {
    const pct = total ? Math.round((counts[i] / total) * 100) : 0;
    const voted = myVote === i;
    return `<div class="msg-poll-opt${voted ? ' voted' : ''}" data-opt="${i}" data-doc="${esc(docId)}">
      <div class="msg-poll-opt-fill" style="width:${pct}%"></div>
      <span class="msg-poll-opt-label">${voted ? '✓ ' : ''}${esc(opt)}</span>
      <span class="msg-poll-opt-pct">${total ? pct + '%' : ''}</span>
    </div>`;
  }).join('');
  return `<div class="msg-poll">
    <div class="msg-poll-q">${esc(q)}</div>
    ${rows}
    <div class="msg-poll-total">${total} vote${total === 1 ? '' : 's'}</div>
  </div>`;
}

// ─── Location sharing (one-off pin, or live for a set duration) ────────────
// Coordinates are just two floats — small enough to encrypt the exact same
// way poll text already is (enc()/dec(), the room's own symmetric key) and
// keep as a regular 'messages' doc, rather than a new storage path. A "live"
// share just means the sender keeps calling .update() on their own doc from
// navigator.geolocation.watchPosition — allowed already (the existing
// messages/update rule lets a sender freely update their own message, the
// same rule edited text already relies on), so no rules change was needed
// for this. No map tiles are ever fetched for the preview card below on
// purpose: pulling a static map image for the exact coordinates would leak
// the plaintext location straight to a third-party map provider just by
// rendering the bubble — the "Open in Maps" link only reveals it if the
// viewer deliberately taps it.
let _liveLocWatchId = null, _liveLocDocId = null, _liveLocEndTimer = null;

// Messages the sharer has locally already tapped "Stop sharing" on, kept
// so the button disappears and stays gone immediately even if the
// Firestore write that makes it official is still in flight, retrying, or
// arrives back here (via patchMsg) slower than the next render. Cleared
// once the server document itself confirms live:false (see patchMsg).
const _liveLocStopped = new Set();

function _renderLocationBody(lat, lng, data, isMine, docId) {
  const stoppedLocally = !!docId && _liveLocStopped.has(docId);
  const live   = !stoppedLocally && !!data.live && !!data.liveUntil && Date.now() < data.liveUntil;
  const mapUrl = `https://www.google.com/maps?q=${lat},${lng}`;
  const status = live ? '<span class="msg-loc-dot"></span> Live location'
               : ((data.live || stoppedLocally) ? 'Location (sharing ended)' : 'Location');
  const stopBtn = (isMine && live)
    ? `<button type="button" class="msg-loc-stop-btn">Stop sharing</button>` : '';
  return `<div class="msg-location-wrap">
    <a class="msg-location" href="${esc(mapUrl)}" target="_blank" rel="noopener noreferrer">
      <div class="msg-loc-pin"><svg viewBox="0 0 20 20" fill="none" width="18" height="18"><path d="M10 18s6-5.5 6-10a6 6 0 10-12 0c0 4.5 6 10 6 10z" stroke="currentColor" stroke-width="1.5"/><circle cx="10" cy="8" r="2.2" stroke="currentColor" stroke-width="1.5"/></svg></div>
      <div class="msg-loc-info">
        <div class="msg-loc-status">${status}</div>
        <div class="msg-loc-coords">${lat.toFixed(5)}, ${lng.toFixed(5)}</div>
      </div>
    </a>
    ${stopBtn}
  </div>`;
}

function openLocationComposer() {
  const overlay = $('location-modal'); if (!overlay) return;
  overlay.style.display = 'flex';
}
function closeLocationComposer() {
  const o = $('location-modal'); if (o) o.style.display = 'none';
}

function _getPosition(opts) {
  return new Promise((resolve, reject) => {
    if (!navigator.geolocation) { reject(new Error('Geolocation not supported')); return; }
    navigator.geolocation.getCurrentPosition(resolve, reject, opts);
  });
}

async function sendStaticLocation() {
  if (!state.roomCode) return;
  closeLocationComposer();
  toast('Getting your location…', '', 'dot');
  try {
    const pos = await _getPosition({ enableHighAccuracy: true, timeout: 15000, maximumAge: 30000 });
    const { latitude: lat, longitude: lng, accuracy: acc } = pos.coords;
    const enc_ = await enc(JSON.stringify({ lat, lng, acc }), state.roomCode);
    await db.collection('rooms').doc(state.roomCode).collection('messages').add({
      type: 'location', enc: enc_, live: false, liveUntil: null,
      senderId: state.me.id, senderName: state.me.name, senderColor: state.me.color,
      ts: Date.now(), createdAt: ts_now(),
    });
    playSound('send');
    _notifyRoomOfNewMessage();
    track('location_sent', 1, { live: 'false' });
  } catch (err) {
    errToast('Couldn’t get your location', err);
  }
}

async function startLiveLocation(durationMs) {
  if (!state.roomCode || !state.me?.id) return;
  if (_liveLocWatchId !== null) { toast('Already sharing', 'Stop the current share first', 'warn'); return; }
  closeLocationComposer();
  toast('Getting your location…', '', 'dot');
  try {
    const pos = await _getPosition({ enableHighAccuracy: true, timeout: 15000, maximumAge: 10000 });
    const { latitude: lat, longitude: lng, accuracy: acc } = pos.coords;
    const liveUntil = Date.now() + durationMs;
    const enc_ = await enc(JSON.stringify({ lat, lng, acc }), state.roomCode);
    const ref = await db.collection('rooms').doc(state.roomCode).collection('messages').add({
      type: 'location', enc: enc_, live: true, liveUntil,
      senderId: state.me.id, senderName: state.me.name, senderColor: state.me.color,
      ts: Date.now(), createdAt: ts_now(),
    });
    _liveLocDocId = ref.id;
    playSound('send');
    _notifyRoomOfNewMessage();
    track('location_sent', 1, { live: 'true' });

    let _lastWriteAt = 0;
    _liveLocWatchId = navigator.geolocation.watchPosition(async p => {
      if (!_liveLocDocId || Date.now() >= liveUntil) return;
      const now = Date.now();
      if (now - _lastWriteAt < 8000) return; // throttle — a live share updates at most every 8s
      _lastWriteAt = now;
      try {
        const { latitude, longitude, accuracy } = p.coords;
        const e2 = await enc(JSON.stringify({ lat: latitude, lng: longitude, acc: accuracy }), state.roomCode);
        await db.collection('rooms').doc(state.roomCode).collection('messages').doc(_liveLocDocId)
          .update({ enc: e2 });
      } catch { /* doc may have expired/been deleted — next tick or the end-timer below will stop the watch */ }
    }, () => {}, { enableHighAccuracy: true, maximumAge: 10000, timeout: 20000 });

    _liveLocEndTimer = setTimeout(() => stopLiveLocation(_liveLocDocId), durationMs);
  } catch (err) {
    errToast('Couldn’t start live location', err);
  }
}

async function stopLiveLocation(docId) {
  if (_liveLocWatchId !== null) { navigator.geolocation.clearWatch(_liveLocWatchId); _liveLocWatchId = null; }
  if (_liveLocEndTimer) { clearTimeout(_liveLocEndTimer); _liveLocEndTimer = null; }
  const targetId = docId || _liveLocDocId;
  _liveLocDocId = null;
  if (!targetId || !state.roomCode) return;

  // This used to be a fire-and-forget .update().catch(()=>{}) with no
  // retry and no local feedback: a slow or failed write left the server
  // doc (and so the button, for everyone watching it) stuck showing
  // "live" indefinitely, and tapping it again looked like nothing had
  // happened. Now: (1) hide the button for the sharer immediately and
  // optimistically, regardless of what the server document still says;
  // (2) actually retry the write a few times before giving up; (3) only
  // then, if every attempt failed, tell the person so they're not left
  // thinking it worked when it didn't.
  _liveLocStopped.add(targetId);
  const wrapEl = document.querySelector(`.msg-wrapper[data-doc-id="${CSS.escape(targetId)}"]`);
  const btn = wrapEl?.querySelector('.msg-loc-stop-btn');
  if (btn) { btn.disabled = true; btn.textContent = 'Stopping…'; }

  const ref = db.collection('rooms').doc(state.roomCode).collection('messages').doc(targetId);
  let lastErr = null;
  for (let attempt = 0; attempt < 3; attempt++) {
    try {
      await ref.update({ live: false });
      lastErr = null;
      break;
    } catch (err) {
      lastErr = err;
      if (attempt < 2) await new Promise(r => setTimeout(r, 600 * (attempt + 1)));
    }
  }
  if (lastErr) {
    _log('warn', '[MIUT] stopLiveLocation failed after retries:', lastErr);
    // The optimistic local hide stays in place either way — re-showing a
    // "still live" button the person already told us to stop would be
    // more confusing than the (rare) server doc staying stale a bit
    // longer — but they do need to know the room-wide state may not have
    // updated for others yet.
    errToast('Couldn’t confirm stop sharing', lastErr);
  }
}

function stopVoiceRecording(_autoStopped) {
  if (!_voiceRecorder) return;
  const durationSec = (Date.now() - _voiceStartedAt) / 1000;
  const mime = _voiceRecorder.mimeType || 'audio/webm';
  const rec = _voiceRecorder;
  rec.onstop = () => {
    const blob = new Blob(_voiceChunks, { type: mime });
    _resetVoiceUI();
    if (durationSec < 1) { toast('Too short', 'Hold the recording a little longer', 'warn'); return; }
    _loadFileTransfer().then(ft => ft.sendVoiceNote(blob, durationSec)).catch(() => {});
  };
  try { rec.stop(); } catch { _resetVoiceUI(); }
}

function _lazyModule(importer, label) {
  let mod = null, promise = null, attempts = 0;
  const load = () => {
    if (!promise) {
      promise = importer(attempts++ ? '?r=' + attempts : '')
        .then(m => (mod = m))
        .catch(err => {
          promise = null;
          toast("Couldn't load " + label, 'Check your connection and try again', 'err');
          _log('error', '[MIUT] ' + label + ' module failed to load:', err?.message || err);
          throw err;
        });
    }
    return promise;
  };
  load.peek = () => mod;
  return load;
}

const _loadFileTransfer = _lazyModule(q => import('./lazy/file-transfer.js' + q), 'file sharing');
const _loadFeedback = _lazyModule(q => import('./lazy/feedback.js' + q), 'feedback');
const _loadAnnouncement = _lazyModule(q => import('./lazy/announcement.js' + q), 'announcement');
const _loadModeration = _lazyModule(q => import('./lazy/moderation.js' + q), 'safety filter');
(window.requestIdleCallback || setTimeout)(() => { _loadModeration().catch(() => {}); });

async function _screenIncomingText(text, docId, senderId) {
  if (!text || typeof text !== 'string') return { text, blocked: false };
  try {
    const r = (_loadModeration.peek() || await _loadModeration()).screenIncoming(text);
    if (r.blocked) _autoFlag(docId, r.category, senderId);
    return r;
  } catch { return { text, blocked: false }; }
}

window.__miutScreenFile = async file => {
  try { return (await _loadModeration()).screenFile(file); }
  catch { return { action: 'block', message: 'Safety check unavailable. Please try again in a moment.' }; }
};
window.__miutScreenFileName = async name => {
  try { return (await _loadModeration()).screenFileName(name); }
  catch { return { blocked: false }; }
};

window.__MIUT_APP_READY__ = true;
document.dispatchEvent(new CustomEvent('miut-app:ready'));
