'use strict';

// IMPORTANT: nothing in this file may call `console.xxx(...)` directly —
// build.js passes esbuild --drop:console for every production build, which
// deletes any call whose callee is literally the `console` identifier,
// silently turning it into a no-op in the deployed bundle. Confirmed: every
// console.* call already in this file (App Check init, remote config
// failures, per-shard init failures) has been compiling down to nothing in
// production the whole time, not just in whatever change is being made
// right now. Going through a variable first — the same pattern app.js's
// own _log()/_sysConsole already uses — is what makes a log line actually
// survive into the deployed build where it can be seen.
const _sysConsole = window.console;
function _dbg(...args) { try { _sysConsole?.log?.('[MIUT getDb]', ...args); } catch {} }

/* ROOM-ID-BEGIN */
const _RID_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

function _ridRotr(x, n) { return (x >>> n) | (x << (32 - n)); }

function _ridSha256(msg) {
  const len = msg.length;
  const total = ((len + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(total);
  buf.set(msg);
  buf[len] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(total - 8, Math.floor(len / 0x20000000));
  dv.setUint32(total - 4, (len << 3) >>> 0);
  const H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
  const w = new Uint32Array(64);
  for (let o = 0; o < total; o += 64) {
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(o + i * 4);
    for (let i = 16; i < 64; i++) {
      const s0 = _ridRotr(w[i - 15], 7) ^ _ridRotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = _ridRotr(w[i - 2], 17) ^ _ridRotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = _ridRotr(e, 6) ^ _ridRotr(e, 11) ^ _ridRotr(e, 25);
      const t1 = (h + S1 + ((e & f) ^ (~e & g)) + _RID_K[i] + w[i]) | 0;
      const S0 = _ridRotr(a, 2) ^ _ridRotr(a, 13) ^ _ridRotr(a, 22);
      const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0; d = c; c = b; b = a; a = (t1 + t2) | 0;
    }
    H[0] = (H[0] + a) | 0; H[1] = (H[1] + b) | 0; H[2] = (H[2] + c) | 0; H[3] = (H[3] + d) | 0;
    H[4] = (H[4] + e) | 0; H[5] = (H[5] + f) | 0; H[6] = (H[6] + g) | 0; H[7] = (H[7] + h) | 0;
  }
  const out = new Uint8Array(32);
  const odv = new DataView(out.buffer);
  for (let i = 0; i < 8; i++) odv.setUint32(i * 4, H[i] >>> 0);
  return out;
}

const _ridCache = new Map();
const _ridKnown = new Set();
const _legacyRooms = new Set();
const _legacyIds = new Set();
const _LEGACY_KEY = 'miut_legacy_rooms';
const _LEGACY_MAX = 200;

try {
  const saved = JSON.parse(localStorage.getItem(_LEGACY_KEY) || '[]');
  if (Array.isArray(saved)) for (const id of saved) if (typeof id === 'string') _legacyIds.add(id);
} catch {}

function roomHashId(code) {
  const s = String(code);
  let id = _ridCache.get(s);
  if (!id) {
    const d = _ridSha256(new TextEncoder().encode('miut-room-doc-v1\u0000' + s));
    let bin = '';
    for (const x of d) bin += String.fromCharCode(x);
    id = 'r' + btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
    _ridCache.set(s, id);
    _ridKnown.add(id);
  }
  return id;
}

function roomDocId(code) {
  const s = String(code);
  if (_ridKnown.has(s) || _legacyRooms.has(s)) return s;
  const id = roomHashId(s);
  if (_legacyIds.has(id)) { _legacyRooms.add(s); return s; }
  return id;
}

function markLegacy(code) {
  const s = String(code);
  _legacyRooms.add(s);
  const id = roomHashId(s);
  if (_legacyIds.has(id)) return;
  _legacyIds.add(id);
  while (_legacyIds.size > _LEGACY_MAX) _legacyIds.delete(_legacyIds.values().next().value);
  try { localStorage.setItem(_LEGACY_KEY, JSON.stringify([..._legacyIds])); } catch {}
}

function installRoomIds(fs) {
  if (!fs || fs.__miutRoomIds) return fs;
  const col = fs.collection.bind(fs);
  const rawDoc = id => col('rooms').doc(id);
  fs.collection = function (path) {
    const c = col(path);
    if (path === 'rooms') {
      const doc = c.doc.bind(c);
      c.doc = id => {
        if (id === undefined) return doc();
        const code = String(id);
        const ref = doc(roomDocId(code));
        if (typeof ref.get !== 'function' || _ridKnown.has(code) || _legacyRooms.has(code)) return ref;
        const currentGet = ref.get.bind(ref);
        ref.get = async opts => {
          const snap = await currentGet(opts);
          if (snap.exists || _legacyRooms.has(code)) return snap;
          let old;
          try { old = await rawDoc(code).get(opts); } catch { return snap; }
          if (!old.exists) return snap;
          markLegacy(code);
          return old;
        };
        return ref;
      };
    }
    return c;
  };
  fs.__miutRoomIds = true;
  return fs;
}

async function resolveRoom(fs, code) {
  const s = String(code);
  if (!_legacyRooms.has(s)) {
    try { await fs.collection('rooms').doc(s).get(); } catch {}
  }
  return _legacyRooms.has(s);
}

window.__miutRoomDocId = roomDocId;
window.__miutRoomHashId = roomHashId;
window.__miutInstallRoomIds = installRoomIds;
window.__miutResolveRoom = resolveRoom;
window.__miutIsLegacyRoom = code => _legacyRooms.has(String(code));
/* ROOM-ID-END */

/**
 * Miut — db-manager.js
 * ═══════════════════════════════════════════════════════════════
 * Multi-database (shard) manager, sized to N shards with zero code
 * changes: adding FIREBASE_DBn_* env vars in the Cloudflare Pages
 * dashboard (see config.js) makes shard N appear here automatically.
 *
 * Room → shard resolution, in priority order:
 *   1. In-memory cache for this tab (instant, no network).
 *   2. Server-side authoritative registry (shard-registry.js, backed by a
 *      dedicated Firestore project) — the source of truth every member's
 *      browser and every device agrees on. New rooms are placed on
 *      whichever active shard has the least load and isn't flagged
 *      degraded.
 *   3. This browser's own localStorage binding — used only if the
 *      registry is unreachable, so a registry outage degrades to "this
 *      browser remembers where it left off" rather than breaking access.
 *   4. Deterministic hash across active shards — last resort for a room
 *      neither the registry nor localStorage has ever seen.
 *
 * Quota handling: if a shard returns a Firestore quota-exhaustion error
 * (resource-exhausted), that shard is reported to the registry as
 * degraded so it stops being handed NEW rooms. There is deliberately NO
 * migration of already-placed rooms in this build — an earlier version
 * tried that via a server-side copy (migrate-room.js) but it needed a
 * service account per shard and was more moving parts than this app
 * wants to maintain. A room that lands on a shard which later runs out
 * of quota stays there until Firestore's own daily reset; the sharding
 * this file does is purely about spreading NEW rooms across shards so
 * any one of them is less likely to hit that limit in the first place.
 * ═══════════════════════════════════════════════════════════════
 */

/* ── Firebase App Check — OPT-IN, OFF by default ──────────────
 * MiutChat does not need App Check to work. With nothing configured this file never activates it: no provider is loaded,
 * no token is requested, nothing extra is sent. Turn it on later with NO code change by setting the Cloudflare Pages
 * variables APPCHECK_SITE_KEY (and optionally APPCHECK_PROVIDER = "enterprise" | "v3") — /api/config then passes them
 * here as window.__MIUT_APPCHECK__. See functions/_lib/appcheck-config.js and docs/SECURITY-AUDIT.md for the steps.
 *
 * Provider default is "enterprise" (Google Cloud Fraud Defense, formerly reCAPTCHA Enterprise); "v3" is reCAPTCHA Classic,
 * which Google has deprecated.
 *
 * Every shard is its own NAMED Firebase app (initializeApp(config, name)); there is no default app, so App Check must be
 * activated on each app right after it is created (see _initDb), before Firestore or Auth is used. (An earlier version
 * called firebase.appCheck() with no argument at load, which needs a default app, threw, and was silently swallowed —
 * so it was never really active.) Safe while Enforce is off in the console: tokens are simply unused. */
const _appCheckDone = new Set();
function _activateAppCheck(app) {
  try {
    const ac = window.__MIUT_APPCHECK__;
    if (!ac || !ac.siteKey) return;                                              // OFF unless explicitly configured
    if (typeof firebase === 'undefined' || typeof firebase.appCheck !== 'function') return;
    if (_appCheckDone.has(app.name)) return;
    _appCheckDone.add(app.name);
    const Provider = ac.provider === 'v3' ? firebase.appCheck.ReCaptchaV3Provider : firebase.appCheck.ReCaptchaEnterpriseProvider;
    if (typeof Provider !== 'function') return;                                  // SDK build without that provider → stay off
    // Local development has no registered domain: use Firebase's debug-token mode there only (never on the real host).
    const h = location.hostname;
    if (h === 'localhost' || h === '127.0.0.1') self.FIREBASE_APPCHECK_DEBUG_TOKEN = true;
    firebase.appCheck(app).activate(new Provider(ac.siteKey), /* isTokenAutoRefreshEnabled */ true);
  } catch (e) {
    _sysConsole?.warn?.('[Miut] App Check init skipped for ' + (app && app.name) + ':', e && e.message);
  }
}

const _DB_CONFIGS = window.__MIUT_DB_CONFIGS__ || []

/* ── Only work with active databases ─────────────────────────── */
// _ACTIVE_DBS is populated after _loadConfig() resolves (see getDb / getDbStatus)
let _ACTIVE_DBS = _DB_CONFIGS.filter(d => d.active);

/* ── Health tracker — exponential backoff per database ──────── */
const _health = new Map();
function _syncHealth() {
  _ACTIVE_DBS.forEach(d => {
    if (!_health.has(d.name)) _health.set(d.name, { fails: 0, cooldownUntil: 0, lastErr: null });
  });
}
_syncHealth();

/* ── Fetch config from Cloudflare Worker (/api/config) ──────── */
let _configLoaded   = false;
let _configPromise  = null;

async function _loadConfig() {
  if (_configLoaded) return;
  if (_configPromise) return _configPromise;
  _configPromise = (async () => {
    try {
      // 5s timeout — prevents hanging forever if Cloudflare Worker is slow
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), 5000);
      let res;
      try {
        res = await fetch('/api/config', { credentials: 'same-origin', signal: controller.signal });
      } finally {
        clearTimeout(timer);
      }
      if (!res.ok) throw new Error('Config fetch HTTP ' + res.status);
      const data = await res.json();
      if (data.announce && typeof data.announce === 'object') window.__MIUT_ANNOUNCE__ = data.announce; // image hosts + StoreGit base for announcements
      // App Check is OPT-IN: the server only sends this when APPCHECK_SITE_KEY is set (see functions/_lib/appcheck-config.js).
      if (data.appCheck && typeof data.appCheck.siteKey === 'string' && data.appCheck.siteKey.length >= 20) {
        window.__MIUT_APPCHECK__ = { siteKey: data.appCheck.siteKey, provider: data.appCheck.provider === 'v3' ? 'v3' : 'enterprise' };
      }
      if (Array.isArray(data.databases) && data.databases.length) {
        const active = data.databases.filter(d =>
          d.active && d.config?.apiKey && d.config.apiKey.length > 10
        );
        if (active.length) {
          window.__MIUT_DB_CONFIGS__ = data.databases;
          _ACTIVE_DBS = active;
          _syncHealth();
          _sysConsole?.log?.('[MiutDB] Config loaded —', active.length, 'active DB(s)');
        } else {
          throw new Error('No active databases in config response');
        }
      } else {
        throw new Error('Config response missing databases array');
      }
    } catch (err) {
      _sysConsole?.warn?.('[MiutDB] Remote config failed:', err.message);
      // Hard fallback: use window.__MIUT_DB_CONFIGS__ if pre-loaded by build
      if (Array.isArray(window.__MIUT_DB_CONFIGS__) && window.__MIUT_DB_CONFIGS__.length) {
        _ACTIVE_DBS = window.__MIUT_DB_CONFIGS__.filter(d => d.active);
        _syncHealth();
        _sysConsole?.log?.('[MiutDB] Using pre-loaded config fallback');
      }
    }
    _configLoaded = true;
  })();
  return _configPromise;
}

/* Cooldown durations indexed by consecutive failure count */
const _COOLDOWNS = [30e3, 120e3, 480e3, 1800e3, 3600e3]; // 30s→2m→8m→30m→1h

/* Per-room database resolution cache (session lifetime, in-memory) */
const _roomDbCache = new Map();
// Remember the last shard a room was resolved to, so warmJoin() knows the ONE shard worth signing in to ahead of time.
const _LAST_SHARD_KEY = 'miut_last_shard';
{ const _origSet = _roomDbCache.set.bind(_roomDbCache);
  _roomDbCache.set = (k, v) => { try { localStorage.setItem(_LAST_SHARD_KEY, v); } catch {} return _origSet(k, v); }; }

/* ── Persistent room → database binding ───────────────────────────
 * Critical correctness fix: _hashRoom(code) % _ACTIVE_DBS.length means
 * the moment a NEW shard is added, _ACTIVE_DBS.length changes, and the
 * hash result shifts for the MAJORITY of already-existing room codes —
 * confirmed directly: with 1 active DB every code hashes to index 0
 * trivially, but adding a 2nd DB flips roughly half of all existing rooms
 * to index 1 (an empty, brand-new database). Combined with getDb's probe
 * treating "document doesn't exist" as a successful health check (it
 * doesn't throw, so _onSuccess fires and that database gets cached), an
 * active room could get silently rerouted to a database with none of its
 * data the instant a new shard is introduced — indistinguishable from the
 * room having been deleted.
 *
 * Fix: once a room is resolved to a database, that binding is persisted
 * to localStorage and always takes priority over a fresh hash
 * computation, for the life of the browser's storage (which comfortably
 * outlives any room — rooms expire in hours at most, this persists across
 * reloads indefinitely). New room codes (never seen before) still get
 * distributed across all currently active databases via the hash, same
 * as before — this only stabilizes ALREADY-BOUND rooms against future
 * shard additions. */
const _PERSIST_KEY   = 'miut_db_bindings';
const _PERSIST_LIMIT = 500; // oldest evicted first — comfortably more than any real session will bind

function _loadPersistedBindings() {
  try { return JSON.parse(localStorage.getItem(_PERSIST_KEY)) || {}; }
  catch { return {}; }
}
function _getPersistedBinding(code) {
  return _loadPersistedBindings()[code] || null;
}
function _setPersistedBinding(code, dbName) {
  try {
    const map = _loadPersistedBindings();
    map[code] = { db: dbName, at: Date.now() };
    const keys = Object.keys(map);
    if (keys.length > _PERSIST_LIMIT) {
      keys.sort((a, b) => map[a].at - map[b].at)
          .slice(0, keys.length - _PERSIST_LIMIT)
          .forEach(k => delete map[k]);
    }
    localStorage.setItem(_PERSIST_KEY, JSON.stringify(map));
  } catch { /* localStorage full/unavailable — falls back to hash-only routing, not fatal */ }
}

/* ── Usage meter ──────────────────────────────────────────────── */
const _usageMeter = (() => {
  const KEY = 'miut_um1_';
  const ENDPOINT = '/api/usage';
  const BASE_MS = 300000;
  const LIVE_MS = 150000;
  const FLUSH_OPS = 1500;
  const HIDE_GAP_MS = 45000;
  const MAX_QUEUE = 20;
  const SHARD_RE = /^miut-db\d{1,3}$/;
  const tabId = Math.random().toString(36).slice(2, 10) + Date.now().toString(36);
  const store = (() => { try { return window.localStorage; } catch { return null; } })();
  const ptFmt = (() => {
    try { return new Intl.DateTimeFormat('en-CA', { timeZone: 'America/Los_Angeles', year: 'numeric', month: '2-digit', day: '2-digit' }); }
    catch { return null; }
  })();
  let installed = false, buf = {}, ops = 0, queue = [], failures = 0, sending = false, hadKey = false, lastHideFlush = 0;
  let flushTimer = null, soonTimer = null, persistTimer = null;

  const args = a => Array.prototype.slice.call(a);
  const today = () => { const n = Date.now(); return ptFmt ? ptFmt.format(n) : new Date(n).toISOString().slice(0, 10); };
  const rid = () => {
    try { const b = new Uint8Array(12); crypto.getRandomValues(b); return Array.from(b, x => x.toString(36).padStart(2, '0')).join(''); }
    catch { return (Math.random().toString(36).slice(2) + Date.now().toString(36)).padEnd(12, '0').slice(0, 24); }
  };
  const shardOf = ref => { try { return ref.firestore.app.name; } catch { return null; } };
  const hasKeys = o => Object.keys(o).length > 0;

  function readCat(path, q) {
    const p = String(path).split('/');
    if (p[0] === 'rooms') {
      if (p.length < 3) return 'room';
      if (p[2] === 'messages') return 'messages';
      if (p[2] === 'members') return q ? 'presence' : 'members';
      if (p[2] === 'typing') return 'typing';
      return 'other';
    }
    return p[0] === 'config' ? 'config' : p[0] === 'feedback' ? 'feedback' : p[0] === 'announcementPolls' ? 'polls' : 'other';
  }

  function writeCat(path, op, keys) {
    const base = readCat(path, false);
    if (base === 'messages') {
      if (op === 'set' || op === 'add') return 'send';
      if (keys.some(k => String(k).indexOf('readBy') === 0)) return 'readack';
      if (keys.some(k => String(k).indexOf('reactions') === 0)) return 'react';
      return 'messages';
    }
    if (base === 'members' && keys.indexOf('lastSeen') >= 0) return 'heartbeat';
    return base;
  }

  function ruleDeps(cat, op) {
    if (op === 'read') return cat === 'messages' || cat === 'typing' || cat === 'presence' ? ['m'] : [];
    if (cat === 'messages') return op === 'delete' ? ['m', 'r'] : ['m'];
    if (cat === 'send' || cat === 'readack' || cat === 'react') return ['m'];
    if (cat === 'typing') return op === 'delete' ? [] : ['m'];
    if (cat === 'room') return op === 'set' ? [] : ['r', 'm'];
    if (cat === 'members') return op === 'set' ? ['r'] : [];
    return [];
  }

  function keysOf(a) {
    if (typeof a[0] === 'string') return a.filter((v, i) => i % 2 === 0 && typeof v === 'string');
    return a[0] && typeof a[0] === 'object' ? Object.keys(a[0]) : [];
  }

  function add(shard, cat, r, w, d, x) {
    if (!shard || !SHARD_RE.test(shard)) return;
    const dk = today();
    const day = buf[dk] || (buf[dk] = {});
    const sh = day[shard] || (day[shard] = {});
    const v = sh[cat] || (sh[cat] = [0, 0, 0, 0]);
    v[0] += r; v[1] += w; v[2] += d; v[3] += x;
    ops += r + w + d + x;
    schedulePersist();
    if (ops >= FLUSH_OPS) flushSoon();
  }

  // sign=1 counts a write/delete as having happened; sign=-1 rolls back a
  // count that was taken OPTIMISTICALLY (see writer/adder/patchBatch below)
  // once its promise is confirmed to have actually failed. Passing the SAME
  // `list` to both calls makes the rollback exactly cancel the original —
  // same categorisation, same rule-dependency reads undone 1:1.
  function countOps(list, sign = 1) {
    const seen = {};
    for (const o of list) {
      const shard = shardOf(o.ref);
      if (!shard) continue;
      const cat = writeCat(o.ref.path, o.op, o.keys);
      const del = o.op === 'delete';
      let x = 0;
      for (const dep of ruleDeps(cat, o.op)) { const k = shard + dep; if (!seen[k]) { seen[k] = 1; x++; } }
      add(shard, cat, 0, sign * (del ? 0 : 1), sign * (del ? 1 : 0), sign * x);
    }
  }

  function targetCat(t) {
    try {
      if (typeof t.path === 'string') return readCat(t.path, true);
      return readCat(t._delegate._query.path.canonicalString(), true);
    } catch { return 'other'; }
  }

  function onSnap(snap, ctx) {
    const meta = snap.metadata;
    if (!ctx.shard || (meta && meta.fromCache)) return;
    if (typeof snap.docChanges !== 'function') {
      if (meta && meta.hasPendingWrites) return;
      const c = readCat(snap.ref.path, false);
      add(ctx.shard, c, 1, 0, 0, ruleDeps(c, 'read').length);
      return;
    }
    const per = {};
    let n = 0;
    for (const ch of snap.docChanges()) {
      if (ch.type === 'removed' || (ch.doc.metadata && ch.doc.metadata.hasPendingWrites)) continue;
      const c = readCat(ch.doc.ref.path, true);
      per[c] = (per[c] || 0) + 1;
      n++;
    }
    const first = ctx.first;
    ctx.first = false;
    if (!n && first) { per[ctx.cat] = 1; n = 1; }
    if (!n) return;
    Object.keys(per).forEach((c, i) => add(ctx.shard, c, per[c], 0, 0, i === 0 ? ruleDeps(c, 'read').length : 0));
  }

  function onGet(snap, target) {
    const shard = shardOf(target);
    if (!shard || (snap.metadata && snap.metadata.fromCache)) return;
    if (typeof snap.docChanges !== 'function') {
      const c = readCat(target.path, false);
      add(shard, c, 1, 0, 0, ruleDeps(c, 'read').length);
      return;
    }
    const per = {};
    snap.docs.forEach(d => { const c = readCat(d.ref.path, true); per[c] = (per[c] || 0) + 1; });
    if (!snap.docs.length) per[targetCat(target)] = 1;
    Object.keys(per).forEach((c, i) => add(shard, c, per[c], 0, 0, i === 0 ? ruleDeps(c, 'read').length : 0));
  }

  function wrapMethod(proto, name, make) {
    if (!proto || !Object.prototype.hasOwnProperty.call(proto, name)) return;
    const orig = proto[name];
    if (typeof orig !== 'function' || orig.__miutMetered) return;
    const wrapped = make(orig);
    wrapped.__miutMetered = true;
    proto[name] = wrapped;
  }

  function wrapNext(fn, ctx) {
    return function (snap) {
      try { onSnap(snap, ctx); } catch {}
      return fn.apply(this, arguments);
    };
  }

  function listen(orig) {
    return function () {
      const a = args(arguments);
      const ctx = { shard: shardOf(this), cat: targetCat(this), first: true };
      const i = a[0] && typeof a[0] === 'object' && typeof a[0].next !== 'function' ? 1 : 0;
      const t = a[i];
      try {
        if (typeof t === 'function') a[i] = wrapNext(t, ctx);
        else if (t && typeof t.next === 'function') { const o = Object.create(t); o.next = wrapNext(t.next.bind(t), ctx); a[i] = o; }
      } catch {}
      return orig.apply(this, a);
    };
  }

  function getter(orig) {
    return function () {
      const self = this;
      const p = orig.apply(this, arguments);
      try { p.then(s => { try { onGet(s, self); } catch {} }, () => {}); } catch {}
      return p;
    };
  }

  // Counted OPTIMISTICALLY, at call time, not after the write promise
  // resolves. A write fired right before the tab is backgrounded/frozen can
  // complete on Firestore's servers while this page's own microtask queue
  // never runs again — under the old resolve-then-count design that write
  // was never counted at all, which is why writes/deletes were undercounted
  // far more than reads (the single most common pattern on mobile: send,
  // then immediately background the app). Rolled back via countOps(item,-1)
  // only on a CONFIRMED rejection, so a genuine failure still nets to zero.
  function writer(op) {
    return function (orig) {
      return function () {
        const self = this;
        const a = args(arguments);
        const item = [{ ref: self, op, keys: op === 'update' ? keysOf(a) : [] }];
        try { countOps(item); } catch {}
        const p = orig.apply(this, a);
        try { p.catch(() => { try { countOps(item, -1); } catch {} }); } catch {}
        return p;
      };
    };
  }

  function adder(orig) {
    return function () {
      const self = this;
      // The eventual doc's generated id isn't known yet at call time, but
      // readCat()/writeCat() only inspect the COLLECTION-level path segments
      // (indices 0 and 2), which self.path (the collection's own path)
      // already carries in full — identical categorisation to the resolved
      // doc ref's path, so counting optimistically here loses no accuracy.
      const item = [{ ref: { firestore: self.firestore, path: self.path }, op: 'add', keys: [] }];
      try { countOps(item); } catch {}
      const p = orig.apply(this, arguments);
      try { p.catch(() => { try { countOps(item, -1); } catch {} }); } catch {}
      return p;
    };
  }

  function patchBatch(b) {
    if (!b || b.__miutBatch) return b;
    b.__miutBatch = true;
    const list = [];
    ['set', 'update', 'delete'].forEach(op => {
      const o = b[op];
      if (typeof o !== 'function') return;
      b[op] = function (ref) {
        try { list.push({ ref, op, keys: op === 'update' ? keysOf(args(arguments).slice(1)) : [] }); } catch {}
        return o.apply(this, arguments);
      };
    });
    const commit = b.commit;
    if (typeof commit === 'function') {
      // Same optimistic-then-rollback shape as writer()/adder() above. A
      // batch commit is atomic (all-or-nothing) in real Firestore, so
      // counting the WHOLE batch optimistically and rolling back the WHOLE
      // batch together on a confirmed rejection stays exactly correct —
      // never a partial count for a batch that partially "happened".
      b.commit = function () {
        const done = list.splice(0);
        try { countOps(done); } catch {}
        const p = commit.apply(this, arguments);
        try { p.catch(() => { try { countOps(done, -1); } catch {} }); } catch {}
        return p;
      };
    }
    return b;
  }

  function patchTx(tx, rec) {
    tx.__miutRec = rec;
    if (tx.__miutTx) return;
    tx.__miutTx = true;
    ['set', 'update', 'delete'].forEach(op => {
      const o = tx[op];
      if (typeof o !== 'function') return;
      // tx.set/update/delete are synchronous local calls within a transaction (no network round trip per call --
      // only the eventual runTransaction() commit is a real request), so -- unlike writer()/adder() below, which
      // optimistically count right when a write is CALLED because there's nothing else to wait for -- these are
      // counted right here too, immediately, rather than batched into `rec.ops` and counted only once `fn(tx)`
      // returns. For an async updateFunction, `fn(tx)` returns a pending promise almost immediately, before any of
      // its awaits have actually called tx.set/update/delete -- counting from `rec.ops` at that point would count
      // nothing yet. Rollback (on retry or final failure, see runTransaction below) still works off `rec.ops`,
      // which keeps growing with every call for exactly that purpose.
      tx[op] = function (ref) {
        const item = { ref, op, keys: op === 'update' ? keysOf(args(arguments).slice(1)) : [] };
        try { this.__miutRec.ops.push(item); countOps([item]); } catch {}
        return o.apply(this, arguments);
      };
    });
    const get = tx.get;
    if (typeof get === 'function') {
      tx.get = function (ref) {
        const p = get.apply(this, arguments);
        try {
          p.then(() => {
            try { const c = readCat(ref.path, false); add(shardOf(ref), c, 1, 0, 0, ruleDeps(c, 'read').length); } catch {}
          }, () => {});
        } catch {}
        return p;
      };
    }
  }

  function attach(fs) {
    if (!fs || fs.__miutAttached) return;
    fs.__miutAttached = true;
    const batch = fs.batch;
    if (typeof batch === 'function') fs.batch = function () { return patchBatch(batch.apply(this, arguments)); };
    const run = fs.runTransaction;
    if (typeof run === 'function') {
      // A transaction's updateFunction can run more than once if Firestore has to retry it under contention -- each
      // attempt's writes are counted as they're made (in patchTx above); if a NEW attempt starts, the previous
      // attempt's tentative writes never actually happened, so they're rolled back here before the next attempt's
      // own counting begins. If the whole transaction ultimately fails, the LAST attempt's writes are rolled back
      // the same way -- same optimistic-then-rollback-on-confirmed-failure shape as writer()/adder()/patchBatch().
      fs.runTransaction = function (fn, opts) {
        let last = null;
        const p = run.call(this, function (tx) {
          if (last) { try { countOps(last.ops, -1); } catch {} }
          last = { ops: [] };
          patchTx(tx, last);
          return fn.apply(this, arguments);
        }, opts);
        try {
          p.then(() => { last = null; }, () => { if (last) { try { countOps(last.ops, -1); } catch {} } last = null; });
        } catch {}
        return p;
      };
    }
  }

  function persist() {
    persistTimer = null;
    if (!store) return;
    try {
      if (!queue.length && !hasKeys(buf)) { store.removeItem(KEY + tabId); hadKey = false; return; }
      store.setItem(KEY + tabId, JSON.stringify({ t: Date.now(), q: queue, b: buf }));
      hadKey = true;
    } catch {}
  }

  function schedulePersist() { if (!persistTimer) persistTimer = setTimeout(persist, 2000); }

  function toQueue() {
    if (!hasKeys(buf)) return;
    queue.push({ rid: rid(), d: buf });
    buf = {};
    ops = 0;
    if (queue.length > MAX_QUEUE) queue.splice(0, queue.length - MAX_QUEUE);
  }

  function beacon(item) {
    try {
      return !!(navigator.sendBeacon && navigator.sendBeacon(ENDPOINT, new Blob([JSON.stringify({ v: 1, rid: item.rid, d: item.d })], { type: 'application/json' })));
    } catch { return false; }
  }

  async function post(item) {
    const body = JSON.stringify({ v: 1, rid: item.rid, d: item.d });
    const res = await fetch(ENDPOINT, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body, keepalive: body.length < 60000 });
    return res.ok || res.status === 400 || res.status === 413;
  }

  function schedule() {
    clearTimeout(flushTimer);
    const delay = BASE_MS * Math.pow(2, Math.min(failures, 3)) * (0.8 + Math.random() * 0.4);
    flushTimer = setTimeout(() => flush(false), delay);
  }

  function flushSoon() {
    if (soonTimer) return;
    soonTimer = setTimeout(() => { soonTimer = null; flush(false); }, 2000);
  }

  async function flush(unloading) {
    toQueue();
    if (unloading) {
      // navigator.sendBeacon() returning true only means the BROWSER
      // accepted the request for delivery — not that it ever reached the
      // server (no ack, no retry, nothing). Removing the item from `queue`
      // right here on that signal alone meant a beacon silently dropped by
      // a flaky connection was gone for good. Items now stay in the
      // persisted queue regardless of what beacon() returns; the next
      // normal flush — on resume, on reload via adopt(), or the periodic
      // timer — resends them through post(), which DOES get a real
      // response. The server already dedupes by `rid` (claimRid/releaseRid
      // in usage-store.js — the same mechanism this queue's own
      // retry-after-failure path already depends on), so a beacon that
      // actually did arrive and is later resent anyway is a no-op there,
      // never a double count.
      queue.forEach(it => { if (!it.beaconedAt) { beacon(it); it.beaconedAt = Date.now(); } });
      persist();
      return;
    }
    if (sending || !queue.length) { persist(); return; }
    if (typeof navigator !== 'undefined' && navigator.onLine === false) { persist(); return; }
    sending = true;
    try {
      while (queue.length) {
        let ok = false;
        try { ok = await post(queue[0]); } catch {}
        if (!ok) { failures++; break; }
        queue.shift();
        failures = 0;
      }
    } finally {
      sending = false;
      persist();
      schedule();
    }
  }

  function adopt() {
    if (!store) return;
    const run = () => {
      try {
        const now = Date.now();
        for (let i = store.length - 1; i >= 0; i--) {
          const k = store.key(i);
          if (!k || k.indexOf(KEY) !== 0 || k === KEY + tabId) continue;
          let v = null;
          try { v = JSON.parse(store.getItem(k)); } catch {}
          if (v && now - v.t < LIVE_MS) continue;
          store.removeItem(k);
          if (!v) continue;
          (v.q || []).forEach(it => queue.push(it));
          if (v.b && hasKeys(v.b)) queue.push({ rid: rid(), d: v.b });
        }
        if (queue.length > MAX_QUEUE) queue.splice(0, queue.length - MAX_QUEUE);
        if (queue.length) { persist(); flushSoon(); }
      } catch {}
    };
    try {
      if (navigator.locks && navigator.locks.request) navigator.locks.request('miut-um-adopt', run).catch(() => {});
      else run();
    } catch { run(); }
  }

  function dropIfAdopted() {
    if (!hadKey || !store) return;
    try {
      if (store.getItem(KEY + tabId)) return;
      buf = {}; queue = []; ops = 0; hadKey = false;
    } catch {}
  }

  function lifecycle() {
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') {
        persist();
        const n = Date.now();
        if (n - lastHideFlush >= HIDE_GAP_MS) { lastHideFlush = n; flush(true); }
      } else {
        dropIfAdopted();
        adopt();
        flushSoon();
      }
    });
    window.addEventListener('pagehide', () => { flush(true); });
    document.addEventListener('freeze', () => { persist(); flush(true); });
    document.addEventListener('resume', () => { dropIfAdopted(); });
    window.addEventListener('online', () => flushSoon());
    setInterval(() => { if (hasKeys(buf) || queue.length) persist(); }, 30000);
  }

  function install(fb) {
    if (installed || !fb || !fb.firestore) return;
    installed = true;
    const ns = fb.firestore;
    const doc = ns.DocumentReference && ns.DocumentReference.prototype;
    const qry = ns.Query && ns.Query.prototype;
    const col = ns.CollectionReference && ns.CollectionReference.prototype;
    [doc, qry, col].forEach(p => { wrapMethod(p, 'onSnapshot', listen); wrapMethod(p, 'get', getter); });
    ['set', 'update', 'delete'].forEach(op => wrapMethod(doc, op, writer(op)));
    wrapMethod(col, 'add', adder);
    adopt();
    lifecycle();
    schedule();
  }

  return {
    install, attach,
    flush: () => flush(false),
    state: () => ({ buf, queue, ops, failures }),
  };
})();
window.flushUsageMeter = () => _usageMeter.flush();
window.getUsageMeterState = () => _usageMeter.state();
/* ── end usage meter ─────────────────────────────────────────── */

/* Initialised Firestore instances */
const _instances = new Map();

/* ── Initialise a Firebase app + Firestore instance ─────────── */
function _initDb(cfg) {
  if (_instances.has(cfg.name)) return _instances.get(cfg.name);
  if (typeof firebase === 'undefined') {
    throw new Error('Firebase SDK not loaded. Check that gstatic.com is reachable and no extension blocks it.');
  }
  // Validate config has real values (not placeholder strings)
  const c = cfg.config || {};
  if (!c.apiKey || c.apiKey.startsWith('YOUR_')) {
    throw new Error(`Database "${cfg.name}" has placeholder credentials. Fill in real Firebase config values.`);
  }
  let app;
  try { app = firebase.app(cfg.name); }
  catch (e) {
    try { app = firebase.initializeApp(cfg.config, cfg.name); }
    catch (e2) { throw new Error(`Firebase initializeApp failed for "${cfg.name}": ${e2.message}`); }
  }
  _activateAppCheck(app);
  try { _usageMeter.install(firebase); } catch {}
  const fs = firebase.firestore(app);
  try { _usageMeter.attach(fs); } catch {}
  installRoomIds(fs);
  fs.enablePersistence({ synchronizeTabs: true }).catch(() => {});
  _instances.set(cfg.name, fs);
  return fs;
}

/* ── Per-shard anonymous auth, needed before the probe below can read ────
 * firestore.rules requires `isSignedIn()` (request.auth != null) on every
 * room read, and auth is strictly per-Firebase-project — signing in on one
 * shard grants no identity on another (see app.js's ensureAuth comment for
 * the full reasoning). The probe a few lines down used to call
 * `fs.collection('rooms').doc(roomCode).get()` on each candidate shard
 * BEFORE anything had signed in to that shard's project at all, which
 * means that read always came back permission-denied — not because the
 * room was missing or the credentials were wrong, but because no identity
 * existed yet for that specific Firebase app. Every candidate would fail
 * the same way, getDb() would mark every shard "unhealthy", and the
 * caller would see "all databases unavailable" or a bare permission-denied
 * for a room that was sitting there the whole time. This path is only
 * reached when the server-side registry call above didn't resolve — i.e.
 * exactly the flaky-connection case this fallback exists for — so it was
 * failing precisely the joins it was supposed to rescue.
 * This has its own small per-tab cache (keyed by shard name, not
 * app.js's getUID cache — the two can't share state across files since
 * minification doesn't preserve cross-file function names) and is purely
 * about getting ANY authenticated identity on this shard before reading
 * it; app.js's own getUID()/ensureAuth() will pick up the same already
 * signed-in user via onAuthStateChanged/currentUser right after, so this
 * never causes a duplicate sign-in or a different uid. */
const _probeAuthCache = new Map(); // dbName → Promise<uid>
function _ensureShardAuth(cfg) {
  if (_probeAuthCache.has(cfg.name)) return _probeAuthCache.get(cfg.name);
  const p = new Promise((resolve, reject) => {
    try {
      const app      = firebase.app(cfg.name);
      const authInst = firebase.auth(app);
      if (authInst.currentUser) { _dbg('shardAuth', cfg.name, '→ already signed in as', authInst.currentUser.uid); resolve(authInst.currentUser.uid); return; }
      const unsub = authInst.onAuthStateChanged(user => {
        unsub();
        if (user) { _dbg('shardAuth', cfg.name, '→ onAuthStateChanged gave', user.uid); resolve(user.uid); return; }
        authInst.signInAnonymously()
          .then(cred => { _dbg('shardAuth', cfg.name, '→ signInAnonymously gave', cred.user.uid); resolve(cred.user.uid); })
          .catch(err => { _dbg('shardAuth', cfg.name, 'signInAnonymously FAILED — code:', err?.code, 'message:', err?.message); reject(err); });
      }, err => { _dbg('shardAuth', cfg.name, 'onAuthStateChanged FAILED — code:', err?.code, 'message:', err?.message); reject(err); });
    } catch (e) { _dbg('shardAuth', cfg.name, 'threw synchronously:', e?.message || e); reject(e); }
  });
  // Don't cache a failure — a transient network blip signing in shouldn't
  // permanently block this shard for the rest of the tab's life.
  p.catch(() => _probeAuthCache.delete(cfg.name));
  _probeAuthCache.set(cfg.name, p);
  return p;
}

/* ── Deterministic room → database index ─────────────────────── */
function _hashRoom(code) {
  let h = 5381;
  for (let i = 0; i < code.length; i++) h = ((h << 5) + h) ^ code.charCodeAt(i);
  return (h >>> 0) % _ACTIVE_DBS.length;
}

/* ── Fallback order: primary first, then round-robin ─────────── */
function _fallbackOrder(code) {
  if (_ACTIVE_DBS.length === 1) return [0];
  const pri = _hashRoom(code);
  const order = [pri];
  for (let i = 1; i < _ACTIVE_DBS.length; i++) order.push((pri + i) % _ACTIVE_DBS.length);
  return order;
}

/* ── Health helpers ───────────────────────────────────────────── */
function _healthy(name) { return _health.get(name).cooldownUntil <= Date.now(); }

function _onSuccess(name) {
  const h = _health.get(name);
  h.fails = 0; h.cooldownUntil = 0; h.lastErr = null;
}

function _onFail(name, err) {
  const h = _health.get(name);
  h.fails++;
  h.lastErr = err?.message ?? String(err);
  h.cooldownUntil = Date.now() + (_COOLDOWNS[Math.min(h.fails - 1, _COOLDOWNS.length - 1)]);
}

/* ── Server-side authoritative shard registry (shard-registry.js) ─────────
 * Everything above (hash + localStorage) stabilizes a room against shard
 * additions/removals FOR ONE BROWSER. It can't tell a second member's
 * browser, or the same person on a different device, that a room moved —
 * only a server-side record can do that. This is that record.
 *
 * getDb() tries the registry FIRST (small network round trip, cheap KV
 * read) and only falls back to localStorage/hash if the registry is
 * unreachable — correctness across devices/members matters more here than
 * shaving off a network round trip, especially right after a migration.
 * ────────────────────────────────────────────────────────────────────── */
async function _registryCall(body, timeoutMs, signal, priority) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs || 2500);
  if (signal) { if (signal.aborted) controller.abort(); else signal.addEventListener('abort', () => controller.abort(), { once: true }); }
  try {
    const res = await fetch('/api/shard-registry', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body),
      signal: controller.signal,
      ...(priority ? { priority } : {}),
    });
    if (!res.ok) throw new Error('shard-registry HTTP ' + res.status);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}

/* -- Room-code hashing ---------------------------------------------------
 * The registry never needs the room code itself, and the code is key material for the room's encryption, so the client
 * sends codeHash = base64url(SHA-256("miut-room-v1\0" + code)) instead. SHA-256 of a short string is microseconds
 * via WebCrypto, so this costs nothing next to the network round trip. Must match shard-registry.js's codeHashOf(). */
const _hashMemo = new Map();
async function _roomHash(code) {
  const hit = _hashMemo.get(code);
  if (hit) return hit;
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('miut-room-v1\u0000' + code));
  let bin = ''; new Uint8Array(buf).forEach(b => { bin += String.fromCharCode(b); });
  const h = btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  if (_hashMemo.size > 200) _hashMemo.clear();
  _hashMemo.set(code, h);
  return h;
}

/* Read-only "which shard is this room on". Uses a cacheable GET keyed by the hash: the Cloudflare edge keeps positive
 * answers for a minute, so a second person joining the same room skips the registry's Firestore read entirely.
 * opts.noLegacy: speculative callers (prefetch) must never fall back to sending the plaintext code. */
async function _registryLookup(roomCode, opts = {}) {
  const h = await _roomHash(roomCode);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 2500);
  if (opts.signal) { if (opts.signal.aborted) controller.abort(); else opts.signal.addEventListener('abort', () => controller.abort(), { once: true }); }
  let data;
  try {
    const res = await fetch('/api/shard-registry?h=' + h + (opts.fresh ? '&fresh=1' : ''), { credentials: 'same-origin', signal: controller.signal, ...(opts.noLegacy ? { priority: 'low' } : {}) });
    if (!res.ok) throw new Error('shard-registry HTTP ' + res.status);
    data = await res.json();
  } finally { clearTimeout(timer); }
  if (data && data.found === false && data.legacy === true && !opts.noLegacy) {
    try {
      const retry = await _registryCall({ action: 'lookup', roomCode }, 2500, opts.signal);
      if (retry) data = retry;
    } catch (e) {
      _dbg('legacy registry lookup failed, keeping the hash-only answer:', e?.message || e);
    }
  }
  return data;
}

const _expiredRooms = new Set();

const _probeSnaps = new Map();
window.takeProbeSnap = function (roomCode) {
  const e = _probeSnaps.get(roomCode);
  _probeSnaps.delete(roomCode);
  return e && Date.now() - e.at < 4000 ? e.snap : null;
};

async function _resolveViaRegistry(roomCode) {
  // 'lookup' is strictly read-only — it returns the existing binding or
  // { found: false } when none exists. We deliberately do NOT call 'resolve'
  // here: 'resolve' picks a shard and WRITES a new binding for any room it
  // has never seen — which is exactly right when creating a new room, but
  // catastrophic for re-entry of an existing room that has no binding yet
  // (created before the registry existed, or whose binding write failed):
  // it assigns a random shard that has never heard of this room, writes
  // that as the permanent answer, and every subsequent joiner goes to the
  // wrong shard forever. 'resolve' is only called from shard-registry's
  // own placement path, triggered via confirmRoomCreated() after a room
  // doc has actually been written. getDb()'s job here is lookup only.
  const pre = _pfPositive(roomCode);          // a fresh answer from the typing-time prefetch -- no network at all
  if (pre) return pre;
  const data = await _registryLookup(roomCode);
  if (!data) throw new Error('shard-registry returned no response');
  if (!data.found) throw new Error('shard-registry: no binding for this room');
  if (data.expired) _expiredRooms.add(roomCode); else _expiredRooms.delete(roomCode);
  return data; // { db, found: true }
}

window.isRoomExpired = function (roomCode) {
  return _expiredRooms.has(roomCode);
};

window.markRoomExpired = function (roomCode, dbName) {
  const name = dbName || _roomDbCache.get(roomCode);
  if (!roomCode || !name) return;
  _roomHash(roomCode).then(h => _registryCall({ action: 'expire', codeHash: h, db: name }, 6000))
    .then(r => { if (r && r.ok) _expiredRooms.add(roomCode); })
    .catch(() => {});
};

/* ── Durable bind retry — closes a real, confirmed hole ──────────────────
 * CONFIRMED LIVE BUG (user feedback, room "MIUT1999!", v1.1.21): a member
 * tries to join an existing room and is told "room not found", even
 * though the room is sitting right there on whatever shard the creator
 * put it on.
 *
 * Root cause: _bindRegistry used to be fire-and-forget with only ~3
 * seconds of total retry (3 attempts, 1s/2s apart). On the kind of flaky
 * mobile connection this app is actually used on, that entire window can
 * fail — and then NOTHING ever retries it again. The registry's `resolve`
 * action (shard-registry.js) treats "no binding found" as "this must be a
 * brand-new room" and immediately writes a FRESH, essentially random pick
 * into the registry, permanently, the very first time anyone calls
 * resolve for that room code. So: creator creates the room fine (their
 * own browser's local cache/localStorage binding works regardless of
 * whether the registry write landed), tells a friend the code, the friend
 * joins, their resolve() call finds no binding (the creator's bind never
 * made it), gets assigned a shard that has never heard of this room, and
 * "room not found" is the result — forever, since the registry now has a
 * confidently wrong answer cached and nothing was ever going to correct
 * it.
 *
 * Fix, two parts (this part + findRoomAcrossShards below):
 * Every bind attempt is first recorded to localStorage as "pending". If
 * all in-session retries fail, it STAYS queued and is retried again on
 * every future page load (_flushPendingBinds) until it actually lands —
 * instead of being silently abandoned after a few seconds. */
const _PENDING_BIND_KEY = 'miut_pending_binds';
function _loadPendingBinds() {
  try { return JSON.parse(localStorage.getItem(_PENDING_BIND_KEY)) || {}; }
  catch { return {}; }
}
function _savePendingBinds(map) {
  try { localStorage.setItem(_PENDING_BIND_KEY, JSON.stringify(map)); } catch {}
}
function _markBindPending(roomCode, dbName) {
  const map = _loadPendingBinds();
  map[roomCode] = { db: dbName, at: Date.now() };
  _savePendingBinds(map);
}
function _clearBindPending(roomCode) {
  const map = _loadPendingBinds();
  if (map[roomCode]) { delete map[roomCode]; _savePendingBinds(map); }
}
async function _flushPendingBinds() {
  const map = _loadPendingBinds();
  const codes = Object.keys(map);
  if (!codes.length) return;
  _dbg('flushPendingBinds', `retrying ${codes.length} unconfirmed registry binding(s) left over from a previous session`);
  for (const code of codes) {
    try {
      await _registryCall({ action: 'bind', codeHash: await _roomHash(code), db: map[code].db }, 4000);
      _clearBindPending(code);
      _dbg('flushPendingBinds', code, '→ now confirmed in registry as', map[code].db);
    } catch (e) {
      _dbg('flushPendingBinds', code, 'still failing, left queued:', e?.message || e);
    }
  }
}
// Retry once at load, and again a bit later in case the first attempt
// races the network still coming up right after a cold page load.
if (typeof window !== 'undefined') {
  _flushPendingBinds().catch(() => {});
  setTimeout(() => _flushPendingBinds().catch(() => {}), 15000);
}

async function _bindRegistry(roomCode, dbName, attempt) {
  // Fire-and-forget from the caller's perspective, but retried internally —
  // this write is what keeps the room findable by every OTHER device, so
  // it's worth a modest retry budget rather than giving up on the first
  // transient failure. A room that only this browser's localStorage knows
  // about is a room a second member can't join.
  attempt = attempt || 0;
  if (attempt === 0) _markBindPending(roomCode, dbName);
  try {
    await _registryCall({ action: 'bind', codeHash: await _roomHash(roomCode), db: dbName }, 4000);
    _clearBindPending(roomCode);
  } catch {
    if (attempt < 2) {
      setTimeout(() => _bindRegistry(roomCode, dbName, attempt + 1), 1000 * (attempt + 1));
    }
    // Else: leave it in the pending store. _flushPendingBinds retries it
    // on every future page load until it actually lands — see that
    // function's comment for why this is the part that actually closes
    // the "member can never join" hole instead of just shrinking it.
  }
}

/** Call this ONCE, right after a room's document has actually been
 * successfully written to Firestore — NOT at getDb()/resolve time, which
 * only picks a shard and does not know whether creation will succeed.
 * This is what the registry's placement actually counts as load; a room
 * that was assigned a shard but never actually got created there (rules
 * denial, network drop, user backing out) must not count against it, or
 * a burst of failed attempts permanently — not just for the day —
 * biases placement away from a shard nothing was ever created on. */
function _confirmRoomCreated(roomCode, dbName) {
  _expiredRooms.delete(roomCode);
  _roomHash(roomCode).then(h => _registryCall({ action: 'confirm', codeHash: h, db: dbName }, 4000, undefined, 'low')).catch(() => {});
}
window.confirmRoomCreated = _confirmRoomCreated;

const _reportedDegraded = new Set(); // per-tab de-dupe, avoids hammering the registry
function _reportShardDegraded(dbName) {
  if (_reportedDegraded.has(dbName)) return;
  _reportedDegraded.add(dbName);
  setTimeout(() => _reportedDegraded.delete(dbName), 10 * 60 * 1000); // re-report after 10 min if still broken
  _registryCall({ action: 'report-error', db: dbName }, 4000).catch(() => {});
}

/* ── Quota-error detection ──────────────────────────────────────────────
 * Firestore's client SDK surfaces a hard daily-quota rejection as
 * err.code === 'resource-exhausted' (sometimes 'permission-denied' if App
 * Check/rules reject first, but that's not quota-specific so it's
 * deliberately excluded here). */
function _isQuotaError(err) {
  return !!err && (err.code === 'resource-exhausted' || /RESOURCE_EXHAUSTED/i.test(err.message || ''));
}

/**
 * Called the moment ANY Firestore operation for a room fails with a
 * quota-shaped error — from getDb's own probe below, or from app.js's
 * real read/write call sites via window.reportDbError().
 *
 * NOTE: this used to also trigger a server-side migration of the room's
 * data to a healthy shard (migrate-room.js). That's been removed —
 * migration required a service account per project and turned out to be
 * more moving parts than this app wants to maintain. What's left is pure
 * load-based SHARDING: new rooms are placed across shards by
 * shard-registry.js's own load/degraded-aware picker, so any one shard
 * is less likely to hit its quota in the first place. But once a room IS
 * placed, it stays on that shard for its lifetime — if that shard's
 * quota runs out, the room is stuck until Firestore's own daily reset;
 * nothing here moves it. All this function does now is mark the shard
 * degraded in the registry so it stops being handed NEW rooms — it never
 * reroutes the room that just failed.
 */
function _handleQuotaError(roomCode, dbName, err) {
  if (!_isQuotaError(err)) return;
  _onFail(dbName, err);
  _reportShardDegraded(dbName);
}

/* ── Self-correcting last resort: brute-force probe every active shard ──
 * for a room, bypassing the registry and every cache entirely. This is
 * what actually closes the "member can never join" hole for whoever hits
 * it FIRST — _bindRegistry's durable retry (above) fixes it eventually,
 * but only once the CREATOR's browser comes back online and flushes the
 * pending bind. A joiner hitting a wrong/missing registry binding right
 * now shouldn't have to wait on that; if the room is actually sitting on
 * some other shard, this finds it directly and corrects the registry +
 * local caches on the spot, so this exact join succeeds immediately AND
 * every future resolve for this room code is now right too.
 * Call this only after a resolved shard's room-doc read has already come
 * back "doesn't exist" — it's a deliberately expensive last resort (one
 * authed read per active shard), not something to run on every join. */
async function findRoomAcrossShards(roomCode) {
  await _loadConfig();
  const probe = async cfg => {
    try {
      await Promise.race([
        _ensureShardAuth(cfg),
        new Promise((_, r) => setTimeout(() => r(new Error('shard auth timeout')), 6000)),
      ]);
      const fs = _initDb(cfg);
      const snap = await Promise.race([
        fs.collection('rooms').doc(roomCode).get(),
        new Promise((_, r) => setTimeout(() => r(new Error('probe timeout')), 6000)),
      ]);
      return snap.exists ? cfg.name : null;
    } catch (e) {
      _dbg(roomCode, 'findRoomAcrossShards probe failed on', cfg.name, '—', e?.message || e);
      return null;
    }
  };
  const foundOn = await new Promise(resolve => {
    let pending = _ACTIVE_DBS.length;
    if (!pending) { resolve(null); return; }
    for (const cfg of _ACTIVE_DBS) {
      probe(cfg).then(name => {
        if (name) resolve(name);
        else if (--pending === 0) resolve(null);
      });
    }
  });
  if (!foundOn) {
    _dbg(roomCode, 'findRoomAcrossShards searched every active shard, found nothing — room genuinely does not exist');
    return null;
  }
  _dbg(roomCode, 'findRoomAcrossShards FOUND it on', foundOn, '— correcting registry + local caches');
  _roomDbCache.set(roomCode, foundOn);
  _setPersistedBinding(roomCode, foundOn);
  _bindRegistry(roomCode, foundOn);
  return foundOn;
}
window.findRoomAcrossShards = findRoomAcrossShards;

/* ── Core: resolve the best database for a room code ────────── */
async function getDb(roomCode) {
  /* Load remote config first (no-op if already loaded) */
  await _loadConfig();
  /* Guard: no active databases configured */
  if (!_ACTIVE_DBS.length) {
    throw new Error('No Firebase config loaded. Set FIREBASE_API_KEY and related env vars in Cloudflare Pages dashboard.');
  }

  /* Guard: invalid room code passed in */
  if (!roomCode || typeof roomCode !== 'string' || !roomCode.trim()) {
    throw new Error('getDb: roomCode must be a non-empty string.');
  }

  /* Fast path — already resolved this session and still healthy */
  if (_roomDbCache.has(roomCode)) {
    const name = _roomDbCache.get(roomCode);
    const inst = _instances.get(name);
    if (inst && _healthy(name)) { _dbg(roomCode, '→ in-memory cache hit:', name); return inst; }
    _dbg(roomCode, 'in-memory cache entry', name, 'is stale/unhealthy — re-resolving');
    _roomDbCache.delete(roomCode);  // stale — re-probe
  }

  /* Speculative shard sign-in — fired in PARALLEL with the registry lookup
   * below, not after it. Without this, every cold getDb() call is three
   * FULL network round trips back to back: registry lookup, THEN (once the
   * caller has a dbName) anonymous sign-in, THEN the room-doc read. But the
   * registry's answer for any room this device has dealt with before is
   * overwhelmingly likely to just confirm the existing persisted binding —
   * rooms are placed on a shard once and effectively never move — so there
   * is no real reason sign-in has to wait for the registry round trip to
   * finish before it can start. This guesses the shard the exact same way
   * warmJoin() does (persisted binding for THIS room first, since that's
   * more specific than "whichever shard this device used last") and starts
   * _ensureShardAuth on it immediately; ensureShardAuth() below is what
   * lets app.js's own ensureAuth() pick up that same in-flight/completed
   * sign-in instead of starting a second, redundant one. If the registry
   * ends up naming a DIFFERENT shard (an actual migration, or a room this
   * device has never resolved before), this guess simply goes unused —
   * never consulted, never awaited — so a wrong guess costs one harmless
   * extra sign-in call, not any added latency. */
  try {
    const _guess = _getPersistedBinding(roomCode)?.db
      || (() => { try { return localStorage.getItem(_LAST_SHARD_KEY); } catch { return null; } })();
    const _guessCfg = _guess && _ACTIVE_DBS.find(d => d.name === _guess && _healthy(d.name));
    if (_guessCfg) { _initDb(_guessCfg); _ensureShardAuth(_guessCfg).catch(() => {}); }
  } catch {}

  /* Authoritative source of truth: the server-side shard registry. This is
   * what lets adding shard N+1 in the Cloudflare dashboard start taking
   * NEW rooms immediately (load-aware placement lives server-side), and
   * what lets every member's browser — not just whoever triggered it —
   * learn about a migration. Falls through to localStorage/hash below if
   * the registry is unreachable (KV outage, offline, etc.) rather than
   * blocking room access on it. */
  try {
    const { db: regName } = await _resolveViaRegistry(roomCode);
    _dbg(roomCode, 'registry resolved →', regName, '| active:', _ACTIVE_DBS.some(d => d.name === regName), '| healthy:', _healthy(regName));
    if (regName && _ACTIVE_DBS.some(d => d.name === regName) && _healthy(regName)) {
      const cfg = _ACTIVE_DBS.find(d => d.name === regName);
      const fs = _initDb(cfg);
      _roomDbCache.set(roomCode, cfg.name);
      _setPersistedBinding(roomCode, cfg.name);
      _dbg(roomCode, '→ using registry pick:', cfg.name);
      return fs;
    }
  } catch (regErr) { _dbg(roomCode, 'registry unreachable, falling through:', regErr?.message || regErr); }

  /* Persisted binding from a previous session takes priority over any
   * fresh hash computation — see _getPersistedBinding's comment for why.
   * Only used if that database is still in the active pool (it could in
   * principle have been retired) and currently healthy. */
  const persisted = _getPersistedBinding(roomCode);
  _dbg(roomCode, 'persisted binding:', persisted?.db || '(none)');
  if (persisted && _ACTIVE_DBS.some(d => d.name === persisted.db)) {
    const cfg = _ACTIVE_DBS.find(d => d.name === persisted.db);
    if (_healthy(cfg.name)) {
      try {
        const fs = _initDb(cfg);
        _roomDbCache.set(roomCode, cfg.name);
        _dbg(roomCode, '→ using persisted binding:', cfg.name);
        return fs;
      } catch (e) { _dbg(roomCode, 'persisted binding init failed, falling through:', e?.message || e); }
    } else {
      _dbg(roomCode, 'persisted binding', cfg.name, 'is unhealthy — skipping it');
    }
  }

  /* Single DB shortcut — no probing needed */
  if (_ACTIVE_DBS.length === 1) {
    const { name, config } = _ACTIVE_DBS[0];
    const fs = _initDb({ name, config });
    _roomDbCache.set(roomCode, name);
    _setPersistedBinding(roomCode, name);
    _bindRegistry(roomCode, name);
    _dbg(roomCode, '→ single-shard shortcut:', name);
    return fs;
  }

  /* Multi-DB: probe each candidate in fallback order */
  const order = _fallbackOrder(roomCode);
  const candidates = [
    ...order.filter(i => _healthy(_ACTIVE_DBS[i].name)),
    ...order.filter(i => !_healthy(_ACTIVE_DBS[i].name))
      .sort((a, b) => _health.get(_ACTIVE_DBS[a].name).cooldownUntil
                    - _health.get(_ACTIVE_DBS[b].name).cooldownUntil),
  ];
  _dbg(roomCode, 'registry+persisted both missed — probing candidates in order:', candidates.map(i => _ACTIVE_DBS[i].name));

  for (const idx of candidates) {
    const cfg = _ACTIVE_DBS[idx];
    const fs  = _initDb(cfg);
    try {
      // Must be signed in to THIS shard before the read below — see
      // _ensureShardAuth's comment. Separate timeout from the read itself
      // so a slow sign-in doesn't eat the read's whole budget.
      await Promise.race([
        _ensureShardAuth(cfg),
        new Promise((_, r) => setTimeout(() => r(new Error('shard auth timeout')), 8000)),
      ]);
      const _probeSnap = await Promise.race([
        fs.collection('rooms').doc(roomCode).get(),
        new Promise((_, r) => setTimeout(() => r(new Error('probe timeout')), 8000)),
      ]);
      _probeSnaps.clear();
      _probeSnaps.set(roomCode, { snap: _probeSnap, at: Date.now() });
      _onSuccess(cfg.name);
      _roomDbCache.set(roomCode, cfg.name);
      _setPersistedBinding(roomCode, cfg.name);
      _bindRegistry(roomCode, cfg.name);
      _dbg(roomCode, '→ probe succeeded on:', cfg.name);
      return fs;
    } catch (err) {
      _onFail(cfg.name, err);
      _dbg(roomCode, 'probe failed on', cfg.name, '— code:', err?.code || '(none)', 'message:', err?.message || err);
      if (_isQuotaError(err)) _handleQuotaError(roomCode, cfg.name, err);
    }
  }

  /* All failed — return primary as last resort to avoid blocking UI */
  const fallback = _ACTIVE_DBS[_hashRoom(roomCode) % _ACTIVE_DBS.length];
  _dbg(roomCode, 'ALL candidates failed — falling back to hash pick:', fallback.name);
  try {
    const fs = _instances.get(fallback.name) ?? _initDb(fallback);
    // CRITICAL: every OTHER branch above records its pick in _roomDbCache
    // before returning — this one didn't, which is a real, confirmed bug.
    // window.getCurrentDbName(roomCode) reads _roomDbCache; every caller
    // that resolves a dbName for auth (checkApprovalAndBoot, handleCreate,
    // handleEnter, joinFromInvite) falls back to the literal string
    // 'miut-db0' when it returns null. If this room's real fallback pick
    // is a DIFFERENT shard, every one of those callers then signs in
    // against the WRONG Firebase project — producing a uid that can never
    // match the one saved for this room. checkApprovalAndBoot's uid
    // mismatch check (added to detect genuine identity loss) then reads
    // that as "session expired" and wipes a perfectly good session. This
    // path is reached whenever the registry AND every shard's own probe
    // fail/time out together — realistic on a flaky mobile connection,
    // not a rare edge case — so leaving it unrecorded silently broke
    // exactly the rooms least likely to have a clean network path.
    _roomDbCache.set(roomCode, fallback.name);
    _setPersistedBinding(roomCode, fallback.name);
    // This branch is only reached when the registry AND every shard probe
    // failed together — but this browser still ends up with a working
    // shard pick via the hash fallback. Every OTHER branch above tells
    // the registry its pick via _bindRegistry(); this one didn't, which
    // left the registry with no record of this room at all. The next
    // person to join (once the network recovers) resolves against an
    // empty registry, gets load-balanced onto a DIFFERENT shard by
    // _resolveViaRegistry's own placement logic, and gets "room not
    // found" forever — the room's creator keeps working because their
    // own session already has this pick cached locally and never needs
    // to ask the registry again. _bindRegistry retries internally, so
    // this still lands once connectivity returns, even though the
    // fallback above already returned a working Firestore instance.
    _bindRegistry(roomCode, fallback.name);
    return fs;
  }
  catch (err) {
    throw new Error('All databases unavailable. Check your network and Firebase credentials. Last error: ' + err.message);
  }
}

/* ── Status helper for debugging ─────────────────────────────── */
function getDbStatus() {
  return _ACTIVE_DBS.map(({ name }) => {
    const h = _health.get(name);
    return {
      name,
      healthy: _healthy(name),
      fails:   h.fails,
      cooldownRemaining: Math.max(0, Math.ceil((h.cooldownUntil - Date.now()) / 1000)),
      lastError: h.lastErr,
    };
  });
}

/* ── Manual health reset (call from console after outage) ─────── */
function resetDbHealth(name) {
  const targets = name ? [name] : _ACTIVE_DBS.map(d => d.name);
  targets.forEach(n => {
    if (_health.has(n)) _health.set(n, { fails: 0, cooldownUntil: 0, lastErr: null });
  });
  _roomDbCache.clear();
}

/* ── Firebase-ready guard ─────────────────────────────────────────
 * The compat SDK scripts are loaded with defer, guaranteeing they run
 * before db-manager.js and app.js (defer preserves source order).
 * This guard catches the edge case where an external CDN script fails
 * to load (network error, ad-blocker, etc.) and surfaces a clear error
 * instead of a cryptic "firebase is not defined" cascade.
 * window._dbFirebaseReady resolves to true when all instances are warm,
 * or rejects with a descriptive error if Firebase is unavailable.
 * ──────────────────────────────────────────────────────────────── */
// ── _dbFirebaseReady ────────────────────────────────────────────
// CRITICAL FIX: Must await _loadConfig() BEFORE initialising Firebase apps.
// Previous bug: resolved immediately with empty _ACTIVE_DBS → ensureAuth()
// then called firebase.app('miut-db0') before it was ever created → crash.
window._dbFirebaseReady = new Promise((resolve, reject) => {
  async function tryInit() {
    // 1. Firebase SDK must be available
    if (typeof firebase === 'undefined') {
      reject(new Error(
        'Firebase SDK not loaded. Check your connection or disable ad-blockers.'
      ));
      return;
    }

    // 2. Fetch config from Cloudflare (/api/config) — populates _ACTIVE_DBS
    try {
      await _loadConfig();
    } catch (configErr) {
      // _loadConfig() swallows its own errors internally; this is extra safety
      _sysConsole?.warn?.('[MiutDB] _loadConfig threw:', configErr);
    }

    // 3. Validate we have at least one active database
    if (!_ACTIVE_DBS.length) {
      reject(new Error(
        'No Firebase database configured. ' +
        'Add FIREBASE_API_KEY, FIREBASE_AUTH_DOMAIN, FIREBASE_PROJECT_ID, ' +
        'FIREBASE_MESSAGING_SENDER and FIREBASE_APP_ID in Cloudflare Pages ' +
        'Settings → Environment Variables, then redeploy.'
      ));
      return;
    }

    // 4. Initialise all active Firebase app instances
    let initErr = null;
    _ACTIVE_DBS.forEach(cfg => {
      try { _initDb(cfg); }
      catch (e) { initErr = e; _sysConsole?.warn?.('[MiutDB] initDb failed for', cfg.name, e.message); }
    });

    // Only reject if the primary db (index 0) failed — others are optional shards
    if (initErr && _ACTIVE_DBS.length === 1) {
      reject(initErr);
      return;
    }

    resolve(true);
  }

  // DOMContentLoaded ensures deferred scripts have run
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => tryInit().catch(reject), { once: true });
  } else {
    tryInit().catch(reject);
  }
});

/* ── Explicit window exports ─────────────────────────────────────
 * Assigned explicitly so getDb / getDbStatus / resetDbHealth are
 * accessible globally regardless of build tool output format.
 * Without this, esbuild --platform=browser can scope them to the
 * file, making them invisible to app.js.
 * ────────────────────────────────────────────────────────────── */
async function getDbForCreate(roomCode, replace) {
  await _loadConfig();
  try {
    const data = await _registryCall({ action: 'resolve', codeHash: await _roomHash(roomCode), replace: replace === true }, 4000);
    const cfg = _ACTIVE_DBS.find(x => x.name === data?.db);
    if (cfg && _healthy(cfg.name)) {
      const fs = _initDb(cfg);
      _roomDbCache.set(roomCode, cfg.name);
      _setPersistedBinding(roomCode, cfg.name);
      _expiredRooms.delete(roomCode);
      return { db: fs, name: cfg.name, isNew: data.isNew === true, viaRegistry: true };
    }
  } catch (e) {
    _dbg(roomCode, 'getDbForCreate: registry resolve failed, falling back to local placement —', e?.message || e);
  }
  const fs = await getDb(roomCode);
  return { db: fs, name: _roomDbCache.get(roomCode), isNew: false, viaRegistry: false };
}

window.getDb         = getDb;
window.getDbForCreate = getDbForCreate;

/* -- Join prefetch -------------------------------------------------------
 * Goal: when the person presses Join the shard is already known, their sign-in on it is done, and the room document is
 * already in hand -- without ever searching by a partial code.
 *
 *   warmJoin()          code-independent: load config + sign in anonymously on ONE shard (the one this device used
 *                       last). Nothing about any room is sent anywhere. One-time per device; Firebase persists it.
 *   prefetchRoom(code)  called by the UI once typing has paused. Looks up that EXACT string (never a prefix -- a prefix
 *                       oracle would let anyone find a code one character at a time), read-only, then signs in on that
 *                       shard and reads the room doc. Nothing is shown to the user and nothing is written anywhere:
 *                       results live in their own small cache, NOT in _roomDbCache / the persisted binding / the
 *                       registry (a typo must never be able to poison those).
 *
 * Safeguards: only valid codes of 6+ chars; one lookup in flight (single-flight, same string = no duplicate); a newer
 * string aborts the stale request; at most 6 lookups/minute; not in background tabs or with Save-Data; never sends the
 * plaintext code (hash-only, no legacy fallback); a prefetch is only a hint -- handleEnter still verifies the room doc,
 * blocked list and expiry itself, and every write is still enforced by the Firestore rules. */
const _PF_TTL_MS = 60000, _PF_NEG_MS = 10000, _PF_SNAP_TTL_MS = 12000, _PF_MAX_PER_MIN = 6;
const _PF_CODE_RE = /^[a-zA-Z0-9 _\-@#!?+*=.]{6,64}$/;
const _pf = new Map();        // code -> { at, found, db, expired }
const _pfSnaps = new Map();   // code -> { snap, at }
const _pfStarts = [];         // start times of speculative lookups (budget)
let _pfInflight = null;       // { code, ctrl }

function _pfPositive(code) {
  const e = _pf.get(code);
  return e && e.found && Date.now() - e.at < _PF_TTL_MS ? { db: e.db, found: true, expired: e.expired } : null;
}
function _pfPrune(map, max) { while (map.size > max) map.delete(map.keys().next().value); }
function _pfCancel() { if (_pfInflight) { try { _pfInflight.ctrl.abort(); } catch {} _pfInflight = null; } }

window.cancelPrefetch = _pfCancel;

window.warmJoin = function () {
  if ((typeof document !== 'undefined' && document.hidden) || navigator.connection?.saveData) return;
  _loadConfig().then(() => {
    // ONE shard, not all of them. Each extra shard costs a Firebase app init + IndexedDB persistence + an anonymous
    // sign-in round trip, which is real CPU, memory and bandwidth on a low-end phone, and most joins touch only one
    // shard. So warm the shard this device used last (else the first healthy one); if the room turns out to live
    // elsewhere, prefetchRoom() signs in on exactly that shard once the lookup names it. Deferred to idle time so it
    // can never compete with typing or the first paint.
    let last = null; try { last = localStorage.getItem(_LAST_SHARD_KEY); } catch {}
    const cfg = _ACTIVE_DBS.find(d => d.name === last && _healthy(d.name)) || _ACTIVE_DBS.find(d => _healthy(d.name));
    if (!cfg) return;
    const run = () => { try { _initDb(cfg); _ensureShardAuth(cfg).catch(() => {}); } catch { /* best effort */ } };
    if (typeof requestIdleCallback === 'function') requestIdleCallback(run, { timeout: 1500 }); else setTimeout(run, 300);
  }).catch(() => {});
};

window.prefetchRoom = async function (rawCode) {
  const code = typeof rawCode === 'string' ? rawCode.trim() : '';
  if (!_PF_CODE_RE.test(code) || code === '.' || code === '..') { _pfCancel(); return; }
  if ((typeof document !== 'undefined' && document.hidden) || navigator.connection?.saveData) return;
  const known = _pf.get(code);
  if (known && Date.now() - known.at < (known.found ? _PF_TTL_MS : _PF_NEG_MS)) return;   // already asked recently
  if (_pfInflight && _pfInflight.code === code) return;                                     // single-flight
  _pfCancel();                                                                              // typed on: drop the stale lookup
  const now = Date.now();
  while (_pfStarts.length && now - _pfStarts[0] > 60000) _pfStarts.shift();
  if (_pfStarts.length >= _PF_MAX_PER_MIN) return;
  _pfStarts.push(now);

  const ctrl = new AbortController();
  _pfInflight = { code, ctrl };
  try {
    await _loadConfig();
    if (!_ACTIVE_DBS.length || ctrl.signal.aborted) return;
    const data = await _registryLookup(code, { signal: ctrl.signal, noLegacy: true });
    if (ctrl.signal.aborted) return;
    if (!data?.found || !_ACTIVE_DBS.some(d => d.name === data.db)) { _pf.set(code, { at: Date.now(), found: false }); _pfPrune(_pf, 50); return; }
    _pf.set(code, { at: Date.now(), found: true, db: data.db, expired: !!data.expired });
    _pfPrune(_pf, 50);
    const cfg = _ACTIVE_DBS.find(d => d.name === data.db);
    if (!_healthy(cfg.name)) return;
    const fs = _initDb(cfg);
    await _ensureShardAuth(cfg);
    if (ctrl.signal.aborted) return;
    const snap = await fs.collection('rooms').doc(code).get();
    if (ctrl.signal.aborted) return;
    if (snap.exists) { _pfSnaps.set(code, { snap, at: Date.now() }); _pfPrune(_pfSnaps, 5); }
  } catch (e) {
    _dbg('prefetch', 'failed (harmless, the normal join path still works):', e?.message || e);
  } finally {
    if (_pfInflight && _pfInflight.ctrl === ctrl) _pfInflight = null;
  }
};

// One-shot, short-lived, and only a server-fresh snapshot (never one served from the offline cache).
window.takePrefetchSnap = function (code) {
  const e = _pfSnaps.get(code);
  _pfSnaps.delete(code);
  return e && Date.now() - e.at < _PF_SNAP_TTL_MS && !e.snap.metadata?.fromCache ? e.snap : null;
};
window.getDbStatus   = getDbStatus;
window.resetDbHealth = resetDbHealth;
/**
 * Call this from any Firestore write/read catch handler in app.js when an
 * operation fails, e.g.:
 *   .catch(err => window.reportDbError(state.roomCode, <shard name>, err))
 * If `err` is quota-shaped, this marks the shard degraded in the registry
 * so it stops being handed NEW rooms — it does NOT move the room that
 * just failed (no migration in this build; see _handleQuotaError's
 * comment). Non-quota errors are a no-op. Always returns undefined —
 * callers should not expect a rerouted Firestore instance back.
 */
window.reportDbError = function (roomCode, dbName, err) {
  _handleQuotaError(roomCode, dbName, err);
};
/** Which shard is roomCode currently resolved to, for error-reporting call sites. */
window.getCurrentDbName = function (roomCode) {
  return _roomDbCache.get(roomCode) || null;
};
/**
 * Single shared entry point for "is this shard signed in yet", by dbName
 * string (app.js doesn't have access to this file's _ACTIVE_DBS config
 * objects, so it can't call _ensureShardAuth(cfg) directly). Before this
 * existed, app.js's own ensureAuth() ran a completely separate
 * onAuthStateChanged/signInAnonymously sequence with its own promise cache
 * — any sign-in already started here (warmJoin, prefetchRoom, getDb's own
 * speculative guess above) was invisible to it, so a sign-in kicked off
 * speculatively while still in flight could race a second, redundant
 * signInAnonymously() call from app.js landing on the SAME shard a moment
 * later. Routing ensureAuth() through this one cache instead removes that
 * race entirely and is what makes the speculative warm-ups above actually
 * save a round trip instead of just adding a wasted one alongside the real
 * one app.js was going to make anyway.
 */
window.ensureShardAuth = function (dbName) {
  const cfg = _ACTIVE_DBS.find(d => d.name === dbName);
  if (!cfg) return Promise.reject(new Error(`ensureShardAuth: unknown or inactive shard "${dbName}"`));
  return _ensureShardAuth(cfg);
};
/**
 * True if `err` is Firestore's daily-quota-exhaustion error specifically
 * (not a permissions error, not a network error). Use this to show the
 * user an accurate "this room is temporarily overloaded" message instead
 * of a generic/raw error string — see app.js's use of this alongside
 * reportDbError.
 */
window.isQuotaError = function (err) {
  return _isQuotaError(err);
};

window._dbFirebaseReady.catch(err => {
  // Surface a visible banner so developers immediately see the issue
  const banner = document.createElement('div');
  banner.setAttribute('style',
    'position:fixed;top:0;left:0;right:0;z-index:99999;padding:12px 16px;' +
    'background:#7f1d1d;color:#fecaca;font:13px/1.5 monospace;text-align:center'
  );
  banner.textContent = '⚠ Firebase failed to load — check browser extensions or network. ' + err.message;
  document.body?.appendChild(banner);
});
