/**
 * MIUT — /functions/api/presence-offline.js
 * ═══════════════════════════════════════════════════════════════════════════════
 * Why this exists: a member's own browser is the only thing that can tell the
 * app "I'm leaving", and it has to do that from beforeunload/pagehide — the
 * exact moment the page is being torn down. The normal, rules-checked
 * Firestore write the client already attempts there (see app.js's
 * `beforeunload` handler) is routinely killed mid-flight by the browser
 * before it reaches the network, because:
 *   - it's a full SDK write (gRPC/long-poll), not built for "fire during
 *     unload and don't wait for a response", and
 *   - it needs an Authorization header (the member's own Firebase ID token,
 *     required by the security rules), which `navigator.sendBeacon` —  the
 *     one browser API actually designed to survive page teardown — cannot
 *     attach (sendBeacon has no custom-headers support at all).
 * So the client falls back to that unreliable write AND fires a sendBeacon
 * to this endpoint, which performs the same `{online:false, lastSeen}`
 * update server-side with a service account instead of the member's own
 * rules-checked identity — the one combination that is both beacon-safe
 * (plain POST, no auth header needed) and actually likely to land.
 *
 * This does NOT replace the room's normal presence-staleness fallback
 * (CONFIG.PRESENCE_STALE_MS in app.js) — that stays as the hard guarantee
 * for the cases this beacon itself fails to deliver (offline at the moment
 * of close, the browser killing the process instantly with no unload event
 * at all on some mobile OSes, etc.). This just makes the COMMON case (a
 * normal tab/window close with a live connection) near-instant instead of
 * waiting out that multi-minute staleness window.
 *
 * Honest limitation: this is a liveness nicety, not an authenticated write.
 * Anyone who already knows a room's {code, a member's uid, dbName} — all of
 * which a member of that room can see anyway — can call this to flip that
 * member to "offline" early. Worst case is exactly what it sounds like:
 * someone's status flickers to Offline a little before it should, self-
 * correcting at their very next heartbeat (≤ CONFIG.HEARTBEAT_MS later).
 * No read, no data exposure, no write to anything but `online`/`lastSeen`
 * on one already-known member doc. Rate-limited (functions/_middleware.js)
 * the same as every other public endpoint here.
 *
 * Endpoint: POST /api/presence-offline   Body: { code, uid, dbName }
 * Returns:  { ok: true } always (same "never let this affect the app"
 *           philosophy as analytics.js) — including when nothing was
 *           configured, the room/member doesn't exist, or the write failed.
 *           Beacons have no reader anyway (sendBeacon discards the
 *           response), so there would be no one to show an error to.
 * ═══════════════════════════════════════════════════════════════════════════════
 */

import { discoverAdminShards, getAccessTokenCached, Budget, BudgetExceeded } from '../_lib/firebase-admin.js';
import { ledgerAdd } from '../_lib/usage-ledger.js';

const CODE_RE = /^[a-zA-Z0-9 _\-@#!?+*=.]{6,64}$/;
const UID_RE  = /^[A-Za-z0-9_-]{6,128}$/;
const DB_RE   = /^[a-z0-9-]{1,40}$/;

const ok = () => new Response(JSON.stringify({ ok: true }), {
  status: 200,
  headers: { 'Content-Type': 'application/json;charset=UTF-8', 'Cache-Control': 'no-store' },
});

export async function onRequestPost({ request, env }) {
  // Never let a malformed beacon surface an error — there is nothing on the
  // other end of sendBeacon to show it to, and this must never be able to
  // affect the page that's already mid-teardown.
  try {
    let body;
    try { body = await request.json(); } catch { return ok(); }
    const code   = String(body?.code   || '').trim();
    const uid    = String(body?.uid    || '').trim();
    const dbName = String(body?.dbName || '').trim();
    if (!CODE_RE.test(code) || !UID_RE.test(uid) || !DB_RE.test(dbName)) return ok();

    const shard = discoverAdminShards(env || {}).find(s => s.name === dbName);
    if (!shard) return ok(); // no service account configured for that shard — nothing this endpoint can do

    const budget = new Budget(4); // this endpoint does exactly one write; a tiny budget is plenty and caps worst-case cost
    let token;
    try { budget.take(); token = await getAccessTokenCached(shard.sa, fetch); }
    catch (e) { return ok(); } // BudgetExceeded or a token-fetch failure — fail silent, as documented above

    const root = `projects/${shard.projectId}/databases/(default)/documents`;
    const path = `rooms/${encodeURIComponent(code)}/members/${encodeURIComponent(uid)}`;
    try {
      budget.take();
      const res = await fetch(
        `https://firestore.googleapis.com/v1/${root}/${path}?updateMask.fieldPaths=online&updateMask.fieldPaths=lastSeen`,
        {
          method: 'PATCH',
          headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
          body: JSON.stringify({
            fields: {
              online:   { booleanValue: false },
              lastSeen: { timestampValue: new Date().toISOString() },
            },
          }),
        }
      );
      // 404 just means the member doc (or room) is already gone — not an error worth counting against the ledger.
      if (res.ok) ledgerAdd(shard.name, 'presence', 0, 1, 0); // one write
    } catch (e) {
      if (!(e instanceof BudgetExceeded)) { /* network hiccup — the staleness fallback still covers this member */ }
    }
  } catch { /* see top-level comment: this endpoint must never throw outward */ }
  return ok();
}

// GET/other methods: not supported, but still answer 200 rather than 405 —
// sendBeacon always uses POST so this only matters for a stray manual hit,
// and a 405 here would be the one place in this file that isn't silent.
export async function onRequest({ request, env }) {
  if (request.method === 'POST') return onRequestPost({ request, env });
  return ok();
}
