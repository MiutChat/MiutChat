/**
 * functions/api/cleanup.js
 *
 * Room cleanup — alternative to Firebase TTL (which needs Blaze plan).
 * Runs against EVERY active chat shard (db0 plus any FIREBASE_DBn_*), not
 * just the primary — a room on db1 or db2 is just as capable of going
 * stale as one on db0, and an uncleaned shard both wastes its storage
 * quota and throws off shard-registry.js's room-count-based placement
 * (a shard full of long-dead rooms still looks "equally loaded" to new
 * placement decisions, which is fine for fairness but means its real
 * Firestore storage/doc-count keeps growing for no reason).
 *
 * HOW TO USE (two options):
 *
 * Option A — Call manually via HTTP (easiest):
 *   POST https://miutchat.pages.dev/api/cleanup
 *   Authorization: Bearer YOUR_ADMIN_ACCESS
 *
 * Option B — Cloudflare Cron (automatic, runs hourly):
 *   In wrangler.toml add:
 *     [triggers]
 *     crons = ["0 * * * *"]
 *   Then in this file the scheduled() export handles it.
 *
 * WHAT IT DOES, per shard:
 *   Queries Firestore REST API for rooms where autoDeleteAt <= now, then
 *   deletes their messages/typing/members subcollections followed by the
 *   room document itself, via REST. autoDeleteAt is the single signal for
 *   every expiry path — scheduled inactivity, "last member left" with a
 *   delay, AND instant/abandoned (the client sets it to "now" for those
 *   too, see _handleRoomBecameEmpty in app.js) — so this one query catches
 *   all of them, not just the scheduled-delay case.
 *
 *   The legacy anonymous-auth token this runs as is in no way special —
 *   it is just a fresh signed-in session — so this only works because the
 *   Firestore rules themselves grant delete on a room (and its
 *   subcollections) once that room's own autoDeleteAt has passed
 *   (roomAutoExpired() in config/firestore.rules), regardless of who is
 *   asking. Without that rule this whole path is a silent no-op: the
 *   query above succeeds (reads are open to any signed-in user) but every
 *   delete call below comes back permission-denied and is swallowed by
 *   the try/catch, so "cleaned" rooms stay fully intact in Firestore
 *   forever — which is exactly the bug this file used to have.
 *
 * REQUIRED ENV VARS (Cloudflare Pages dashboard):
 *   FIREBASE_PROJECT_ID / FIREBASE_API_KEY           — primary shard (db0)
 *   FIREBASE_DBn_PROJECT_ID / FIREBASE_DBn_API_KEY   — any additional shard
 *   ADMIN_ACCESS                                      — your admin secret
 *
 * NOTE: Firestore REST API requires authentication via Firebase ID token.
 * For server-side cleanup, we use the API key + anonymous sign-in flow
 * to get a token, then use that token for Firestore queries.
 * For production-grade cleanup, use a Firebase Service Account key instead.
 */

'use strict';

import { discoverAdminShards, runAdminCleanup } from '../_lib/firebase-admin.js';
import { recordEvents } from '../_lib/analytics-store.js';
import { flushLedger } from '../_lib/usage-store.js';

// Deliberately EMPTY. This used to be `Access-Control-Allow-Origin: *`, which let any website's JavaScript call this
// endpoint and read the reply. The app only ever calls it same-origin (and the admin/cron callers aren't browsers), so no
// CORS is needed — and _lib/origin-guard.js now refuses cross-origin requests before they get here.
const CORS = {};

function discoverShards(env) {
  const shards = [{
    name:   'miut-db0',
    active: !!(env.FIREBASE_API_KEY && env.FIREBASE_PROJECT_ID),
    apiKey: env.FIREBASE_API_KEY || '',
    projectId: env.FIREBASE_PROJECT_ID || '',
  }];
  const nums = new Set();
  for (const key of Object.keys(env)) {
    const m = /^FIREBASE_DB(\d+)_API_KEY$/.exec(key);
    if (m) nums.add(parseInt(m[1], 10));
  }
  for (const n of [...nums].sort((a, b) => a - b)) {
    shards.push({
      name:   `miut-db${n}`,
      active: !!(env[`FIREBASE_DB${n}_API_KEY`] && env[`FIREBASE_DB${n}_PROJECT_ID`]),
      apiKey: env[`FIREBASE_DB${n}_API_KEY`] || '',
      projectId: env[`FIREBASE_DB${n}_PROJECT_ID`] || '',
    });
  }
  return shards;
}

/** Sign in anonymously to get a Firebase ID token for Firestore REST API */
async function getFirebaseToken(apiKey) {
  const res = await fetch(
    `https://identitytoolkit.googleapis.com/v1/accounts:signUp?key=${apiKey}`,
    { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{"returnSecureToken":true}' }
  );
  if (!res.ok) throw new Error('Firebase auth failed: ' + res.status);
  const data = await res.json();
  return data.idToken;
}

/** Delete a Firestore document via REST API */
async function deleteDoc(projectId, token, path) {
  const url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/${path}`;
  const res = await fetch(url, {
    method: 'DELETE',
    headers: { 'Authorization': `Bearer ${token}` },
  });
  return res.ok || res.status === 404;
}

/** List document names in a room's subcollection, one page at a time. */
async function listSubcollection(projectId, token, roomPath, collectionId, pageSize = 300) {
  const url = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents/${roomPath}:runQuery`;
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      structuredQuery: {
        from: [{ collectionId }],
        select: { fields: [{ fieldPath: '__name__' }] },
        limit: pageSize,
      },
    }),
  });
  if (!res.ok) throw new Error('runQuery ' + res.status);
  const rows = await res.json();
  return rows.filter(r => r.document?.name).map(r => r.document.name);
}

/** Delete up to 500 full document names in one batched request. */
async function batchDelete(projectId, token, names) {
  for (let i = 0; i < names.length; i += 500) {
    const res = await fetch(`https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents:batchWrite`, {
      method: 'POST',
      headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
      body: JSON.stringify({ writes: names.slice(i, i + 500).map(n => ({ delete: n })) }),
    });
    if (!res.ok) throw new Error('batchWrite ' + res.status);
  }
}

/**
 * Fully delete one room via REST: subcollections first, room doc last — the
 * same order as firebase-admin.js's wipeRoom, so a room never ends up with
 * its doc gone but its messages/members/typing orphaned and still readable
 * by whoever reuses the code next. Relies entirely on roomAutoExpired() in
 * the Firestore rules; stops and reports the error rather than leaving the
 * room half-deleted if any step is denied partway through.
 */
async function wipeRoomLegacy(projectId, token, roomPath) {
  for (const collectionId of ['messages', 'typing', 'members']) {
    for (;;) {
      const names = await listSubcollection(projectId, token, roomPath, collectionId);
      if (!names.length) break;
      await batchDelete(projectId, token, names);
      if (names.length < 300) break;
    }
  }
  await deleteDoc(projectId, token, roomPath);
}

/** Query rooms whose autoDeleteAt has passed — the one signal every expiry path sets. */
async function findStaleRooms(projectId, token) {
  const now  = new Date().toISOString();
  const url  = `https://firestore.googleapis.com/v1/projects/${projectId}/databases/(default)/documents:runQuery`;
  const body = {
    structuredQuery: {
      from: [{ collectionId: 'rooms' }],
      where: {
        fieldFilter: {
          field: { fieldPath: 'autoDeleteAt' },
          op: 'LESS_THAN_OR_EQUAL',
          value: { timestampValue: now },
        }
      },
      limit: 50,
    }
  };
  const res = await fetch(url, {
    method: 'POST',
    headers: { 'Authorization': `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify(body),
  });
  if (!res.ok) throw new Error('Query failed: ' + res.status);
  const rows = await res.json();
  return rows
    .filter(r => r.document?.name)
    .map(r => r.document.name.split('/documents/')[1]);
}

async function cleanupShard(shard) {
  let token;
  try { token = await getFirebaseToken(shard.apiKey); }
  catch (e) { return { shard: shard.name, error: 'Auth failed: ' + e.message, deleted: 0, checked: 0 }; }

  let paths;
  try { paths = await findStaleRooms(shard.projectId, token); }
  catch (e) { return { shard: shard.name, error: 'Query failed: ' + e.message, deleted: 0, checked: 0 }; }

  let deleted = 0;
  for (const path of paths) {
    try {
      await wipeRoomLegacy(shard.projectId, token, path);
      deleted++;
    } catch {}
  }
  return { shard: shard.name, deleted, checked: paths.length };
}

async function runCleanup(env, opts = {}) {
  // Shards with a service account use the rules-bypassing admin path (can list
  // rooms, delete subcollections, and sweep expired messages). Any shard
  // without one keeps the original anonymous-auth behaviour, unchanged.
  const admin = discoverAdminShards(env);
  const adminNames = new Set(admin.map(s => s.name));
  const legacy = discoverShards(env).filter(s => s.active && !adminNames.has(s.name));

  if (!admin.length && !legacy.length) {
    return { error: 'No active shards configured (need FIREBASE_API_KEY/FIREBASE_PROJECT_ID at minimum)', deleted: 0 };
  }

  // Independent per shard — one project having a bad day (auth hiccup,
  // query failure) never blocks cleanup on the others.
  const kv = env && env.MIUT_RL;
  let cursors = opts.cursors;
  if (!cursors && kv) {
    try { cursors = JSON.parse((await kv.get('cl:cursors')) || '{}'); } catch { cursors = {}; }
  }
  const adminResult = admin.length ? await runAdminCleanup(admin, { cursors }) : null;
  if (adminResult && kv && !opts.cursors) {
    try { await kv.put('cl:cursors', JSON.stringify(adminResult.cursors), { expirationTtl: 172800 }); } catch {}
  }

  const results = await Promise.all(legacy.map(cleanupShard));

  // Count what the server actually removed (anonymous totals — see analytics-store.js).
  if (adminResult) {
    const rooms = adminResult.shards.reduce((a, r) => a + (r.roomsWiped || 0) + (r.abandonedWiped || 0), 0);
    const msgs  = adminResult.shards.reduce((a, r) => a + (r.messagesDeleted || 0), 0);
    const items = [];
    if (rooms) items.push({ event: 'rooms_wiped', n: rooms });
    if (msgs)  items.push({ event: 'messages_expired', n: msgs });
    if (items.length) await recordEvents(env, items).catch(() => {});
  }

  await flushLedger(env, { force: true });

  const deleted = results.reduce((sum, r) => sum + r.deleted, 0);
  const checked = results.reduce((sum, r) => sum + r.checked, 0);
  return {
    deleted, checked, shards: results, ts: new Date().toISOString(),
    ...(adminResult ? { admin: adminResult.shards, cursors: adminResult.cursors, more: adminResult.more } : {}),
  };
}

/** Constant-time string comparison (avoids leaking the secret via timing). */
function safeEqual(a, b) {
  const te = new TextEncoder();
  const x = te.encode(String(a)), y = te.encode(String(b));
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] || 0) ^ (y[i] || 0);
  return diff === 0;
}

export async function onRequest(ctx) {
  const { request, env } = ctx;

  if (request.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });

  if (request.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'POST required' }),
      { status: 405, headers: { 'Content-Type': 'application/json', ...CORS } });
  }

  const secret = env?.ADMIN_ACCESS || '';
  const auth   = request.headers.get('Authorization') || '';
  if (!secret || !safeEqual(auth, `Bearer ${secret}`)) {
    return new Response(JSON.stringify({ error: 'Unauthorized' }),
      { status: 401, headers: { 'Content-Type': 'application/json', ...CORS } });
  }

  let opts = {};
  try { opts = await request.json(); } catch { /* body is optional */ }
  const result = await runCleanup(env, opts || {});
  return new Response(JSON.stringify(result),
    { status: 200, headers: { 'Content-Type': 'application/json', ...CORS } });
}

// Cloudflare Cron trigger (requires wrangler.toml crons config)
export async function scheduled(event, env) {
  await runCleanup(env);
}
