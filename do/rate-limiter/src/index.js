const MAX_TRACKED_ACTIONS = 128;

function evictOldest(map) {
  if (map.size <= MAX_TRACKED_ACTIONS) return;
  let oldestKey = null;
  let oldestAt = Infinity;
  for (const [key, value] of map) {
    const at = value.at ?? value.windowStart;
    if (at < oldestAt) { oldestAt = at; oldestKey = key; }
  }
  if (oldestKey !== null) map.delete(oldestKey);
}

export class RateLimiter {
  constructor() {
    this.windows = new Map();
    this.buckets = new Map();
  }

  async fetch(request) {
    if (request.method !== 'POST') {
      return new Response(JSON.stringify({ error: 'method_not_allowed' }), { status: 405, headers: { 'Content-Type': 'application/json' } });
    }

    let body;
    try { body = await request.json(); }
    catch { return new Response(JSON.stringify({ error: 'bad_request' }), { status: 400, headers: { 'Content-Type': 'application/json' } }); }

    const { mode, action } = body || {};
    if (typeof action !== 'string' || !action) {
      return new Response(JSON.stringify({ error: 'bad_params' }), { status: 400, headers: { 'Content-Type': 'application/json' } });
    }

    return mode === 'bucket' ? this._bucket(action, body) : this._window(action, body);
  }

  _window(action, { maxCount, windowMs }) {
    if (!(maxCount > 0) || !(windowMs > 0)) {
      return new Response(JSON.stringify({ error: 'bad_params' }), { status: 400, headers: { 'Content-Type': 'application/json' } });
    }
    const now = Date.now();
    let w = this.windows.get(action);
    if (!w || now - w.windowStart >= windowMs) w = { count: 0, windowStart: now };
    w.count++;
    this.windows.set(action, w);
    evictOldest(this.windows);

    const allowed = w.count <= maxCount;
    const retryAfter = allowed ? 0 : Math.max(1, Math.ceil((w.windowStart + windowMs - now) / 1000));
    return new Response(JSON.stringify({ allowed, count: w.count, retryAfter }), { headers: { 'Content-Type': 'application/json' } });
  }

  _bucket(action, { burst, perMin }) {
    if (!(burst > 0) || !(perMin > 0)) {
      return new Response(JSON.stringify({ error: 'bad_params' }), { status: 400, headers: { 'Content-Type': 'application/json' } });
    }
    const now = Date.now();
    const rate = perMin / 60000;
    let b = this.buckets.get(action);
    if (b) { b.t = Math.min(burst, b.t + (now - b.at) * rate); b.at = now; }
    else { b = { t: burst, at: now }; }

    let wait = 0;
    if (b.t >= 1) b.t -= 1;
    else wait = Math.max(1, Math.ceil((1 - b.t) / rate / 1000));
    this.buckets.set(action, b);
    evictOldest(this.buckets);

    return new Response(JSON.stringify({ allowed: wait === 0, wait }), { headers: { 'Content-Type': 'application/json' } });
  }
}

// ── LinkPreviewCache ─────────────────────────────────────────────────────────
// A SECOND, unrelated Durable Object class living in this same worker — it
// shares nothing with RateLimiter beyond the deployment. Where RateLimiter
// is one instance per client (idFromName(ip/token)), this is one instance
// PER DISTINCT URL (idFromName(url) — see functions/api/link-preview.js),
// so every viewer across every room who hits the same link shares one
// cached result instead of each triggering their own fetch to the target
// site. SQLite-backed storage (see the "LinkPreviewCache" migration below)
// so an entry survives this instance being evicted from memory between
// requests, not just an in-memory Map like RateLimiter's windows/buckets —
// a cache that forgot itself every time Cloudflare recycled the instance
// wouldn't be doing much caching.
//
// Negative results (a blocked/unreachable/404 URL) are cached too, but for
// a much shorter TTL — long enough to stop a single bad link from being
// retried on every message render for a few minutes, short enough that a
// merely-transient failure doesn't poison the cache for hours.
const OK_TTL_MS = 6 * 3600 * 1000;   // 6h — plenty to dedupe a link going around a room
const FAIL_TTL_MS = 5 * 60 * 1000;   // 5m — just long enough to stop a retry storm

export class LinkPreviewCache {
  constructor(state) {
    this.storage = state.storage;
  }

  async fetch(request) {
    if (request.method !== 'POST') {
      return new Response(JSON.stringify({ error: 'method_not_allowed' }), { status: 405, headers: { 'Content-Type': 'application/json' } });
    }
    let body;
    try { body = await request.json(); }
    catch { return new Response(JSON.stringify({ error: 'bad_request' }), { status: 400, headers: { 'Content-Type': 'application/json' } }); }

    if (body?.op === 'get') return this._get();
    if (body?.op === 'set') return this._set(body);
    return new Response(JSON.stringify({ error: 'bad_params' }), { status: 400, headers: { 'Content-Type': 'application/json' } });
  }

  async _get() {
    const entry = await this.storage.get('entry');
    const ttl = entry && entry.data && entry.data.ok === false ? FAIL_TTL_MS : OK_TTL_MS;
    if (!entry || Date.now() - entry.at > ttl) {
      return new Response(JSON.stringify({ hit: false }), { headers: { 'Content-Type': 'application/json' } });
    }
    return new Response(JSON.stringify({ hit: true, data: entry.data }), { headers: { 'Content-Type': 'application/json' } });
  }

  async _set(body) {
    if (body.data === undefined) {
      return new Response(JSON.stringify({ error: 'bad_params' }), { status: 400, headers: { 'Content-Type': 'application/json' } });
    }
    await this.storage.put('entry', { data: body.data, at: Date.now() });
    return new Response(JSON.stringify({ ok: true }), { headers: { 'Content-Type': 'application/json' } });
  }
}

export default {
  async fetch() {
    return new Response('miut: rate-limiter + link-preview-cache Durable Object worker. POST a Durable Object stub request, see functions/api/rate-limit.js, functions/api/link-preview.js and functions/_middleware.js', { status: 200 });
  },
};
