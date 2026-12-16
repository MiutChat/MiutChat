'use strict';
/**
 * MIUT — /functions/api/link-preview.js
 * ═══════════════════════════════════════════════════════════════════════════════
 * Cloudflare Pages Function — fetches a page's <title>/description/og:image
 * SERVER-SIDE so a link preview never (a) leaks the viewer's own IP to whatever
 * site is linked, or (b) runs arbitrary third-party HTML/JS in the client just
 * to read two <meta> tags.
 *
 * Endpoint: POST /api/link-preview   Body: { "url": "https://…" }
 * Returns:  { ok: true, url, title, description, image, siteName }
 *       or: { ok: false, reason: "…" }  (never a 5xx for a bad/unreachable
 *       target URL — only for this function's own misconfiguration)
 *
 * Rate-limited the same way as room create/enter (see rate-limit.js) — this
 * endpoint makes an outbound request on the caller's behalf, which is exactly
 * the shape of thing an SSRF-via-proxy abuser wants a free, unlimited copy of.
 *
 * SSRF hardening:
 *  - only http/https schemes are ever fetched
 *  - the hostname is rejected up front if it's an IP literal in a private/
 *    loopback/link-local/multicast range, or a bare localhost-style name —
 *    this is defense in depth; Cloudflare's own edge network already refuses
 *    to route a Worker's fetch() to such ranges, so this is a second,
 *    independent check rather than the only one
 *  - redirects are followed manually (redirect: 'manual'), capped at 3 hops,
 *    and EVERY hop re-runs the same hostname check — a redirect to a blocked
 *    target is refused exactly like a direct request would be
 *  - the response body is read with a hard byte cap (never materializes an
 *    arbitrarily large response in memory) and a request timeout
 *  - only the first MAX_BYTES of HTML are parsed with small, targeted regexes
 *    for <title>/meta tags — no third-party HTML parser, nothing executed
 * ═══════════════════════════════════════════════════════════════════════════════
 */

import { ipToken } from '../_lib/ip-token.js';

const ALLOWED_ORIGINS_DEFAULT = ['https://miutchat.pages.dev'];
const MAX_BYTES = 200 * 1024;     // plenty for a <head> — real pages put og tags well before this
const FETCH_TIMEOUT_MS = 6000;
const MAX_REDIRECTS = 3;
const LIMIT = { max: 20, windowSec: 60 }; // per-IP; generous for normal chat use, not for a scraping loop

function getCorsHeaders(request, env) {
  const origin = request.headers.get('Origin') || '';
  const allowed = env.MIUT_ALLOWED_ORIGINS
    ? env.MIUT_ALLOWED_ORIGINS.split(',').map(o => o.trim())
    : ALLOWED_ORIGINS_DEFAULT;
  const allowedOrigin = allowed.includes(origin) ? origin : allowed[0];
  return {
    'Access-Control-Allow-Origin':  allowedOrigin,
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type',
    'Vary': 'Origin',
  };
}

function isOriginAllowed(origin, env) {
  const allowed = env.MIUT_ALLOWED_ORIGINS
    ? env.MIUT_ALLOWED_ORIGINS.split(',').map(o => o.trim())
    : ALLOWED_ORIGINS_DEFAULT;
  return allowed.includes(origin);
}

// Defense-in-depth hostname check — rejects the obvious SSRF targets even
// though Cloudflare's own network already refuses to route to most of these.
function isHostnameBlocked(hostname) {
  const h = hostname.toLowerCase();
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) return true;
  // IPv4 literal?
  const m = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (m) {
    const [, a, b] = m.map(Number).slice(0);
    const octets = m.slice(1, 5).map(Number);
    const [o1, o2] = octets;
    if (o1 === 10) return true;                                   // 10.0.0.0/8
    if (o1 === 127) return true;                                  // loopback
    if (o1 === 169 && o2 === 254) return true;                    // link-local / cloud metadata
    if (o1 === 172 && o2 >= 16 && o2 <= 31) return true;           // 172.16.0.0/12
    if (o1 === 192 && o2 === 168) return true;                    // 192.168.0.0/16
    if (o1 === 0) return true;                                     // 0.0.0.0/8
    if (o1 >= 224) return true;                                    // multicast/reserved
    return false;
  }
  // IPv6 literal (bracketed or bare)?
  const h6 = h.replace(/^\[|\]$/g, '');
  if (h6.includes(':')) {
    if (h6 === '::1') return true;                                 // loopback
    if (/^f[cd][0-9a-f]{2}:/.test(h6)) return true;                 // fc00::/7 unique local
    if (/^fe[89ab][0-9a-f]:/.test(h6)) return true;                 // fe80::/10 link-local
    return false;
  }
  return false;
}

function isSafeUrl(u) {
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
  if (isHostnameBlocked(u.hostname)) return false;
  return true;
}

async function fetchWithTimeout(url, opts, ms) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try {
    return await fetch(url, { ...opts, signal: ctrl.signal });
  } finally {
    clearTimeout(timer);
  }
}

// Follows redirects manually so every hop can be hostname-checked —
// `redirect: 'follow'` would let a FIRST-hop-safe URL redirect straight into
// a blocked range without this function ever seeing the real target.
async function safeFetch(startUrl) {
  let current = startUrl;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    if (!isSafeUrl(current)) return { ok: false, reason: 'blocked_host' };
    let res;
    try {
      res = await fetchWithTimeout(current.toString(), {
        redirect: 'manual',
        headers: { 'User-Agent': 'MiutChat-LinkPreview/1.0 (+https://miutchat.pages.dev)', 'Accept': 'text/html,*/*;q=0.8' },
      }, FETCH_TIMEOUT_MS);
    } catch (e) {
      return { ok: false, reason: e && e.name === 'AbortError' ? 'timeout' : 'unreachable' };
    }
    if ([301, 302, 303, 307, 308].includes(res.status)) {
      const loc = res.headers.get('Location');
      if (!loc) return { ok: false, reason: 'bad_redirect' };
      try { current = new URL(loc, current); } catch { return { ok: false, reason: 'bad_redirect' }; }
      continue;
    }
    if (!res.ok) return { ok: false, reason: 'upstream_status_' + res.status };
    const ct = res.headers.get('Content-Type') || '';
    if (!ct.includes('text/html') && !ct.includes('application/xhtml')) return { ok: false, reason: 'not_html' };
    return { ok: true, res, finalUrl: current };
  }
  return { ok: false, reason: 'too_many_redirects' };
}

async function readCapped(res, maxBytes) {
  const reader = res.body?.getReader();
  if (!reader) return await res.text();
  const dec = new TextDecoder();
  let out = '', total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    out += dec.decode(value, { stream: true });
    if (total >= maxBytes) { try { await reader.cancel(); } catch {} break; }
  }
  return out;
}

function decodeEntities(s) {
  return s
    .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"').replace(/&#0?39;/g, "'")
    .replace(/&#x27;/g, "'").replace(/&nbsp;/g, ' ');
}

function metaContent(html, re) {
  const m = re.exec(html);
  return m ? decodeEntities(m[1]).trim().slice(0, 300) : '';
}

function extractPreview(html, finalUrl) {
  const title =
    metaContent(html, /<meta[^>]+property=["']og:title["'][^>]+content=["']([^"']*)["']/i) ||
    metaContent(html, /<meta[^>]+content=["']([^"']*)["'][^>]+property=["']og:title["']/i) ||
    (() => { const m = /<title[^>]*>([^<]*)<\/title>/i.exec(html); return m ? decodeEntities(m[1]).trim().slice(0, 300) : ''; })();

  const description =
    metaContent(html, /<meta[^>]+property=["']og:description["'][^>]+content=["']([^"']*)["']/i) ||
    metaContent(html, /<meta[^>]+content=["']([^"']*)["'][^>]+property=["']og:description["']/i) ||
    metaContent(html, /<meta[^>]+name=["']description["'][^>]+content=["']([^"']*)["']/i) ||
    metaContent(html, /<meta[^>]+content=["']([^"']*)["'][^>]+name=["']description["']/i);

  let image =
    metaContent(html, /<meta[^>]+property=["']og:image["'][^>]+content=["']([^"']*)["']/i) ||
    metaContent(html, /<meta[^>]+content=["']([^"']*)["'][^>]+property=["']og:image["']/i);
  if (image) {
    try { image = new URL(image, finalUrl).toString(); } catch { image = ''; }
    if (image && !isSafeUrl(new URL(image))) image = ''; // never hand back an image URL pointing at a blocked host either
  }

  const siteName =
    metaContent(html, /<meta[^>]+property=["']og:site_name["'][^>]+content=["']([^"']*)["']/i) ||
    finalUrl.hostname;

  return { title, description, image, siteName };
}

export async function onRequestOptions(context) {
  const CORS = getCorsHeaders(context.request, context.env || {});
  return new Response(null, { status: 204, headers: CORS });
}

export async function onRequestPost(context) {
  const { request, env } = context;
  const CORS = getCorsHeaders(request, env);
  const json = (obj, status = 200) => new Response(JSON.stringify(obj), { status, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', ...CORS } });

  const origin = request.headers.get('Origin') || '';
  if (!isOriginAllowed(origin, env) && env.MIUT_ENV === 'production') {
    return json({ ok: false, reason: 'forbidden_origin' }, 403);
  }

  let body;
  try { body = await request.json(); } catch { return json({ ok: false, reason: 'bad_request' }, 400); }

  let target;
  try { target = new URL(String(body?.url || '')); } catch { return json({ ok: false, reason: 'bad_url' }, 400); }
  if (!isSafeUrl(target)) return json({ ok: false, reason: 'blocked_host' }, 400);

  // Same per-IP rate limiter infrastructure as room create/enter — see rate-limit.js.
  if (env.MIUT_RL_DO) {
    try {
      const ip = await ipToken(request, env);
      const stub = env.MIUT_RL_DO.get(env.MIUT_RL_DO.idFromName(ip));
      const res = await stub.fetch('https://do/limit', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ mode: 'window', action: 'link-preview', maxCount: LIMIT.max, windowMs: LIMIT.windowSec * 1000 }),
      });
      const verdict = await res.json();
      if (verdict && verdict.allowed === false) {
        const retryAfter = Math.max(1, verdict.retryAfter || 30);
        return new Response(JSON.stringify({ ok: false, reason: 'rate_limited' }), {
          status: 429, headers: { 'Content-Type': 'application/json', 'Retry-After': String(retryAfter), ...CORS },
        });
      }
    } catch { /* fail open — same philosophy as rate-limit.js's own DO calls */ }
  }

  const fetched = await safeFetch(target);
  if (!fetched.ok) return json({ ok: false, reason: fetched.reason });

  let html;
  try { html = await readCapped(fetched.res, MAX_BYTES); }
  catch { return json({ ok: false, reason: 'read_failed' }); }

  const { title, description, image, siteName } = extractPreview(html, fetched.finalUrl);
  if (!title && !description && !image) return json({ ok: false, reason: 'no_metadata' });

  return json({ ok: true, url: fetched.finalUrl.toString(), title, description, image, siteName });
}
