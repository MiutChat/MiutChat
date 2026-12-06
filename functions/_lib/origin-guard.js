/**
 * functions/_lib/origin-guard.js — only the real MiutChat site may call /api/*
 * ═══════════════════════════════════════════════════════════════════════════════
 * Why this exists
 *   CORS headers only decide whether a browser lets a page READ a response. The server still EXECUTES a cross-origin
 *   request (a `text/plain` POST needs no preflight), so any website could make a visitor's browser call these endpoints
 *   — e.g. /api/canary, which bans the caller's IP from creating/entering rooms, or /api/analytics. This module makes the
 *   server itself refuse them, before any endpoint code (or rate-limit/DO call) runs.
 *
 * What it can and cannot do (be honest about this)
 *   Browsers ALWAYS send `Origin` on cross-origin and POST requests and `Sec-Fetch-Site` on everything, and page scripts
 *   cannot forge either — so this fully stops other WEBSITES from driving a visitor's browser at this API.
 *   A non-browser client (curl, a script) can send any header it likes, so this is NOT authentication. Real attestation of
 *   "this request came from the genuine site" for Firebase is App Check (see db-manager.js) plus API-key referrer
 *   restrictions in Google Cloud; secrets protect the admin endpoints.
 *
 * Configuration (Cloudflare Pages → Settings → Environment variables)
 *   MIUT_ALLOWED_ORIGINS   comma-separated origins or hosts, e.g. "https://miutchat.pages.dev,https://chat.example.com".
 *                          Same variable validate-room / expire-room / rate-limit already use. Default: miutchat.pages.dev only.
 *                          Preview deployments (<hash>.miutchat.pages.dev) are NOT allowed unless listed.
 *   MIUT_ORIGIN_MODE       "enforce" (default) | "report" (log what WOULD be blocked, allow it) | "off"
 *   MIUT_ENV=development   additionally allows localhost / 127.0.0.1 (local `wrangler pages dev`). Never set in production.
 *
 * Keep DEFAULT_ALLOWED_HOSTS in sync with ALLOWED_HOSTS in src/core/domain-lock.js (tests/origin.test.js checks this).
 * ═══════════════════════════════════════════════════════════════════════════════
 */

export const DEFAULT_ALLOWED_HOSTS = ['miutchat.pages.dev'];

const LOCAL_HOSTS = new Set(['localhost', '127.0.0.1', '[::1]']);

// Browser-generated reports are not initiated by page code and may carry no Origin; the endpoint only logs (and is rate-limited).
const NO_CHECK_PATHS = new Set(['/api/csp-report']);

const SAFE_METHODS = new Set(['GET', 'HEAD']);

function hostFrom(item) {
  try {
    const s = String(item).trim();
    return new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(s) ? s : 'https://' + s).hostname.toLowerCase();
  } catch { return ''; }
}

/** Set of lowercase hostnames allowed to call the API. */
export function allowedHosts(env) {
  const list = String(env?.MIUT_ALLOWED_ORIGINS || '').split(',').map(s => s.trim()).filter(Boolean);
  const hosts = new Set();
  for (const item of (list.length ? list : DEFAULT_ALLOWED_HOSTS)) {
    const h = hostFrom(item);
    if (h) hosts.add(h);
  }
  return hosts;
}

function originAllowed(origin, hosts, dev) {
  if (!origin || origin === 'null') return false;           // 'null' = sandboxed iframe / data: URL / some redirects
  let u;
  try { u = new URL(origin); } catch { return false; }
  const host = u.hostname.toLowerCase();
  if (dev && LOCAL_HOSTS.has(host)) return true;
  if (u.protocol !== 'https:') return false;
  if (u.port && u.port !== '443') return false;
  return hosts.has(host);
}

/**
 * Decide whether a request to /api/* comes from the real site.
 * @returns {{ok: boolean, reason?: string}}
 */
export function originVerdict(request, env) {
  const method = String(request.method || 'GET').toUpperCase();
  let path = '';
  try { path = new URL(request.url).pathname; } catch {}
  if (NO_CHECK_PATHS.has(path)) return { ok: true, reason: 'exempt-path' };

  const hosts = allowedHosts(env);
  const dev   = env?.MIUT_ENV === 'development';
  const origin = request.headers.get('Origin');
  const site   = request.headers.get('Sec-Fetch-Site');

  // 1) A browser attached an Origin (cross-origin request, or any same-origin POST): it must be ours. This also
  //    rejects cross-origin CORS preflights, so no foreign page can ever get past OPTIONS.
  if (origin !== null) return originAllowed(origin, hosts, dev) ? { ok: true } : { ok: false, reason: 'bad-origin' };

  // 2) No Origin but the browser sent fetch metadata (it does for every request it makes, incl. same-origin GET).
  if (site !== null) {
    if (site === 'same-origin') return { ok: true };
    if (site === 'none' && SAFE_METHODS.has(method)) return { ok: true };   // user typed the URL / bookmark
    return { ok: false, reason: 'cross-site' };
  }

  // 3) No browser metadata at all → not a modern browser (curl, cron, uptime monitor, the GitHub cleanup Action).
  //    Reads are fine; writes must carry credentials (the admin endpoints check the secret themselves).
  if (SAFE_METHODS.has(method) || method === 'OPTIONS') return { ok: true, reason: 'non-browser-read' };
  if (request.headers.get('Authorization')) return { ok: true, reason: 'non-browser-authenticated' };
  return { ok: false, reason: 'no-origin-write' };
}

let _lastLog = 0;
function logBlocked(request, reason, mode) {
  const now = Date.now();
  if (now - _lastLog < 10000) return;      // at most one line per 10 s per isolate
  _lastLog = now;
  let path = '', origin = '';
  try { path = new URL(request.url).pathname; } catch {}
  try { origin = new URL(request.headers.get('Origin') || '').hostname; } catch {}
  console.warn(`[MIUT origin] ${mode === 'report' ? 'WOULD BLOCK' : 'blocked'} reason=${reason} origin=${origin || '-'} site=${request.headers.get('Sec-Fetch-Site') || '-'} ${request.method} ${path}`);
}

/**
 * Middleware helper. Returns a 403 Response to send, or null to let the request through.
 * The 403 deliberately carries NO CORS headers and is never cacheable.
 */
export function originGuard(request, env) {
  const mode = String(env?.MIUT_ORIGIN_MODE || 'enforce').toLowerCase();
  if (mode === 'off') return null;
  const v = originVerdict(request, env);
  if (v.ok) return null;
  logBlocked(request, v.reason, mode);
  if (mode === 'report') return null;
  return new Response(JSON.stringify({ error: 'forbidden_origin' }), {
    status: 403,
    headers: {
      'Content-Type': 'application/json;charset=UTF-8',
      'Cache-Control': 'no-store',
      'Vary': 'Origin, Sec-Fetch-Site',
      'X-Content-Type-Options': 'nosniff',
    },
  });
}
