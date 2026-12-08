/**
 * functions/_lib/csp-report.js — turn a browser CSP violation report into one small, privacy-safe log entry.
 *
 * What a CSP report is for: the browser tells us "your Content-Security-Policy would have blocked X". While the policy is
 * in Report-Only mode (public/_headers) nothing is blocked; these reports are how you find out what the policy would break
 * BEFORE you enforce it, and — once enforced — they are an early-warning signal for injected scripts.
 *
 * Privacy: reports can contain full page URLs. Only scheme + host + path is kept (never a query string or fragment — an
 * invite link's #j=… must never reach a log), strings are length-capped, the (huge, constant) policy text is dropped, and
 * the script `sample` is dropped because it is page code the browser copied out.
 */
export const MAX_BODY = 16 * 1024;
export const MAX_ENTRIES_PER_REPORT = 5;

const EXTENSION_SCHEMES = ['chrome-extension:', 'moz-extension:', 'safari-extension:', 'safari-web-extension:', 'ms-browser-extension:', 'webkit-masked-url:'];
const cap = (v, n = 200) => String(v == null ? '' : v).slice(0, n);

/** https://host/path — drops userinfo, query and fragment. Non-http(s) schemes collapse to just "scheme:". */
export function stripUrl(u) {
  const s = String(u == null ? '' : u).trim();
  if (!s) return '';
  if (!/^[a-z][a-z0-9+.-]*:/i.test(s)) return cap(s, 40);                       // 'inline', 'eval', 'self' …
  try {
    const x = new URL(s);
    if (x.protocol === 'http:' || x.protocol === 'https:') return cap(x.origin + x.pathname);
    return x.protocol;                                                           // data:, blob:, chrome-extension: …
  } catch { return cap(s.split(/[?#]/)[0], 80); }
}

function fromLegacy(r) {                      // report-uri  →  { "csp-report": { "blocked-uri": … } }
  return {
    blocked:     stripUrl(r['blocked-uri']),
    directive:   cap(r['effective-directive'] || r['violated-directive'], 60),
    document:    stripUrl(r['document-uri']),
    source:      stripUrl(r['source-file']),
    line:        Number(r['line-number']) || 0,
    referrer:    stripUrl(r['referrer']),
    disposition: cap(r['disposition'], 12),
  };
}
function fromReportingApi(b) {                // Reporting API  →  [{ type:'csp-violation', body:{ blockedURL: … } }]
  return {
    blocked:     stripUrl(b.blockedURL),
    directive:   cap(b.effectiveDirective || b.violatedDirective, 60),
    document:    stripUrl(b.documentURL),
    source:      stripUrl(b.sourceFile),
    line:        Number(b.lineNumber) || 0,
    referrer:    stripUrl(b.referrer),
    disposition: cap(b.disposition, 12),
  };
}

/** Parse a request body (either report format) into 0..MAX_ENTRIES_PER_REPORT normalised entries. Never throws. */
export function normalizeReports(bodyText) {
  let data;
  try { data = JSON.parse(String(bodyText || '').slice(0, MAX_BODY)); } catch { return []; }
  const out = [];
  const items = Array.isArray(data) ? data : [data];
  for (const it of items) {
    if (!it || typeof it !== 'object') continue;
    if (it['csp-report'] && typeof it['csp-report'] === 'object') out.push(fromLegacy(it['csp-report']));
    else if (it.type === 'csp-violation' && it.body && typeof it.body === 'object') out.push(fromReportingApi(it.body));
    else if (it['blocked-uri'] !== undefined || it['violated-directive'] !== undefined) out.push(fromLegacy(it));
    if (out.length >= MAX_ENTRIES_PER_REPORT) break;
  }
  return out;
}

/** Browser extensions inject scripts/styles all the time; those reports say nothing about OUR site. (inline/eval are kept:
 *  an unexpected inline script on our own page is exactly the signal CSP exists to surface.) */
export function isNoise(e) {
  if (!e) return true;
  if (EXTENSION_SCHEMES.some(s => e.blocked.startsWith(s) || e.source.startsWith(s))) return true;
  if (e.blocked === 'about:' || e.blocked === 'about') return true;
  return !e.directive && !e.blocked;            // empty/garbage report
}

export const dedupeKey = e => `${e.directive}|${e.blocked}|${e.document}`;

/** At most one log line per distinct violation per `windowMs` per isolate, so one broken page can't flood the logs. */
export function makeDeduper(windowMs = 60000, cap_ = 500) {
  const seen = new Map();
  return key => {
    const now = Date.now();
    const t = seen.get(key);
    if (t && now - t < windowMs) return false;
    if (seen.size >= cap_) seen.delete(seen.keys().next().value);
    seen.set(key, now);
    return true;
  };
}
