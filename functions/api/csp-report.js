/**
 * MIUT — /functions/api/csp-report.js
 * ═══════════════════════════════════════════════════════════════════════════════
 * Receives Content-Security-Policy violation reports from browsers (see public/_headers: `report-uri /api/csp-report`).
 *
 * WHAT IT DOES: each distinct violation becomes ONE log line — `[CSP-REPORT] {…}` — visible in Cloudflare Pages →
 * Functions → Real-time logs (or `wrangler pages deployment tail`). Optionally it also posts a short message to
 * CANARY_ALERT_URL (a Discord/Slack-style webhook). It never stores anything and never changes behaviour.
 *
 * WHY: while the policy is Report-Only nothing is blocked; these lines tell you what enforcing it WOULD break. Once
 * enforced, an unexpected `script-src` report is an early sign of an injected script.
 *
 * SAFE BY DESIGN: always answers 204; body capped at 16 KB; at most 5 entries per report; query strings/fragments are
 * stripped from URLs; browser-extension noise is dropped; repeats of the same violation are logged at most once a minute
 * per isolate; rate limited by the middleware (and exempt from the origin check, since browsers send these themselves).
 * ═══════════════════════════════════════════════════════════════════════════════
 */
import { MAX_BODY, normalizeReports, isNoise, dedupeKey, makeDeduper } from '../_lib/csp-report.js';

const shouldLog = makeDeduper();
const NO_CONTENT = () => new Response(null, { status: 204 });

export async function onRequestPost(context) {
  const { request, env } = context;
  try {
    if (Number(request.headers.get('Content-Length') || 0) > MAX_BODY) return NO_CONTENT();
    const entries = normalizeReports(await request.text()).filter(e => !isNoise(e));
    for (const e of entries) {
      if (!shouldLog(dedupeKey(e))) continue;
      const line = { ts: new Date().toISOString(), country: request.cf?.country || '-', ...e };
      console.log('[CSP-REPORT]', JSON.stringify(line));
      if (env?.CANARY_ALERT_URL) {
        const text = `CSP ${e.disposition || 'report'}: ${e.directive} blocked ${e.blocked} on ${e.document}`;
        const p = fetch(env.CANARY_ALERT_URL, {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ text, content: text }),
        }).catch(() => {});
        if (typeof context.waitUntil === 'function') context.waitUntil(p);
      }
    }
  } catch { /* a malformed report must never become an error response */ }
  return NO_CONTENT();
}
