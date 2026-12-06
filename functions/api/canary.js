/**
 * MIUT — /functions/api/canary.js  (also serves /canary-trap)
 * ═══════════════════════════════════════════════════════════════════════════════
 * Any request to /canary-trap means the client followed a redirect that was
 * only placed for automated scanners (/.env, /wp-admin, /.git, etc.).
 * Real users never visit these paths. Any IP that lands here is a scanner.
 *
 * Action taken:
 *   1. Log a pseudonymous client token + path to console (visible in CF Logpush)
 *   2. Write the token to MIUT_BAN KV with a 6h TTL
 *   3. Optionally fire a webhook alert
 *   4. Return a convincing 200 response (tarpit — wastes scanner time)
 * ═══════════════════════════════════════════════════════════════════════════════
 */

// Convincing fake response to waste scanner time
const FAKE_BODY = `{"status":"ok","version":"1.0","build":"${Math.random().toString(36).slice(2)}"}`;

import { ipToken } from '../_lib/ip-token.js';

export async function onRequest(context) {
  const { request, env } = context;

  // 14-day rotation, not the default daily one: this token is the KV ban-list
  // key below (6h TTL) — a daily-rotating token can silently change value
  // mid-ban across a UTC-midnight boundary, letting the ban lapse hours
  // early for no reason other than bad luck on timing. See ip-token.js.
  const ip      = await ipToken(request, env, 14);
  const path    = new URL(request.url).pathname;
  const ua      = '';
  const country = request.cf?.country || 'unknown';
  const now     = Date.now();

  const dest = request.headers.get('Sec-Fetch-Dest') || '';
  // Sec-Fetch-Dest only covers subresource loads. A page can also fetch() or navigate here (dest 'empty'/'document'), so a
  // cross-site/same-site request is treated as forced as well — otherwise any website could lock its visitors out of the
  // app for hours (rate-limit.js honours this ban list). Scanners are not browsers and send neither header.
  const site = request.headers.get('Sec-Fetch-Site') || '';
  const forcedBySomeOtherPage = ['image', 'script', 'style', 'iframe', 'object', 'embed', 'video', 'audio', 'font', 'track'].includes(dest)
    || site === 'cross-site' || site === 'same-site';

  const entry = { ip, path, ua, country, dest, ts: new Date(now).toISOString() };
  console.log('[CANARY-TRAP]', JSON.stringify(entry));

  // Ban the IP for 24 hours via KV — skipped when the hit looks like a
  // third-party page forcing a visitor's browser to load this URL as a
  // subresource (img/script/iframe/etc.), since that bans an innocent
  // visitor rather than a scanner.
  if (env.MIUT_BAN && !forcedBySomeOtherPage) {
    await env.MIUT_BAN.put(`ban:${ip}`, JSON.stringify({
      reason: `canary_trap:${path}`,
      ua,
      bannedAt: now,
    }), { expirationTtl: 21600 }).catch(() => {});
  }

  // Webhook alert for known-bad paths
  if (env.CANARY_ALERT_URL) {
    fetch(env.CANARY_ALERT_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        text: `🪤 Canary triggered on MIUT\nClient: ${ip} (${country})\nPath: ${path}`,
      }),
    }).catch(() => {});
  }

  // Tarpit: slow fake response (waste the scanner's connection slot)
  await new Promise(r => setTimeout(r, 2000));

  return new Response(FAKE_BODY, {
    status: 200,
    headers: {
      'Content-Type': 'application/json',
      'X-Powered-By':  'PHP/7.4.33',   // fake — confuses fingerprinting
      'Server':        'Apache/2.4.54',
    },
  });
}
