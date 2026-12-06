/**
 * functions/_lib/appcheck-config.js — Firebase App Check is OPT-IN.
 *
 * App Check is not required for MiutChat to work and is OFF by default: with nothing configured the browser never loads a
 * provider, never asks Google for a token and sends nothing extra. It is switched on later, with NO code change or redeploy
 * of the app, by setting these Cloudflare Pages environment variables:
 *
 *   APPCHECK_SITE_KEY   the site key of the attestation provider you registered in Firebase Console → App Check
 *   APPCHECK_PROVIDER   "enterprise" (default — Google Cloud Fraud Defense, formerly reCAPTCHA Enterprise)
 *                       or "v3" (reCAPTCHA v3 "Classic", which Google has deprecated)
 *
 * Do this only AFTER registering the web app on every shard's Firebase project, and only turn on *Enforce* in the Firebase
 * Console once App Check Metrics show healthy verified traffic — enforcing earlier rejects every request.
 */
export function appCheckConfig(env) {
  const siteKey = String(env?.APPCHECK_SITE_KEY || '').trim();
  if (!/^[A-Za-z0-9_-]{20,}$/.test(siteKey)) return null;        // unset or malformed → App Check stays OFF
  const provider = String(env?.APPCHECK_PROVIDER || '').trim().toLowerCase() === 'v3' ? 'v3' : 'enterprise';
  return { siteKey, provider };
}
