/**
 * functions/_lib/push-endpoint.js — which URLs the push sender may POST to.
 *
 * A member's `pushSubscription` lives in their own Firestore member doc and the rules only require it to be "a map", so a
 * malicious member can put ANY url in `endpoint`. notify.js would then POST to it from our Worker, with a VAPID token
 * whose audience the attacker chose (server-side request forgery / abuse of our egress). Real subscriptions always point
 * at the browser vendor's push service, so only those are allowed — https, standard port, no credentials.
 */
const EXACT = new Set([
  'fcm.googleapis.com',                // Chrome, Edge, Brave, Opera, Samsung Internet (Android) …
  'android.googleapis.com',            // legacy Chrome/GCM endpoints
  'updates.push.services.mozilla.com', // Firefox
  'web.push.apple.com',                // Safari / iOS web push
]);
const SUFFIXES = [
  '.push.services.mozilla.com',        // Firefox (regional/autopush hosts)
  '.notify.windows.com',               // Edge on Windows (WNS)
  '.push.apple.com',                   // Apple push hosts
];

export function isAllowedPushEndpoint(endpoint) {
  let u;
  try { u = new URL(String(endpoint)); } catch { return false; }
  if (u.protocol !== 'https:') return false;
  if (u.username || u.password) return false;
  if (u.port && u.port !== '443') return false;
  const h = u.hostname.toLowerCase();
  if (EXACT.has(h)) return true;
  return SUFFIXES.some(s => h.length > s.length && h.endsWith(s));
}
