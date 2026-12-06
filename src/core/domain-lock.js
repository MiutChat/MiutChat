'use strict';
/**
 * domain-lock.js — MiutChat only runs on its own domain, and never inside someone else's page.
 *
 * Loaded FIRST (synchronously, in <head>). If the page is being served from any host other than the official one — a
 * look-alike phishing mirror that reverse-proxies the real site, a copied deployment, a cache/translation proxy — or is
 * framed by another site, it stops loading, shows a short notice, and sets window.__MIUT_BLOCKED__ so the app and the
 * database layer refuse to start.
 *
 * Honest scope: this protects USERS from mirrors/proxies that serve the genuine script and from clickjacking frames. It
 * is not a lock against a determined cloner, who can delete this file — the server-side controls (origin guard,
 * Firebase App Check, API-key referrer restrictions) are what keep strangers off the backend.
 *
 * Keep ALLOWED_HOSTS in sync with DEFAULT_ALLOWED_HOSTS in functions/_lib/origin-guard.js (tests/origin.test.js checks).
 * Using a custom domain? Add it here AND to the MIUT_ALLOWED_ORIGINS environment variable.
 */
(function () {
  var ALLOWED_HOSTS = ['miutchat.pages.dev'];
  var DEV_HOSTS     = ['localhost', '127.0.0.1', '[::1]'];
  var OFFICIAL      = 'https://miutchat.pages.dev/';

  var host = String(location.hostname || '').toLowerCase().replace(/\.$/, '');
  var framed = false;
  try { framed = window.top !== window.self; } catch (e) { framed = true; }   // cross-origin parent throws

  var onOfficialHost = ALLOWED_HOSTS.indexOf(host) !== -1 || DEV_HOSTS.indexOf(host) !== -1;
  if (onOfficialHost && !framed) return;

  var kind = framed ? 'framed' : 'domain';
  window.__MIUT_BLOCKED__ = kind;
  try { window.stop(); } catch (e) {}

  // Static text only — nothing derived from the URL or the page is ever written into the notice.
  var msg = framed
    ? 'This page can\u2019t be shown inside another website.'
    : 'This is not the official MiutChat site. Don\u2019t enter a room code or any personal details here.';
  var html =
    '<head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">' +
    '<title>MiutChat</title></head>' +
    '<body style="margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#050d0c;color:#cdeae7;font-family:system-ui,sans-serif;text-align:center;padding:24px">' +
    '<div style="max-width:420px"><div style="font-size:2rem;font-weight:800;letter-spacing:3px;color:#4ecdc4;margin-bottom:14px">MIUT</div>' +
    '<p style="line-height:1.6;margin:0 0 20px">' + msg + '</p>' +
    '<a href="' + OFFICIAL + '" target="_top" rel="noopener" style="display:inline-block;padding:12px 22px;border-radius:12px;background:#4ecdc4;color:#04201e;font-weight:700;text-decoration:none">Open the official MiutChat</a></div></body>';
  try { document.documentElement.innerHTML = html; } catch (e) {}
})();
