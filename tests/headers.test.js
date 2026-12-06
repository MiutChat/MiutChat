'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const raw = fs.readFileSync(path.join(__dirname, '..', 'public/_headers'), 'utf8');
const html = fs.readFileSync(path.join(__dirname, '..', 'src/index.html'), 'utf8');
const lines = raw.split('\n').filter(l => /^\s+\S/.test(l));
const H = Object.fromEntries(lines.map(l => { const i = l.indexOf(':'); return [l.slice(0, i).trim().toLowerCase(), l.slice(i + 1).trim()]; }));

test('static site ships the baseline security headers', () => {
  assert.equal(H['x-content-type-options'], 'nosniff');
  assert.equal(H['x-frame-options'], 'DENY');
  assert.equal(H['referrer-policy'], 'no-referrer');
  assert.match(H['strict-transport-security'], /max-age=\d{7,}/);
  assert.equal(H['cross-origin-opener-policy'], 'same-origin');
  assert.match(raw, /^\/\*\s*$/m, 'rules must apply to every path');
});

test('the ENFORCED CSP only contains directives that cannot break the app', () => {
  const csp = H['content-security-policy'];
  assert.match(csp, /frame-ancestors 'none'/);
  assert.match(csp, /object-src 'none'/);
  assert.match(csp, /base-uri 'self'/);
  assert.doesNotMatch(csp, /script-src|connect-src|default-src/, 'script/connect policies stay Report-Only until reports are clean');
});

test('the full CSP is Report-Only, reports to /api/csp-report, and has no unsafe-eval', () => {
  const ro = H['content-security-policy-report-only'];
  assert.ok(ro, 'report-only policy missing');
  assert.match(ro, /report-uri \/api\/csp-report/);
  assert.doesNotMatch(ro, /unsafe-eval/);
  assert.doesNotMatch(ro, /script-src[^;]*unsafe-inline/, 'no inline scripts are allowed');
  for (const host of ['https://www.gstatic.com', 'https://firestore.googleapis.com', 'https://identitytoolkit.googleapis.com',
                      'https://fonts.googleapis.com', 'https://fonts.gstatic.com', 'https://firebaseappcheck.googleapis.com']) {
    assert.ok(ro.includes(host), 'CSP must cover ' + host);
  }
  assert.doesNotMatch(ro, /qrserver/, 'third-party QR service is gone');
});

test('Permissions-Policy keeps the features the app uses (voice, live location, photo capture)', () => {
  const pp = H['permissions-policy'];
  for (const f of ['microphone', 'geolocation', 'camera']) assert.match(pp, new RegExp(f + '=\\(self\\)'), f + ' must stay available to the app');
  for (const f of ['payment', 'usb', 'serial', 'bluetooth']) assert.match(pp, new RegExp(f + '=\\(\\)'), f + ' should be denied');
});

test('every header line is within Cloudflare\'s 2000-character limit', () => {
  for (const l of lines) assert.ok(l.length <= 2000, 'too long: ' + l.slice(0, 40));
});

test('index.html carries no inert http-equiv security headers (browsers ignore them; one contradicted the real policy)', () => {
  assert.doesNotMatch(html, /http-equiv="(X-Content-Type-Options|Permissions-Policy|X-Frame-Options|Referrer-Policy)"/i);
  assert.match(html, /<meta name="referrer" content="no-referrer"/);
});
