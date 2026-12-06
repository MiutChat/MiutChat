'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const vm = require('node:vm');
const fs = require('node:fs');
const path = require('node:path');
const code = fs.readFileSync(path.join(__dirname, '..', 'src/core/domain-lock.js'), 'utf8');

function run(hostname, { framed = false, crossOriginParent = false } = {}) {
  const win = { stopped: false, stop() { this.stopped = true; } };
  win.self = win;
  if (crossOriginParent) Object.defineProperty(win, 'top', { get() { throw new Error('SecurityError'); } });
  else win.top = framed ? {} : win;
  const doc = { documentElement: { innerHTML: '' } };
  vm.runInNewContext(code, { window: win, location: { hostname }, document: doc });
  return { blocked: win.__MIUT_BLOCKED__ || null, stopped: win.stopped, html: doc.documentElement.innerHTML };
}

test('official host runs normally (case-insensitive, trailing dot tolerated)', () => {
  for (const h of ['miutchat.pages.dev', 'MIUTCHAT.PAGES.DEV', 'miutchat.pages.dev.']) {
    const r = run(h); assert.equal(r.blocked, null, h); assert.equal(r.stopped, false, h);
  }
});

test('local development hosts are allowed', () => {
  for (const h of ['localhost', '127.0.0.1', '[::1]']) assert.equal(run(h).blocked, null, h);
});

test('mirrors, look-alikes, previews and empty hosts are blocked, stop loading, and show a notice', () => {
  for (const h of ['evil.example', 'miutchat.pages.dev.evil.com', 'evilmiutchat.pages.dev', 'xmiutchat.pages.dev',
                   'abc.miutchat.pages.dev', 'miut.pages.dev', 'miutchat.com', '']) {
    const r = run(h);
    assert.equal(r.blocked, 'domain', h);
    assert.equal(r.stopped, true, 'window.stop() must halt the rest of the app: ' + h);
    assert.match(r.html, /not the official MiutChat/);
    assert.match(r.html, /href="https:\/\/miutchat\.pages\.dev\/"/);
  }
});

test('being framed by another site is blocked even on the official host (clickjacking), incl. cross-origin parents', () => {
  assert.equal(run('miutchat.pages.dev', { framed: true }).blocked, 'framed');
  assert.equal(run('miutchat.pages.dev', { crossOriginParent: true }).blocked, 'framed');
  assert.match(run('miutchat.pages.dev', { framed: true }).html, /can.t be shown inside another website/);
});

test('the notice never echoes anything from the URL (no injection through the hostname)', () => {
  const r = run('"><script>alert(1)</script>.evil.example');
  assert.equal(r.blocked, 'domain');
  assert.doesNotMatch(r.html, /alert\(1\)/);
});

test('client and server agree on the allowed host list', async () => {
  const m = code.match(/var ALLOWED_HOSTS = \[([^\]]*)\]/);
  assert.ok(m, 'ALLOWED_HOSTS not found');
  const client = m[1].split(',').map(s => s.trim().replace(/^'|'$/g, '')).filter(Boolean).sort();
  const { DEFAULT_ALLOWED_HOSTS } = await import(path.join(__dirname, '..', 'functions/_lib/origin-guard.js'));
  assert.deepEqual(client, [...DEFAULT_ALLOWED_HOSTS].sort(), 'domain-lock.js and origin-guard.js must list the same hosts');
});

test('it is the first script in <head> and is built, hashed and precached', () => {
  const html = fs.readFileSync(path.join(__dirname, '..', 'src/index.html'), 'utf8');
  const head = html.slice(html.indexOf('<head>'), html.indexOf('</head>'));
  assert.ok(head.indexOf('domain-lock.min.js') > -1);
  assert.equal(head.indexOf('<script'), head.indexOf('<script src="domain-lock.min.js"'), 'must be the first script');
  assert.match(fs.readFileSync(path.join(__dirname, '..', 'scripts/build.js'), 'utf8'), /'domain-lock\.min\.js'/);
  assert.match(fs.readFileSync(path.join(__dirname, '..', 'src/sw/sw.js'), 'utf8'), /domain-lock\.min\.js/);
});
