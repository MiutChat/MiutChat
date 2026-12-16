'use strict';
// Covers the /create & /enter dedicated entry-point request: a real `node build.js`
// run (dist/ is gitignored, so this is the only way to see the actual output),
// checking each gets its own SEO head while still shipping the exact same app
// bundle as index.html, that the clean-URL rewrites in public/_redirects line up
// with what the build actually produced, and that app.js's client-side routing
// sends each path to the right join-screen tab.
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const { execSync } = require('node:child_process');

const root = path.join(__dirname, '..');
const dist = path.join(root, 'dist');

test.before(() => {
  execSync('node build.js', { cwd: root, stdio: 'pipe' });
});

function read(rel) { return fs.readFileSync(path.join(dist, rel), 'utf8'); }

test('create.html and enter.html exist, each with their own distinct SEO head', () => {
  const idx = read('index.html');
  const create = read('create.html');
  const enter = read('enter.html');

  const titleOf = html => /<title>([^<]*)<\/title>/.exec(html)[1];
  assert.notEqual(titleOf(create), titleOf(idx));
  assert.notEqual(titleOf(enter), titleOf(idx));
  assert.notEqual(titleOf(create), titleOf(enter));
  assert.match(titleOf(create), /Create/i);
  assert.match(titleOf(enter), /Join|Enter/i);

  for (const [html, path_] of [[create, '/create'], [enter, '/enter']]) {
    assert.equal((html.match(/rel="canonical"/g) || []).length, 1, 'exactly one canonical tag — no stray duplicate');
    assert.match(html, new RegExp(`<link rel="canonical" href="https://miutchat\\.pages\\.dev${path_}"`));
    assert.match(html, new RegExp(`og:url" content="https://miutchat\\.pages\\.dev${path_}"`));
  }
});

test('create.html and enter.html ship the exact same app bundle as index.html — not a stripped-down page', () => {
  const idx = read('index.html');
  const create = read('create.html');
  const enter = read('enter.html');
  for (const tag of ['app.min.js', 'db-manager.min.js', 'style.min.css', 'crypto-engine.min.js', 'firebase-firestore-compat.js']) {
    assert.ok(idx.includes(tag), `index.html missing ${tag}`);
    assert.ok(create.includes(tag), `create.html missing ${tag}`);
    assert.ok(enter.includes(tag), `enter.html missing ${tag}`);
  }
});

test('index.html itself is unaffected by the new head-variant machinery (null variant = untouched head)', () => {
  const idx = read('index.html');
  assert.match(idx, /<title>MiutChat/);
  assert.equal((idx.match(/rel="canonical"/g) || []).length, 1, 'the old stray duplicate canonical pointing at a dead \/app path is gone too');
});

test('public/_redirects cleanly rewrites /create and /enter to the files the build actually produced', () => {
  const redirects = fs.readFileSync(path.join(root, 'public/_redirects'), 'utf8');
  assert.match(redirects, /^\/create\s+\/create\.html\s+200\s*$/m);
  assert.match(redirects, /^\/enter\s+\/enter\.html\s+200\s*$/m);
  assert.ok(fs.existsSync(path.join(dist, 'create.html')));
  assert.ok(fs.existsSync(path.join(dist, 'enter.html')));
});

test('sitemap.xml lists the clean /create and /enter URLs (not the .html form)', () => {
  const sitemap = read('sitemap.xml');
  assert.match(sitemap, /<loc>https:\/\/miutchat\.pages\.dev\/create<\/loc>/);
  assert.match(sitemap, /<loc>https:\/\/miutchat\.pages\.dev\/enter<\/loc>/);
  assert.doesNotMatch(sitemap, /\/create\.html</);
  assert.doesNotMatch(sitemap, /\/enter\.html</);
});

test('app.js wires a lazy, non-blocking link preview via /api/link-preview, never a direct client-side fetch of the linked page', () => {
  const src = fs.readFileSync(path.join(root, 'src/app/app.js'), 'utf8');
  assert.match(src, /fetch\('\/api\/link-preview'/, '_attachLinkPreview must call MIUT\'s own backend, not the linked site directly');
  assert.match(src, /_attachLinkPreview\(wrap, plainText\)/, 'link preview must be wired into the text-message render path');

  const start = src.indexOf('function _firstPreviewableUrl');
  assert.ok(start > -1);
  const end = src.indexOf('\nfunction _renderLinkPreviewCard');
  const _firstPreviewableUrl = new Function(src.slice(start, end) + '\nreturn _firstPreviewableUrl;')();

  assert.equal(_firstPreviewableUrl('check this out: https://example.com/a, thanks'), 'https://example.com/a');
  assert.equal(_firstPreviewableUrl('(see https://example.com/page)'), 'https://example.com/page');
  assert.equal(_firstPreviewableUrl('two links https://a.example/1 and https://b.example/2'), 'https://a.example/1', 'only the first URL in a message gets a preview');
  assert.equal(_firstPreviewableUrl('no links here, just example.com in prose'), null, 'a bare scheme-less domain is not treated as previewable');
  assert.equal(_firstPreviewableUrl(''), null);
});

test("app.js routes /create and /enter (and their .html forms) to the matching join-screen tab", () => {
  const src = fs.readFileSync(path.join(root, 'src/app/app.js'), 'utf8');
  const i = src.indexOf("window.location.pathname.replace(/\\/+$/, '')");
  assert.ok(i > -1, 'clean-URL pathname routing missing from _routeAfterSplash');
  const block = src.slice(i - 200, i + 400);
  assert.match(block, /_path === '\/create'/);
  assert.match(block, /_path === '\/create\.html'/);
  assert.match(block, /_path === '\/enter'/);
  assert.match(block, /_path === '\/enter\.html'/);
  assert.match(block, /switchJoinTab/);
});
