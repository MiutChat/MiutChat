'use strict';
// Regression guard: the browser-side analytics ping was accidentally replaced with an
// empty `function _ping() {}` in commits 4e1d460 and 42d7de5 (inside large unrelated
// edits), so no events reached /api/analytics even though the server was healthy.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const src = fs.readFileSync(path.join(__dirname, '..', 'src/app/app.js'), 'utf8');

test('_ping really posts events to /api/analytics (not an empty stub)', () => {
  const i = src.indexOf('function _ping(');
  assert.ok(i > -1, '_ping is missing');
  const body = src.slice(i, src.indexOf('\n}\n', i) + 3);
  assert.match(body, /function _ping\(event, n, dims\)/, '_ping must accept (event, n, dims)');
  assert.match(body, /fetch\('\/api\/analytics'/);
  assert.match(body, /method: 'POST'/);
  assert.match(body, /keepalive: true/);
  assert.match(body, /JSON\.stringify\(body\)/);
  assert.doesNotMatch(src, /function _ping\(\)\s*\{\s*\}/, 'empty _ping stub is back');
});

test('every analytics event the client sends is accepted by the server whitelist', async () => {
  const store = await import(path.join(__dirname, '..', 'functions/_lib/analytics-store.js'));
  const files = ['src/app/app.js', 'src/app/lazy/file-transfer.js', 'src/app/lazy/feedback.js'];
  const sent = new Set();
  for (const f of files) {
    const t = fs.readFileSync(path.join(__dirname, '..', f), 'utf8');
    for (const m of t.matchAll(/\b(?:_ping|track)\('([a-z_]+)'/g)) sent.add(m[1]);
  }
  assert.ok(sent.size >= 8, 'expected the client to report several events, found ' + sent.size);
  for (const ev of sent) assert.ok(Object.hasOwn(store.CLIENT_EVENTS, ev), `server would silently drop "${ev}"`);
});
