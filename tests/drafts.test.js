'use strict';
// Draft recovery stores UNSENT PLAINTEXT, so where it is stored is a privacy decision (docs/IDEAS.md).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const src = fs.readFileSync(path.join(__dirname, '..', 'src/app/app.js'), 'utf8');

test('drafts live in sessionStorage only, never localStorage', () => {
  const a = src.indexOf("const _DRAFT_KEY = 'miut_drafts';");
  assert.ok(a > -1, 'draft feature missing');
  const blk = src.slice(a, src.indexOf('function _clearDraft', a) + 700);
  assert.doesNotMatch(blk, /localStorage/, 'plaintext drafts must not be written to localStorage');
  assert.match(blk, /sessionStorage\.setItem\(_DRAFT_KEY/);
});

test("leaving, expiry and removal clear that room's draft (they all call clearCacheForRoom)", () => {
  const i = src.indexOf('async function clearCacheForRoom');
  const body = src.slice(i, src.indexOf('\n}\n', i));
  assert.match(body, /sessionStorage\.getItem\('miut_drafts'\)/);
  assert.match(body, /delete d\[room\]/);
});

test('an unsent draft is cleared once the message is sent', () => {
  assert.match(src, /_clearDraft\(\);/);
});
