'use strict';
// config/firestore.rules gates room creation on quota/{uid}; src/app/app.js must write that doc in the same batch. If the
// rules lose the quota block, the app's batch is default-denied and room creation breaks entirely (this has regressed
// before, per the comment in the rules). If the app stops writing it, the cooldown silently never applies.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = p => fs.readFileSync(path.join(__dirname, '..', p), 'utf8');
const rules = read('config/firestore.rules'), app = read('src/app/app.js');

test('rules keep the quota/{uid} match block the room-creation batch depends on', () => {
  assert.match(rules, /match \/quota\/\{uid\}/);
  assert.match(rules, /hasOnly\(\['lastRoomCreatedAt'\]\)/);
  assert.match(rules, /lastRoomCreatedAt == request\.time/);
  assert.match(rules, /duration\.value\(60, 's'\)/);
});

test('app writes quota/{uid} in the SAME batch as the room doc (and pre-checks the cooldown for a friendly message)', () => {
  const i = app.indexOf('async function handleCreate');
  const body = app.slice(i, app.indexOf('async function handleEnter'));
  const batchAt = body.indexOf('const _createBatch = db.batch()');
  assert.ok(batchAt > -1);
  assert.match(body.slice(batchAt), /_createBatch\.set\(db\.collection\('rooms'\)\.doc\(code\)/);
  assert.match(body.slice(batchAt), /_createBatch\.set\(db\.collection\('quota'\)\.doc\(uid\), \{ lastRoomCreatedAt: ts_now\(\) \}\)/);
  assert.match(body.slice(batchAt), /await _createBatch\.commit\(\)/);
  assert.match(body, /collection\('quota'\)\.doc\(uid\)\.get\(\)/, 'client pre-check gives a friendly cooldown message instead of permission-denied');
});
