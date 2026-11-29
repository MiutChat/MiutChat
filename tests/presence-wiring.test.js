'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const app = fs.readFileSync(path.join(__dirname, '..', 'src', 'app', 'app.js'), 'utf8');
const fn = name => {
  const start = app.indexOf(name);
  assert.ok(start > -1, name + ' not found');
  return app.slice(start, app.indexOf('\n}\n', start) + 3);
};

test('the member listener derives everything from live members, never the raw snapshot size', () => {
  const body = fn('async function _applyPresence');
  assert.ok(body.includes('_liveDocs(snap, state.me?.id, Date.now())'));
  assert.ok(body.includes('_lastMembersSnap = liveSnap;'));
  assert.ok(body.includes('renderMembers(liveSnap);'));
  assert.ok(!/snap\.size/.test(body));
});

test('the periodic refresh updates the display but never starts an empty-room countdown', () => {
  const body = fn('async function _applyPresence');
  const afterRender = body.slice(body.indexOf('renderMembers(liveSnap);'));
  assert.ok(/if \(fromTimer\) return;[\s\S]*_handleRoomBecameEmpty/.test(afterRender));
  assert.ok(body.includes('} else if (!changed) {'));
});

test('the refresh timer is paused while hidden, scoped to its room, and cleared on teardown', () => {
  const timer = fn('function _startPresenceTimer');
  assert.ok(timer.includes('document.hidden') && timer.includes('state.roomCode !== code'));
  const stop = fn('function stopListeners');
  assert.ok(stop.includes('_stopPresenceTimer();'));
});

test('a failed or slow presence read when leaving falls back to the live count', () => {
  const reader = fn('async function _liveOthersCount');
  assert.ok(reader.includes('return null;'));
  assert.ok(reader.includes('2500'));
  const leave = fn('async function handleLogout');
  assert.ok(leave.includes('const _leavingEmptiesRoom = _othersLive === null ? _onlineCount <= 1 : _othersLive === 0;'));
});

test('the purger election only considers live members', () => {
  const purger = fn('function _isPurger');
  assert.ok(purger.includes('_lastMembersSnap.docs.forEach'));
  assert.ok(app.includes('_lastMembersSnap = liveSnap;'));
});
