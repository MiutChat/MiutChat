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

test('the member listener counts live members but renders the full roster (offline included)', () => {
  const body = fn('async function _applyPresence');
  // The online/offline-countdown math still derives from the live-only subset…
  assert.ok(body.includes('_liveDocs(snap, state.me?.id, Date.now())'));
  assert.ok(!/snap\.size/.test(body));
  // …but what gets rendered (and stored for the manage-UI refresh) is the
  // full raw roster, so renderMembers() can actually show offline members
  // and their last-seen, instead of never receiving them at all.
  assert.ok(body.includes('_lastMembersSnap = snap;'));
  assert.ok(body.includes('renderMembers(snap);'));
  assert.ok(!body.includes('renderMembers(liveSnap);'));
});

test('the periodic refresh updates the display but never starts an empty-room countdown', () => {
  const body = fn('async function _applyPresence');
  const afterRender = body.slice(body.indexOf('renderMembers(snap);'));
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
  const leave = fn('async function _handleLogoutOnce');
  assert.ok(leave.includes('const _leavingEmptiesRoom = _othersLive === null ? _onlineCount <= 1 : _othersLive === 0;'));
});

test('the purger election only considers live members', () => {
  const purger = fn('function _isPurger');
  // _lastMembersSnap is now the full roster (see the renderMembers test
  // above), so the purger election reads _rawMembersSnap instead and does
  // its own liveness check per-member, rather than trusting the snapshot
  // it's handed to already be live-only.
  assert.ok(purger.includes('_rawMembersSnap.docs.forEach'));
  assert.ok(purger.includes('_isLiveMember(d.data(), d.id, me, now)'));
  assert.ok(!purger.includes('_lastMembersSnap.docs'));
});
