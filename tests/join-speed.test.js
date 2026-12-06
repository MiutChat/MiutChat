'use strict';
// The room doc and the caller's member doc are independent → ONE round trip, not two. Runs the REAL _readRoomAndMember
// extracted from app.js against a fake database that records when each read starts and resolves.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const src = fs.readFileSync(path.join(__dirname, '..', 'src/app/app.js'), 'utf8');

const i = src.indexOf('async function _readRoomAndMember');
assert.ok(i > -1, '_readRoomAndMember missing');
const fnSrc = src.slice(i, src.indexOf('\n}\n', i) + 3);
const make = win => new Function('window', fnSrc + '\nreturn _readRoomAndMember;')(win);

function fakeDb() {
  const log = [];          // 'room:start', 'member:start', 'room:end', 'member:end'
  const pending = { room: [], member: [] };
  const read = (kind, value) => () => new Promise((res, rej) => {
    log.push(kind + ':start');
    pending[kind].push({ res: () => { log.push(kind + ':end'); res(value); }, rej: e => { log.push(kind + ':end'); rej(e); } });
  });
  const db = {
    collection: () => ({ doc: () => ({
      get: read('room', { exists: true, kind: 'room' }),
      collection: () => ({ doc: () => ({ get: read('member', { exists: false, kind: 'member' }) }) }),
    }) }),
  };
  return { db, log, pending };
}
const tick = () => new Promise(r => setImmediate(r));

test('both reads are issued before EITHER resolves (one round trip, not two)', async () => {
  const f = fakeDb(); const run = make({});
  const p = run('code', f.db, 'uid', null);
  await tick();
  assert.deepEqual(f.log, ['member:start', 'room:start'], 'both reads must be in flight together');
  f.pending.room[0].res(); f.pending.member[0].res();
  const r = await p;
  assert.equal(r.roomSnap.kind, 'room');
  assert.equal((await r.memberRead).kind, 'member');
});

test('a prefetched room snapshot skips the room read entirely; the member read still happens once', async () => {
  const f = fakeDb(); const run = make({});
  const pre = { exists: true, kind: 'prefetched' };
  const p = run('code', f.db, 'uid', pre);
  await tick(); f.pending.member[0].res();
  const r = await p;
  assert.equal(r.roomSnap, pre);
  assert.deepEqual(f.log.filter(x => x.endsWith(':start')), ['member:start']);
});

test('a room discovered to be LEGACY re-issues the member read on the corrected path', async () => {
  const f = fakeDb(); const win = { __miutIsLegacyRoom: () => legacy }; let legacy = false;
  const run = make(win);
  const p = run('code', f.db, 'uid', null);
  await tick();
  legacy = true;                                   // the room read (via db-manager's wrapper) just marked it legacy
  f.pending.room[0].res(); await tick();
  assert.equal(f.pending.member.length, 2, 'member read must be re-issued once the room is known to be legacy');
  f.pending.member[0].res(); f.pending.member[1].res();
  await p;
});

test('no re-issue when the legacy status was already known (or never changes)', async () => {
  for (const known of [true, false]) {
    const f = fakeDb(); const run = make({ __miutIsLegacyRoom: () => known });
    const p = run('code', f.db, 'uid', null);
    await tick(); f.pending.room[0].res(); f.pending.member[0].res(); await p;
    assert.equal(f.pending.member.length, 1, 'legacy=' + known);
  }
});

test('a failing member read never throws (resolves null); a failing room read propagates to the caller', async () => {
  const f = fakeDb(); const run = make({});
  const p = run('code', f.db, 'uid', null);
  await tick(); f.pending.member[0].rej(new Error('member boom')); f.pending.room[0].res();
  const r = await p;
  assert.equal(await r.memberRead, null);

  const g = fakeDb(); const run2 = make({});
  const p2 = run2('code', g.db, 'uid', null);
  await tick(); g.pending.room[0].rej(new Error('room boom')); g.pending.member[0].res();
  await assert.rejects(p2, /room boom/);
});

test('handleEnter no longer does the duplicate pre-read; joinFromInvite no longer awaits the rate limit first', () => {
  const he = src.slice(src.indexOf('async function handleEnter'), src.indexOf('async function buildMe'));
  assert.doesNotMatch(he, /await window\.__miutResolveRoom/, 'the discarded extra room read must stay gone');
  assert.match(he, /_readRoomAndMember\(code, db, uid/);
  const ji = src.slice(src.indexOf('async function joinFromInvite'), src.indexOf('function fbCopy'));
  assert.doesNotMatch(ji, /if \(!\(await checkRateLimit\('enter'\)\)\) return;/, 'serial rate-limit await must stay gone');
  assert.ok(ji.indexOf("checkRateLimit('enter')") > -1 && ji.indexOf("checkRateLimit('enter')") < ji.indexOf('await getDb(code)'), 'rate limit must START before the shard lookup');
  assert.match(ji, /Promise\.race\(\[_rl, Promise\.resolve\(null\)\]\)/, 'a local refusal must still stop the join before any lookup');
  assert.match(ji, /_readRoomAndMember\(code, db, uid/);
  assert.match(ji, /await _rm\.memberRead/);
});

test('the join timeline is opt-in: off unless ?perf=1 set the flag, and never sent anywhere', () => {
  assert.match(src, /localStorage\.getItem\('miut_perf'\) === '1'/);
  assert.match(src, /if \(_perfOn\(\)\) \{/);
  const block = src.slice(src.indexOf('let _perfT0'), src.indexOf('async function _checkRoomExpiry'));
  assert.doesNotMatch(block, /fetch\(|sendBeacon|XMLHttpRequest/, 'timings must stay on the device');
});
