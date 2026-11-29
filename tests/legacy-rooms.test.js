'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const nodeCrypto = require('node:crypto');

const root = path.join(__dirname, '..');
const dbSrc = fs.readFileSync(path.join(root, 'src', 'core', 'db-manager.js'), 'utf8');
const block = dbSrc.slice(dbSrc.indexOf('/* ROOM-ID-BEGIN */'), dbSrc.indexOf('/* ROOM-ID-END */'));

function load(store = new Map()) {
  const localStorage = {
    getItem: k => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => { store.set(k, String(v)); },
  };
  const win = {};
  new Function('window', 'localStorage', block + '\nwindow.__t = { roomDocId, roomHashId, installRoomIds, resolveRoom };')(win, localStorage);
  return { ...win.__t, store };
}

function fakeFs(existing) {
  const reads = [];
  const mkRef = (name, id, parent = '') => ({
    path: parent + name + '/' + id,
    async get() { reads.push(this.path); return { exists: existing.has(this.path), path: this.path }; },
    collection(sub) { return { doc: sid => mkRef(sub, sid, this.path + '/') }; },
  });
  return { reads, collection(name) { return { doc: id => mkRef(name, id === undefined ? 'auto' : id) }; } };
}

const hashed = code => 'r' + nodeCrypto.createHash('sha256').update('miut-room-doc-v1\u0000' + code).digest('base64url');

test('an old room is remembered across a reload without probing again', async () => {
  const code = 'old room, before hashing';
  const first = load();
  const fsA = first.installRoomIds(fakeFs(new Set(['rooms/' + code])));
  await fsA.collection('rooms').doc(code).get();
  assert.equal(first.roomDocId(code), code);

  const second = load(first.store);
  const fsB = second.installRoomIds(fakeFs(new Set(['rooms/' + code, 'rooms/' + code + '/members/u1'])));
  assert.equal(fsB.collection('rooms').doc(code).path, 'rooms/' + code);
  assert.equal(fsB.collection('rooms').doc(code).collection('members').doc('u1').path, 'rooms/' + code + '/members/u1');
  await fsB.collection('rooms').doc(code).get();
  assert.equal(fsB.reads.length, 1);
});

test('the saved marker holds hashed ids only and never a room code', async () => {
  const code = 'secret legacy code 123';
  const t = load();
  await t.installRoomIds(fakeFs(new Set(['rooms/' + code]))).collection('rooms').doc(code).get();
  const raw = t.store.get('miut_legacy_rooms');
  assert.ok(raw);
  assert.ok(!raw.includes(code));
  assert.deepEqual(JSON.parse(raw), [hashed(code)]);
});

test('new rooms are never marked, and never touch the saved list', async () => {
  const code = 'a brand new room';
  const t = load();
  const fsx = t.installRoomIds(fakeFs(new Set(['rooms/' + hashed(code)])));
  await fsx.collection('rooms').doc(code).get();
  assert.equal(t.store.has('miut_legacy_rooms'), false);
  assert.equal(t.roomDocId(code), hashed(code));
  assert.equal(fsx.reads.length, 1);
});

test('rooms that exist nowhere are not remembered as old rooms', async () => {
  const t = load();
  await t.installRoomIds(fakeFs(new Set())).collection('rooms').doc('typo in the code').get();
  assert.equal(t.store.has('miut_legacy_rooms'), false);
});

test('a corrupt saved list is ignored instead of breaking room ids', () => {
  const store = new Map([['miut_legacy_rooms', '{not json']]);
  const t = load(store);
  assert.equal(t.roomDocId('some room'), hashed('some room'));
  const odd = load(new Map([['miut_legacy_rooms', JSON.stringify([1, null, { a: 1 }])]]));
  assert.equal(odd.roomDocId('some room'), hashed('some room'));
});

test('the saved list is capped', async () => {
  const t = load();
  const docs = new Set();
  const fsx = t.installRoomIds(fakeFs(docs));
  for (let i = 0; i < 230; i++) {
    docs.add('rooms/old room ' + i);
    await fsx.collection('rooms').doc('old room ' + i).get();
  }
  assert.equal(JSON.parse(t.store.get('miut_legacy_rooms')).length, 200);
});

test('the page-refresh resume flow re-reads membership once an old room is discovered', () => {
  const app = fs.readFileSync(path.join(root, 'src', 'app', 'app.js'), 'utf8');
  const start = app.indexOf('async function checkApprovalAndBoot');
  const body = app.slice(start, start + 6000);
  assert.ok(body.includes('const _wasLegacy = window.__miutIsLegacyRoom?.(state.roomCode) === true;'));
  assert.ok(/if \(!_wasLegacy && window\.__miutIsLegacyRoom\?\.\(state\.roomCode\) === true\) \{\s*_memberRead = /.test(body));
});

test('the registry lookup retries with the plaintext code only for real joins', () => {
  const start = dbSrc.indexOf('async function _registryLookup');
  const body = dbSrc.slice(start, start + 2500);
  assert.ok(/data\.found === false && data\.legacy === true && !opts\.noLegacy/.test(body));
  assert.ok(body.includes("{ action: 'lookup', roomCode }"));
  assert.ok(body.includes("opts.noLegacy ? { priority: 'low' }"));
});
