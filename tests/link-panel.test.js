'use strict';
// The 🔗 button beside Share opens an in-app invite panel (QR, link, send-to-apps, room code, admin-only revoke).
// The Share button itself still opens the phone's native share sheet.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = p => fs.readFileSync(path.join(__dirname, '..', p), 'utf8');
const html = read('src/index.html'), app = read('src/app/app.js'), css = read('src/styles/style.css');

const fn = name => { const i = app.indexOf('function ' + name); assert.ok(i > -1, name + ' missing'); return app.slice(i, app.indexOf('\n}\n', i) + 3); };
const shareTargets = new Function(fn('_shareTargets') + '\nreturn _shareTargets;')();

test('the 🔗 button sits right beside Share, has an accessible name, and is wired', () => {
  const share = html.indexOf('id="share-room-btn"'), link = html.indexOf('id="link-room-btn"'), gear = html.indexOf('id="settings-btn"');
  assert.ok(share > -1 && link > share && link < gear, 'order must be: Share, Link, Settings');
  assert.match(html, /id="link-room-btn"[^>]*aria-label="Invite link options"|aria-label="Invite link options"[^>]*id="link-room-btn"/);
  assert.match(app, /wireOnce\('link-room-btn',\s*'click',\s*\(\) => showLinkPanel\(\)\)/);
  assert.match(app, /wireOnce\('share-room-btn', 'click', \(\) => shareRoomLink\(\)\)/, 'Share must keep opening the native share sheet');
  assert.match(fn('shareRoomLink'), /navigator\.share/);
});

test('send-to-app links encode the invite properly and NEVER carry the room code', () => {
  const url = 'https://miutchat.pages.dev/#j=Ab3dEf9h';
  const t = shareTargets(url);
  assert.deepEqual(t.map(x => x.id), ['whatsapp', 'telegram', 'sms', 'email']);
  const by = Object.fromEntries(t.map(x => [x.id, x]));
  assert.ok(by.whatsapp.href.startsWith('https://wa.me/?text=') && by.whatsapp.newTab);
  assert.ok(by.telegram.href.startsWith('https://t.me/share/url?url=') && by.telegram.newTab);
  assert.ok(by.sms.href.startsWith('sms:') && !by.sms.newTab);
  assert.ok(by.email.href.startsWith('mailto:?subject='));
  for (const x of t) {
    assert.ok(decodeURIComponent(x.href).includes(url), x.id + ' must carry the link');
    assert.ok(!/[ #]/.test(x.href.split('?')[1] || x.href.slice(5)), x.id + ' must be fully percent-encoded (a raw # or space would cut the link off)');
    assert.match(decodeURIComponent(x.href), /you.ll need the room code/i);
  }
  // hostile input can't break out of the query string
  const evil = shareTargets('https://x.example/#j=a&b=c d"e<f>');
  for (const x of evil) assert.doesNotMatch(x.href, /[<>" ]/);
});

test('the panel never displays or prefills the room code, and builds its DOM without injecting dynamic HTML', () => {
  const body = fn('showLinkPanel');
  assert.doesNotMatch(body, /innerHTML\s*=\s*[`'"][^`'"]*\$\{/, 'no template-injected HTML');
  const inner = [...body.matchAll(/innerHTML\s*=\s*'([^']*)'/g)].map(m => m[1]);
  assert.ok(inner.every(s => /^<svg[^>]*>.*<\/svg>$/.test(s)), 'the only innerHTML is the static close icon');
  assert.match(body, /state\.roomCode, 'Room code copied'/, 'the code is only ever COPIED on request');
  // the raw code may be used in EXACTLY three places: the open-guard, the invite-tag lookup, and the explicit copy button
  const uses = [...body.matchAll(/.{0,28}state\.roomCode.{0,30}/g)].map(m => m[0]);
  assert.equal(uses.length, 3, 'unexpected extra use of the room code: ' + JSON.stringify(uses));
  assert.ok(uses.some(u => /if \(!state\.roomCode\) return/.test(u)));
  assert.ok(uses.some(u => /_inviteTagOf\(state\.roomCode\)/.test(u)));
  assert.ok(uses.some(u => /copy\(state\.roomCode, 'Room code copied'/.test(u)));
  assert.match(body, /_shareTargets\(url\)/);
});

test('revocation reuses rotateInviteLink() (admin-only + confirmed) and shows the NEW link afterwards', () => {
  const body = fn('showLinkPanel');
  assert.match(body, /_canManage\(\)/);
  assert.match(body, /await rotateInviteLink\(\)/);
  assert.match(body, /_roomInviteEpoch !== before/, 'must only refresh when a reset really happened (a cancelled confirm changes nothing)');
  assert.match(body, /makeUrl\(\)[\s\S]*refresh\(\)/);
  assert.match(body, /resetBtn\.disabled = !canManage/);
});

test('keyboard and focus: Escape closes (but yields to a confirm dialog), tap-outside closes, focus returns', () => {
  const body = fn('showLinkPanel');
  assert.match(body, /e\.key === 'Escape' && !\$\('nx-confirm'\)/);
  assert.match(body, /e\.target === root\) closeSheet\(\)/);
  assert.match(body, /opener\.focus/);
  assert.match(body, /setAttribute\('aria-modal', 'true'\)/);
});

test('styles exist, stack above the page but below the confirm dialog (z-index 5000 < 9999), and are opaque', () => {
  for (const sel of ['.link-sheet{', '.link-sheet-inner{', '.link-app{', '.link-btn.danger{', '.link-url{', '.link-qr{']) assert.ok(css.includes(sel), sel);
  assert.match(css, /\.link-sheet\{[^}]*z-index:5000/);
  assert.match(app, /z-index:9999/);
  assert.doesNotMatch(css.slice(css.indexOf('.link-sheet{'), css.indexOf('.link-status{') + 120), /backdrop-filter/);
});
