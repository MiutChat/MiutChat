'use strict';
// Settings expiry pickers are custom dropdowns (not pills, not the OS <select> popup). The hidden <select> stays the
// single source of truth so every existing change-listener keeps working.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = p => fs.readFileSync(path.join(__dirname, '..', p), 'utf8');
const html = read('src/index.html'), js = read('src/app/app.js'), css = read('src/styles/style.css');

test('settings expiry rows use a dropdown host and keep their hidden <select>', () => {
  for (const id of ['ttl-select', 'room-ttl-select']) {
    assert.match(html, new RegExp(`<select id="${id}" class="visually-hidden-select"`), id + ' hidden select must stay (source of truth)');
    assert.match(html, new RegExp(`<div class="dd" data-for="${id}"`), id + ' needs a .dd host');
    assert.doesNotMatch(html, new RegExp(`class="ttl-selector" data-for="${id}"`), id + ' must not go back to pills');
  }
  assert.match(html, /id="ttl-row" class="setting-item setting-item-stack"/);
  assert.match(html, /id="room-ttl-row" class="setting-item setting-item-stack"/);
});

test('both dropdowns are wired and re-synced when the settings panel opens', () => {
  assert.match(js, /_wireDropdownSelect\('ttl-select'\)/);
  assert.match(js, /_wireDropdownSelect\('room-ttl-select'\)/);
  assert.match(js, /_syncDropdownSelect\('ttl-select'\)/);
  assert.match(js, /_syncDropdownSelect\('room-ttl-select'\)/);
  assert.doesNotMatch(js, /_wirePillSelect|_syncPillSelect/, 'old pill helpers must be gone');
});

test('the dropdown is built from the select, fires a real change event, and Escape closes only the list', () => {
  const i = js.indexOf('function _wireDropdownSelect');
  const body = js.slice(i, js.indexOf('function _syncDropdownSelect', i));
  assert.match(body, /\[\.\.\.sel\.options\]/, 'options must be built from the <select>');
  assert.match(body, /dispatchEvent\(new Event\('change', \{ bubbles: true \}\)\)/);
  assert.match(body, /e\.stopPropagation\(\)/, 'Escape must not also close the settings modal');
  assert.match(body, /aria-haspopup/);
  assert.match(body, /role: 'listbox'/);
});

test('dropdown styles exist, and the sticky settings header is opaque enough that content cannot show through it', () => {
  for (const sel of ['.dd-btn', '.dd-list', '.dd-opt', '.dd.dd-up .dd-list']) assert.ok(css.includes(sel), sel + ' missing');
  const m = css.match(/\.modal-header\{[^}]*\}/);
  assert.ok(m, '.modal-header rule missing');
  assert.doesNotMatch(m[0], /background:var\(--glass2\)/, 'translucent header lets scrolled text show through');
});
