'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const src = fs.readFileSync(path.join(__dirname, '../src/core/placeholder-rotator.js'), 'utf8');

function setup({ reduce = false, data = JSON.stringify(['one', 'two', 'three']) } = {}) {
  const intervals = new Map();
  let nextId = 1;
  let observerCallback = null;
  const listeners = {};
  const doc = {
    hidden: false,
    readyState: 'complete',
    activeElement: null,
    addEventListener: (type, fn) => { (listeners[type] = listeners[type] || []).push(fn); },
    querySelectorAll: () => [input],
  };
  const input = {
    dataset: { placeholders: data },
    value: '',
    placeholder: 'one',
    classList: { add() {}, remove() {} },
  };
  const window = {
    matchMedia: () => ({ matches: reduce }),
    IntersectionObserver: class { constructor(cb) { observerCallback = cb; } observe() {} },
  };
  vm.runInNewContext(src, {
    window,
    document: doc,
    IntersectionObserver: window.IntersectionObserver,
    JSON,
    Array,
    setInterval: fn => { const id = nextId++; intervals.set(id, fn); return id; },
    clearInterval: id => { intervals.delete(id); },
    setTimeout: fn => { fn(); return 0; },
  });
  return {
    doc, input, intervals,
    show: visible => observerCallback([{ isIntersecting: visible }]),
    fire: type => (listeners[type] || []).forEach(fn => fn()),
    tick: () => [...intervals.values()].forEach(fn => fn()),
  };
}

test('no timer runs until the input is on screen', () => {
  const t = setup();
  assert.equal(t.intervals.size, 0);
  t.show(true);
  assert.equal(t.intervals.size, 1);
});

test('the timer stops when the input leaves the screen and restarts when it returns', () => {
  const t = setup();
  t.show(true);
  t.show(false);
  assert.equal(t.intervals.size, 0);
  t.show(true);
  assert.equal(t.intervals.size, 1);
});

test('the timer stops while the tab is hidden', () => {
  const t = setup();
  t.show(true);
  t.doc.hidden = true;
  t.fire('visibilitychange');
  assert.equal(t.intervals.size, 0);
  t.doc.hidden = false;
  t.fire('visibilitychange');
  assert.equal(t.intervals.size, 1);
});

test('placeholders rotate, and rotate without fading when reduced motion is requested', () => {
  const t = setup({ reduce: true });
  t.show(true);
  t.tick();
  assert.equal(t.input.placeholder, 'two');
  t.tick();
  assert.equal(t.input.placeholder, 'three');
});

test('typing in the input pauses rotation', () => {
  const t = setup({ reduce: true });
  t.show(true);
  t.input.value = 'abc';
  t.tick();
  assert.equal(t.input.placeholder, 'one');
});

test('malformed data-placeholders does not throw and starts no timer', () => {
  let t;
  assert.doesNotThrow(() => { t = setup({ data: '{not json' }); });
  assert.equal(t.intervals.size, 0);
});
