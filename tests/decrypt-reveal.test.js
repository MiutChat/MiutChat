'use strict';
// Regression test for the decrypt-reveal animation's per-character reveal-time
// formula (_decryptReveal in src/app/app.js). This is the exact formula hit by
// a real bug: for the LAST character of a string, (i/len) approaches but never
// reaches 1, so `1 + Math.floor((i/len)*STEPS)` can land on STEPS itself, and
// with the +jitter(0|1) on top that pushed it to STEPS+1 — one step past the
// final tick, which only ever runs step 1..STEPS. That character's reveal
// condition (`step >= revealAt`) was then never true, so it stayed on a random
// scrambled glyph forever (e.g. "hello guys" rendering as "hello guy\").
// Extracts the real formula straight from app.js (same pattern used by
// room-code-strength.test.js) rather than re-typing it, so a future edit that
// reintroduces the bug fails this test instead of only showing up in testing.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const src = fs.readFileSync(path.join(__dirname, '..', 'src/app/app.js'), 'utf8');

const steps = src.indexOf('const STEPS = 10, STEP_MS = 32;');
assert.ok(steps > -1, 'STEPS/STEP_MS constant missing from _decryptReveal');
const revealLine = src.indexOf('const revealAt = chars.map(', steps);
assert.ok(revealLine > -1, 'revealAt formula missing from _decryptReveal');
const lineEnd = src.indexOf('\n', revealLine);

// Build a standalone function with the exact same constants/formula.
const fnSrc = `
  const STEPS = 10;
  function revealAtFor(len) {
    const chars = new Array(len).fill('x'); // no whitespace — exercise the non-zero branch only
    return ${src.slice(revealLine, lineEnd).replace('const revealAt = ', '')};
  }
  return revealAtFor;
`;
const revealAtFor = new Function(fnSrc)();

test('no character\'s reveal time ever exceeds STEPS, for any message length', () => {
  for (let len = 1; len <= 500; len++) {
    for (let trial = 0; trial < 20; trial++) {       // jitter is random — sample repeatedly
      const revealAt = revealAtFor(len);
      for (const t of revealAt) {
        assert.ok(t <= 10, `len=${len} produced a reveal time of ${t} (> STEPS=10) — this char would never resolve to its real value`);
        assert.ok(t >= 1, `len=${len} produced a non-positive reveal time (${t}) for a non-whitespace char`);
      }
    }
  }
});

test('the final tick always writes the exact original string back, regardless of the reveal-time math', () => {
  // Mirrors the "belt-and-suspenders" guard in _decryptReveal's tick(): on
  // the step where atEnd is true, node.nodeValue is set to chars.join(''),
  // not computed from revealAt at all. This is a text-presence check (not a
  // DOM/timer simulation, which would need jsdom) that the guard is actually
  // wired into tick(), so a refactor can't silently drop it.
  const tickStart = src.indexOf('const tick = () => {', steps);
  assert.ok(tickStart > -1, 'tick() missing from _decryptReveal');
  const tickEnd = src.indexOf('\n  };', tickStart);
  const tickSrc = src.slice(tickStart, tickEnd);
  assert.match(tickSrc, /atEnd[\s\S]*job\.node\.nodeValue\s*=\s*job\.chars\.join\(''\)/);
});
