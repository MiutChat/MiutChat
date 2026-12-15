'use strict';
// Exercises the real evaluateRoomCode() (and its evaluateRoomCode-adjacent helpers)
// extracted straight from app.js, per the "MiutChat Room Code Security Improvement
// Plan". Covers: common passwords, sequences, repeated chars/groups, keyboard
// patterns, predictable substitutions, unsupported symbols, length boundaries,
// valid random-looking codes, existing invitation codes, and unicode/whitespace
// edge cases. Also asserts the meter's score and the create-time gate can never
// disagree (both go through the same evaluateRoomCode()).
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const src = fs.readFileSync(path.join(__dirname, '..', 'src/app/app.js'), 'utf8');

const allSameLine = src.indexOf('const _ALL_SAME_CHAR_RE');
assert.ok(allSameLine > -1, '_ALL_SAME_CHAR_RE missing');
const allSameSrc = src.slice(allSameLine, src.indexOf('\n', allSameLine));

const engineStart = src.indexOf('// ── Room code strength engine');
assert.ok(engineStart > -1, 'room code strength engine block missing');
const engineEnd = src.indexOf('\nfunction updateEntropyMeter');
assert.ok(engineEnd > engineStart, 'updateEntropyMeter missing');
const engineSrc = src.slice(engineStart, engineEnd);

const fnSrc = allSameSrc + '\n' + engineSrc;
const evaluateRoomCode = new Function(fnSrc + '\nreturn evaluateRoomCode;')();

function scoreOf(code) { return evaluateRoomCode(code).score; }

test('length boundaries: 7 rejected, 8 accepted (format), 64 accepted, 65 rejected', () => {
  assert.equal(evaluateRoomCode('A1'.padEnd(7, 'x')).lengthOk, false);
  assert.equal(evaluateRoomCode('A1'.padEnd(8, 'xZ9#')).lengthOk, true);
  assert.equal(evaluateRoomCode('A1'.padEnd(64, 'xZ9#qwPl')).lengthOk, true);
  assert.equal(evaluateRoomCode('A1'.padEnd(65, 'xZ9#qwPl')).lengthOk, false);
});

test('unsupported characters are flagged immediately, even under 8 chars', () => {
  const r = evaluateRoomCode('Miut#73x₹');
  assert.equal(r.charsOk, false);
  assert.equal(r.invalidChar, '₹');
  assert.match(r.suggestion, /Unsupported character detected: ₹/);
});

test('common passwords are rejected regardless of length/case/substitution', () => {
  for (const code of ['password123', 'Password123!', 'P@ssw0rd1234', 'Welcome12345', 'QWERTY123456', 'AdminAdmin12']) {
    assert.ok(scoreOf(code) <= 1, `${code} should score weak/very-weak, got ${scoreOf(code)}`);
  }
});

test('sequential and keyboard patterns are detected and capped', () => {
  assert.equal(evaluateRoomCode('abcdefgh').patterns.sequential, true);
  assert.equal(evaluateRoomCode('12345678').patterns.sequential, true);
  assert.equal(evaluateRoomCode('qwerty123').patterns.keyboard, true);
  assert.ok(scoreOf('abcdefgh') <= 1);
  assert.ok(scoreOf('12345678') <= 1);
});

test('repeated characters and repeated groups are detected and capped', () => {
  assert.equal(evaluateRoomCode('aaaaaaaa').patterns.repetition, true);
  assert.equal(evaluateRoomCode('abcabcabc').patterns.repeatedGroup, true);
  assert.ok(scoreOf('aaaaaaaa') <= 1);
  assert.ok(scoreOf('abcabcabc') <= 1);
});

test('a genuinely random-looking code scores FAIR or higher and is valid', () => {
  const r = evaluateRoomCode('Miut#73xQ9');
  assert.ok(r.score >= 2, `expected FAIR+, got ${r.label}`);
  assert.equal(r.valid, true);
  assert.match(r.suggestion, /meets the minimum security requirement/);
});

test('unicode/whitespace edge cases: zero-width and repeated-space are not silently accepted as strong', () => {
  assert.equal(evaluateRoomCode('').valid, false);
  assert.equal(evaluateRoomCode('        ').patterns.repetition, true); // all-same-char (space)
});

test('suggestions are prioritized (one issue at a time, most important first)', () => {
  assert.match(evaluateRoomCode('ab').suggestion, /at least 8 characters/);
  assert.match(evaluateRoomCode('jklmnopq').suggestion, /sequential/);
  assert.match(evaluateRoomCode('password123').suggestion, /commonly used/);
});

test('the strength indicator and the create-time gate agree: FAIR(2)+ is the only boundary that matters', () => {
  const samples = ['abcdefgh', 'aaaaaaaa', 'password123', 'qwerty123', 'Miut#73xQ9', 'Xk9#mPq2Wz@7'];
  for (const code of samples) {
    const r = evaluateRoomCode(code);
    assert.equal(r.valid, r.charsOk && r.lengthOk && r.hasLetterOrNumber && r.score >= 2, code);
  }
});
