'use strict';
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const read = (...p) => fs.readFileSync(path.join(root, ...p), 'utf8');
const app = read('src', 'app', 'app.js');
const css = read('src', 'styles', 'style.css');
const html = read('src', 'index.html');

const slice = name => app.slice(app.indexOf(`/* ${name}-BEGIN */`), app.indexOf(`/* ${name}-END */`));
const spoiler = new Function(slice('SPOILER') + '\nreturn { _spoilerize, maskSpoilers };')();
const look = new Function(slice('APPEARANCE') + '\nreturn { TEXT_SCALES, _textSizeOf, _liteOn };')();

test('spoilers wrap ||text|| in one fixed, accessible tag', () => {
  const out = spoiler._spoilerize('hello ||secret|| world');
  assert.equal(out, 'hello <span class="msg-spoiler" role="button" tabindex="0" aria-label="Spoiler, activate to reveal">secret</span> world');
});

test('several spoilers on one line are independent', () => {
  const out = spoiler._spoilerize('||a|| and ||b||');
  assert.equal((out.match(/class="msg-spoiler"/g) || []).length, 2);
});

test('ordinary prose that happens to contain || is left alone', () => {
  for (const text of ['a || b || c', 'x || y', '|| spaced ||', '||', '||||', 'one || two', 'if (a||b) {}']) {
    assert.equal(spoiler._spoilerize(text), text, text);
  }
});

test('a spoiler never spans lines', () => {
  const text = '||first line\nsecond line||';
  assert.equal(spoiler._spoilerize(text), text);
});

test('formatting inside a spoiler is kept, and inline code is skipped', () => {
  assert.ok(spoiler._spoilerize('||<strong>bold</strong>||').includes('<strong>bold</strong></span>'));
  const code = '<code class="msg-inline-code">a||b||c</code>';
  assert.equal(spoiler._spoilerize(code), code);
  assert.ok(spoiler._spoilerize(code + ' ||hide||').includes('>hide</span>'));
});

test('input that was already escaped cannot become markup', () => {
  const out = spoiler._spoilerize('||&lt;img src=x onerror=alert(1)&gt;||');
  assert.ok(out.includes('&lt;img'));
  assert.ok(!/<img/.test(out));
  assert.equal((out.match(/<span/g) || []).length, 1);
});

test('spoiler matching stays fast on hostile input', () => {
  const start = Date.now();
  spoiler._spoilerize('||a '.repeat(30000));
  spoiler._spoilerize('|'.repeat(60000));
  spoiler._spoilerize(('||' + 'x'.repeat(50)).repeat(2000));
  assert.ok(Date.now() - start < 500);
});

test('masking replaces spoilers with a bounded block and leaves the rest', () => {
  assert.equal(spoiler.maskSpoilers('see ||the secret plan|| ok'), 'see \u25AE\u25AE\u25AE\u25AE\u25AE\u25AE\u25AE\u25AE ok');
  assert.equal(spoiler.maskSpoilers('||ab||'), '\u25AE\u25AE\u25AE');
  assert.equal(spoiler.maskSpoilers('no spoilers here'), 'no spoilers here');
  assert.ok(!spoiler.maskSpoilers('x ||hunter2|| y').includes('hunter2'));
});

test('the reply bar and quoted replies mask spoilers, and the formatter applies them', () => {
  assert.ok(app.includes('const shown = maskSpoilers(text);'));
  assert.ok(app.includes('const qShown = maskSpoilers(qText);'));
  assert.ok(app.includes('html = _spoilerize(html);'));
});

test('hidden spoilers use colour, not a filter, so Lite mode cannot reveal them', () => {
  const hidden = css.match(/\.msg-spoiler:not\(\.revealed\)\{([^}]*)\}/)[1];
  assert.ok(hidden.includes('color:transparent'));
  assert.ok(hidden.includes('user-select:none'));
  assert.ok(!/filter/.test(hidden));
});

test('text size: known sizes map to scales, anything else falls back to default', () => {
  assert.deepEqual(look.TEXT_SCALES, { sm: 0.92, md: 1, lg: 1.12, xl: 1.26 });
  assert.equal(look._textSizeOf({ textSize: 'xl' }), 'xl');
  for (const bad of [undefined, null, '', 'huge', 3, '__proto__', 'toString']) {
    assert.equal(look._textSizeOf({ textSize: bad }), 'md', String(bad));
  }
  assert.equal(look._textSizeOf(undefined), 'md');
});

test('lite mode: an explicit choice always wins over device hints', () => {
  const busy = { saveData: true, deviceMemory: 1, reducedTransparency: true };
  assert.equal(look._liteOn({ lite: false }, busy), false);
  assert.equal(look._liteOn({ lite: true }, {}), true);
});

test('lite mode: turns on by itself only for devices that ask for it or are low-end', () => {
  assert.equal(look._liteOn({}, { saveData: true }), true);
  assert.equal(look._liteOn({}, { reducedTransparency: true }), true);
  assert.equal(look._liteOn({}, { deviceMemory: 2 }), true);
  assert.equal(look._liteOn({}, { deviceMemory: 4 }), false);
  assert.equal(look._liteOn({}, {}), false);
  assert.equal(look._liteOn({}, undefined), false);
  assert.equal(look._liteOn(undefined, undefined), false);
});

function selectorsIn(block, prefix) {
  const out = new Set();
  for (const m of block.matchAll(/([^{}]+)\{[^{}]*\}/g)) {
    for (let sel of m[1].split(',')) {
      sel = sel.trim();
      if (!sel || sel.startsWith('*') || sel.includes('*::') || sel.startsWith('/*')) continue;
      out.add(prefix && sel.startsWith(prefix) ? sel.slice(prefix.length).trim() : sel);
    }
  }
  return out;
}

test('the lite-mode surface list is identical to the reduced-transparency list', () => {
  const start = css.indexOf('@media (prefers-reduced-transparency:reduce){');
  const media = css.slice(start + '@media (prefers-reduced-transparency:reduce){'.length, css.indexOf('\n}\n', start));
  const liteStart = css.indexOf(':root[data-lite] .sidebar');
  const liteEnd = css.indexOf(':root[data-lite] *,');
  const lite = css.slice(liteStart, liteEnd);
  const a = selectorsIn(media, '');
  const b = selectorsIn(lite, ':root[data-lite]');
  assert.deepEqual([...b].sort(), [...a].sort());
  assert.ok(a.size >= 15);
});

test('lite mode never touches the privacy protections', () => {
  const liteStart = css.indexOf('/* Lite mode (user setting');
  const liteEnd = css.indexOf(':root[data-lite]::view-transition-group');
  const rules = css.slice(css.indexOf(':root[data-lite] .sidebar'), liteEnd);
  assert.ok(!rules.includes('__ss_blur'));
  assert.ok(!rules.includes('data-sensitive'));
  assert.ok(!/filter\s*:\s*(?!none)/.test(rules.replace(/backdrop-filter:none/g, '')));
  assert.ok(css.slice(liteStart, liteEnd).includes('never touches #__ss_blur'));
});

test('message and input text both scale from one variable with an unchanged default', () => {
  assert.ok(css.includes('.msg-bubble{padding:10px 14px;border-radius:20px;font-family:var(--fmono),"Apple Color Emoji","Noto Color Emoji","Segoe UI Emoji";font-size:calc(.87rem * var(--text-scale,1))'));
  assert.ok(css.includes('font-size:calc(.87rem * var(--text-scale,1));line-height:1.55;max-height:120px'));
});

test('the settings panel exposes the new controls and they are wired', () => {
  assert.ok(html.includes('id="text-size-group"') && html.includes('id="lite-toggle"'));
  for (const size of ['sm', 'md', 'lg', 'xl']) assert.ok(html.includes(`data-size="${size}"`), size);
  assert.ok(app.includes("on('lite-toggle',          'change', () => setLiteMode($('lite-toggle').checked));"));
  assert.ok(app.includes("document.addEventListener('click', _onSpoilerClick, true);"));
  assert.ok(app.includes('applyAppearance();'));
  assert.ok(app.includes('_syncAppearanceControls();'));
});

test('lite mode also turns off view transitions', () => {
  assert.ok(app.includes("!document.documentElement.hasAttribute('data-lite') && vt.shouldUseViewTransition("));
});

test('the search shortcut needs a room and the search bar, and never steals other combos', () => {
  const fn = app.slice(app.indexOf('function _onSearchShortcut'), app.indexOf('\n}\n', app.indexOf('function _onSearchShortcut')) + 3);
  assert.ok(fn.includes('e.altKey || e.shiftKey'));
  assert.ok(fn.includes('!state.roomCode'));
  assert.ok(fn.includes("e.key.toLowerCase() !== 'k'"));
});
