'use strict';
// A bulk find-and-replace over the CSS once deleted whole rules and the closing brace of a @media block, which pushed
// toasts, modals, message animations etc. INSIDE a desktop-only media query (so they vanished on phones). These tests make
// that class of damage fail loudly.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const read = p => fs.readFileSync(path.join(__dirname, '..', p), 'utf8');

const stripComments = s => s.replace(/\/\*[\s\S]*?\*\//g, '');
const stripStrings  = s => s.replace(/'(?:\\.|[^'\\\n])*'|"(?:\\.|[^"\\\n])*"/g, '""');
const clean = s => stripStrings(stripComments(s));

/** selectors of rules at nesting depth 0 (top level), and of those inside each @media/@supports block */
function scan(css) {
  css = clean(css);
  const top = new Set(), nested = [];
  let depth = 0, buf = '', stack = [];
  for (const ch of css) {
    if (ch === '{') { const sel = buf.trim().replace(/\s+/g, ' '); if (depth === 0) top.add(sel); else nested.push(stack.join(' > ') + ' > ' + sel); stack.push(sel); depth++; buf = ''; }
    else if (ch === '}') { depth--; stack.pop(); buf = ''; }
    else if (ch === ';' && depth === 0) buf = '';
    else buf += ch;
  }
  return { top, nested, depthEnd: depth };
}
const styleOf = html => (html.match(/<style[^>]*>([\s\S]*?)<\/style>/g) || []).join('\n').replace(/<\/?style[^>]*>/g, '');

test('every stylesheet is brace-balanced', () => {
  const files = ['src/styles/style.css', ...fs.readdirSync(path.join(__dirname, '..', 'src/pages')).filter(f => f.endsWith('.html')).map(f => 'src/pages/' + f)];
  for (const f of files) {
    const css = f.endsWith('.css') ? read(f) : styleOf(read(f));
    assert.equal(scan(css).depthEnd, 0, f + ' has unbalanced braces');
  }
});

test('critical app rules are TOP-LEVEL (not swallowed by a @media block) and still exist', () => {
  const { top, nested } = scan(read('src/styles/style.css'));
  for (const sel of ['.screen', '.sidebar', '.msg-wrapper', '.toast', '.modal,.ann-glass-pop', '.msg-meta', '.voice-record-bar',
                     '.msg-context-menu.visible', '.msg-wrapper.sent.consecutive .msg-bubble', '.msg-wrapper.received.consecutive .msg-bubble',
                     '.media-fallback', '.msg-select-bar.active', '.msa-btn', '.chunk-retry:active', '@keyframes msg-in', '@keyframes msg-in-s', '@keyframes glass-in']) {
    assert.ok(top.has(sel), `${sel} must be a top-level rule`);
  }
  // nothing but media-query-appropriate rules may live inside the desktop-hover query
  const inHover = nested.filter(n => n.startsWith('@media (hover:hover) and (pointer:fine) > '));
  assert.ok(!inHover.some(n => /@keyframes|\.toast$|\.modal,|\.media-fallback/.test(n)), 'app rules were pushed inside the desktop-only @media (hover:hover) block');
});

test('shared marketing-page chrome survives (.nlogo, .piico, .toc-title live in their own rules)', () => {
  for (const [f, sel] of [['landing', '.nlogo'], ['landing', '.piico'], ['about', '.nlogo'], ['privacy', '.toc-title'], ['privacy', '.nlogo'], ['terms', '.nlogo']]) {
    const { top } = scan(styleOf(read(`src/pages/${f}.html`)));
    assert.ok(top.has(sel), `${f}.html lost its ${sel} rule`);
  }
});
