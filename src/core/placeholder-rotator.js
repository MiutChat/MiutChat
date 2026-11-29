/* Miut · placeholder-rotator.js
   Cycles the placeholder text on inputs that have data-placeholders set.
   Extracted from inline script to comply with CSP script-src 'self'.
   The timer only runs while the input is actually on screen and the tab is visible
   (modern-web-guidance: efficient-background-processing). */

(function () {
  'use strict';

  const reduceMotion = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)');

  function startRotatingPlaceholder(input) {
    let list;
    try { list = JSON.parse(input.dataset.placeholders || '[]'); } catch { return; }
    if (!Array.isArray(list) || !list.length) return;
    let idx = 0;
    let timer = null;
    let onScreen = false;

    function swap() {
      idx = (idx + 1) % list.length;
      input.placeholder = list[idx];
      input.classList.remove('ph-fade');
    }

    function rotate() {
      if (document.activeElement === input || input.value) return;
      if (reduceMotion && reduceMotion.matches) { swap(); return; }
      input.classList.add('ph-fade');
      setTimeout(swap, 400);
    }

    function sync() {
      const shouldRun = onScreen && !document.hidden;
      if (shouldRun && timer === null) timer = setInterval(rotate, 2200);
      else if (!shouldRun && timer !== null) { clearInterval(timer); timer = null; }
    }

    document.addEventListener('visibilitychange', sync);
    if ('IntersectionObserver' in window) {
      new IntersectionObserver(entries => {
        onScreen = entries[entries.length - 1].isIntersecting;
        sync();
      }).observe(input);
    } else {
      onScreen = true;
      sync();
    }
  }

  function init() {
    document.querySelectorAll('[data-placeholders]').forEach(startRotatingPlaceholder);
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    init();
  }
})();
