/*
 * Loaded via `nomodule`, so this runs only in browsers that cannot execute
 * the ES-module solver.
 *
 * Without it such a browser silently ignores the module script and sits on a
 * spinner forever, with nothing on screen explaining why.
 */
(function () {
  'use strict';
  var msg = document.getElementById('msg');
  var spin = document.getElementById('spin');
  if (spin) spin.className = 'spinner stopped';
  if (msg) {
    msg.textContent =
      'This browser is too old to complete the security check. ' +
      'Please update it, or use a different browser.';
  }
})();
