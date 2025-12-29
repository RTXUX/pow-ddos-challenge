/*
 * Search worker.
 *
 * Each worker walks its own arithmetic progression through the nonce space
 * (start = index, step = worker count), so N workers cover N disjoint sets
 * with no coordination and no duplicated work.
 *
 * Running here rather than on the main thread matters for more than
 * responsiveness: browsers throttle timers and promise jobs in backgrounded
 * tabs far harder than they throttle workers. A check driven from the main
 * thread can simply fail to finish because the user switched tabs.
 */
'use strict';

importScripts('/__pow/pow-core.js');

var BATCH = 20000;      // attempts between progress reports
var stopped = false;

self.onmessage = function (ev) {
  var msg = ev.data || {};

  if (msg.cmd === 'stop') {
    stopped = true;
    return;
  }

  if (msg.cmd !== 'solve') return;

  stopped = false;
  var nonce = msg.start >>> 0;
  var total = 0;

  // Yielding via setTimeout(0) between batches keeps the worker's own message
  // queue live, so a 'stop' from the main thread is acted on promptly instead
  // of after the whole search.
  function step() {
    if (stopped) return;

    var res = self.POWCore.search(msg.rid, msg.bits, nonce, msg.stride, BATCH);
    total += res.tried;

    if (res.nonce !== null) {
      self.postMessage({ type: 'found', nonce: res.nonce, tried: total });
      return;
    }
    if (res.exhausted) {
      self.postMessage({ type: 'exhausted', tried: total });
      return;
    }

    nonce = res.next;
    self.postMessage({ type: 'progress', tried: total });
    setTimeout(step, 0);
  }

  step();
};
