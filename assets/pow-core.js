/*
 * SHA-256 proof-of-work search.
 *
 * Written as a classic script assigning to `self.POWCore` so that one copy
 * serves both the worker (via importScripts) and the main-thread fallback.
 * Duplicating a hash implementation between two entry points is how the two
 * quietly stop agreeing with each other.
 *
 * Why not crypto.subtle:
 *
 *   - It does not exist outside a secure context, so a plain-HTTP origin
 *     could never complete the check at all.
 *   - digest() is async. One awaited call per attempt puts a promise job
 *     between every hash, and the promise machinery -- not SHA-256 -- becomes
 *     the bottleneck at roughly 10-50k attempts/sec. This runs 50-100x that.
 *
 * The message is `rid || nonce`: 12 + 8 = 20 bytes, which with padding fits a
 * single 64-byte block. One compression function call per attempt, and only
 * the two words holding the nonce are rewritten between attempts.
 */
(function (root) {
  'use strict';

  var K = new Uint32Array([
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
    0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
    0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
    0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
    0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
    0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
    0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
  ]);

  var W = new Uint32Array(64);

  // Nibble -> ASCII code for lowercase hex, so the hot loop never touches a
  // string. Must stay in step with Number.prototype.toString(16), which is
  // what produces the nonce actually sent to the server.
  var HEXC = new Uint8Array(16);
  for (var i = 0; i < 16; i++) HEXC[i] = i < 10 ? 48 + i : 87 + i;

  var NONCE_CHARS = 8;
  var LIMIT = 0x100000000; // nonce space; 8 hex characters

  function hex8(v) {
    var s = (v >>> 0).toString(16);
    return '00000000'.slice(s.length) + s;
  }

  /*
   * Lays out the single padded block for `rid || <8 hex chars>` and loads the
   * constant part into W. Returns the index of the first word the nonce
   * occupies.
   */
  function prime(rid) {
    var ridLen = rid.length;
    if (ridLen % 4 !== 0) throw new Error('rid length must be a multiple of 4');
    var total = ridLen + NONCE_CHARS;
    if (total > 55) throw new Error('message does not fit one block');

    for (var w = 0; w < 16; w++) W[w] = 0;
    for (var i = 0; i < ridLen; i++) {
      W[i >> 2] |= rid.charCodeAt(i) << (24 - 8 * (i & 3));
    }
    W[total >> 2] |= 0x80 << (24 - 8 * (total & 3));
    W[15] = total * 8;

    return ridLen >> 2;
  }

  /*
   * Searches nonces start, start+stride, start+2*stride, ... for at most
   * `maxIters` attempts.
   *
   * Only the first output word is reconstructed: difficulty is capped at 28
   * bits, so nothing beyond h0 can affect the verdict.
   */
  function search(rid, bits, start, stride, maxIters) {
    var nw = prime(rid);
    var shift = 32 - bits;
    var nonce = start >>> 0;
    var tried = 0;

    while (tried < maxIters) {
      if (nonce >= LIMIT) {
        return { nonce: null, tried: tried, next: nonce, exhausted: true };
      }

      W[nw] = (HEXC[(nonce >>> 28) & 15] << 24) |
              (HEXC[(nonce >>> 24) & 15] << 16) |
              (HEXC[(nonce >>> 20) & 15] << 8) |
               HEXC[(nonce >>> 16) & 15];
      W[nw + 1] = (HEXC[(nonce >>> 12) & 15] << 24) |
                  (HEXC[(nonce >>> 8) & 15] << 16) |
                  (HEXC[(nonce >>> 4) & 15] << 8) |
                   HEXC[nonce & 15];

      for (var t = 16; t < 64; t++) {
        var x = W[t - 15], y = W[t - 2];
        var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
        var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
        W[t] = (W[t - 16] + s0 + W[t - 7] + s1) | 0;
      }

      var a = 0x6a09e667, b = 0xbb67ae85, c = 0x3c6ef372, d = 0xa54ff53a,
          e = 0x510e527f, f = 0x9b05688c, g = 0x1f83d9ab, h = 0x5be0cd19;

      for (var r = 0; r < 64; r++) {
        var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
        var t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[r] + W[r]) | 0;
        var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
        var t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
        h = g; g = f; f = e; e = (d + t1) | 0;
        d = c; c = b; b = a; a = (t1 + t2) | 0;
      }

      tried++;

      if (((a + 0x6a09e667) >>> shift) === 0) {
        return { nonce: hex8(nonce), tried: tried, next: nonce + stride };
      }

      nonce += stride;
    }

    return { nonce: null, tried: tried, next: nonce };
  }

  /* Full digest, for self-test only. Never called in the hot path. */
  function digestHex(rid, nonceHex) {
    var msg = rid + nonceHex;
    var nw = prime(rid);
    W[nw] = (msg.charCodeAt(rid.length) << 24) | (msg.charCodeAt(rid.length + 1) << 16) |
            (msg.charCodeAt(rid.length + 2) << 8) | msg.charCodeAt(rid.length + 3);
    W[nw + 1] = (msg.charCodeAt(rid.length + 4) << 24) | (msg.charCodeAt(rid.length + 5) << 16) |
                (msg.charCodeAt(rid.length + 6) << 8) | msg.charCodeAt(rid.length + 7);

    for (var t = 16; t < 64; t++) {
      var x = W[t - 15], y = W[t - 2];
      var s0 = ((x >>> 7) | (x << 25)) ^ ((x >>> 18) | (x << 14)) ^ (x >>> 3);
      var s1 = ((y >>> 17) | (y << 15)) ^ ((y >>> 19) | (y << 13)) ^ (y >>> 10);
      W[t] = (W[t - 16] + s0 + W[t - 7] + s1) | 0;
    }

    var H = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
             0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19];
    var a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];

    for (var r = 0; r < 64; r++) {
      var S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      var t1 = (h + S1 + ((e & f) ^ (~e & g)) + K[r] + W[r]) | 0;
      var S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      var t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) | 0;
      h = g; g = f; f = e; e = (d + t1) | 0;
      d = c; c = b; b = a; a = (t1 + t2) | 0;
    }

    var out = [a, b, c, d, e, f, g, h], s = '';
    for (var i = 0; i < 8; i++) {
      s += ((out[i] + H[i]) >>> 0).toString(16).padStart(8, '0');
    }
    return s;
  }

  root.POWCore = { search: search, digestHex: digestHex, hex8: hex8 };
})(typeof self !== 'undefined' ? self : this);
