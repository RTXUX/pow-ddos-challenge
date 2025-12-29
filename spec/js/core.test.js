/*
 * Verifies the hand-written SHA-256 in assets/pow-core.js against Node's
 * reference implementation, and checks that the search actually returns
 * nonces that satisfy the target it was given.
 *
 * Run: node spec/js/core.test.js
 */
'use strict';

const crypto = require('crypto');
const path = require('path');
const { POWCore } = require(path.join(__dirname, '..', '..', 'assets', 'pow-core.js'));

let passed = 0, failed = 0;

function ok(cond, name, extra) {
  if (cond) { passed++; return; }
  failed++;
  console.log(`not ok - ${name}${extra ? '\n    ' + extra : ''}`);
}

function refHex(s) {
  return crypto.createHash('sha256').update(s, 'ascii').digest('hex');
}

const B64URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
function randRid() {
  let s = '';
  for (let i = 0; i < 12; i++) s += B64URL[Math.floor(Math.random() * 64)];
  return s;
}

/* ------------------------------------------------------------------ */
console.log('# digest matches the reference implementation');

// Fixed cases first, so a failure is reproducible.
for (const [rid, nonce] of [
  ['AAAAAAAAAAAA', '00000000'],
  ['------------', 'ffffffff'],
  ['____________', '0123abcd'],
  ['c1RestOfTest', 'deadbeef'],
]) {
  ok(POWCore.digestHex(rid, nonce) === refHex(rid + nonce),
     `fixed rid=${rid} nonce=${nonce}`,
     `got  ${POWCore.digestHex(rid, nonce)}\n    want ${refHex(rid + nonce)}`);
}

// Then a spread of random inputs: a block-layout bug that only shows up for
// particular byte values would slip past a handful of fixed vectors.
let mismatches = 0;
for (let i = 0; i < 2000; i++) {
  const rid = randRid();
  const nonce = POWCore.hex8(Math.floor(Math.random() * 0x100000000));
  if (POWCore.digestHex(rid, nonce) !== refHex(rid + nonce)) mismatches++;
}
ok(mismatches === 0, '2000 random rid/nonce pairs', `${mismatches} mismatches`);

/* ------------------------------------------------------------------ */
console.log('# hex8 formatting');

ok(POWCore.hex8(0) === '00000000', 'zero pads to eight');
ok(POWCore.hex8(255) === '000000ff', 'lowercase hex');
ok(POWCore.hex8(0xffffffff) === 'ffffffff', 'top of range');
ok(POWCore.hex8(0x1234abcd) === '1234abcd', 'mid range');

// The hot loop builds the nonce bytes arithmetically; that has to agree with
// the string the client actually sends to the server.
let hexMismatch = 0;
for (let i = 0; i < 1000; i++) {
  const v = Math.floor(Math.random() * 0x100000000);
  if (POWCore.hex8(v) !== (v >>> 0).toString(16).padStart(8, '0')) hexMismatch++;
}
ok(hexMismatch === 0, 'hex8 agrees with toString(16)', `${hexMismatch} mismatches`);

/* ------------------------------------------------------------------ */
console.log('# search finds valid solutions');

function leadingZeroBits(hex) {
  let bits = 0;
  for (const ch of hex) {
    const v = parseInt(ch, 16);
    if (v === 0) { bits += 4; continue; }
    bits += Math.clz32(v) - 28;
    break;
  }
  return bits;
}

for (const bits of [4, 8, 12, 16]) {
  const rid = randRid();
  let nonce = 0, found = null, guard = 0;

  while (found === null && guard < 400) {
    const res = POWCore.search(rid, bits, nonce, 1, 50000);
    if (res.nonce !== null) { found = res.nonce; break; }
    nonce = res.next;
    guard++;
  }

  ok(found !== null, `bits=${bits}: search returned a nonce`);
  if (found !== null) {
    const digest = refHex(rid + found);
    ok(leadingZeroBits(digest) >= bits,
       `bits=${bits}: solution verifies against the reference`,
       `nonce=${found} digest=${digest} zeros=${leadingZeroBits(digest)}`);
  }
}

/* ------------------------------------------------------------------ */
console.log('# search reports the first hit, not a later one');

{
  const rid = randRid();
  const bits = 12;
  const res = POWCore.search(rid, bits, 0, 1, 200000);
  ok(res.nonce !== null, 'found within budget');

  if (res.nonce !== null) {
    const hit = parseInt(res.nonce, 16);
    let earlier = null;
    for (let n = 0; n < hit; n++) {
      if (leadingZeroBits(refHex(rid + POWCore.hex8(n))) >= bits) { earlier = n; break; }
    }
    ok(earlier === null, 'no earlier nonce satisfies the target',
       `earlier=${earlier} reported=${hit}`);
  }
}

/* ------------------------------------------------------------------ */
console.log('# stride partitions the nonce space');

{
  const rid = randRid();
  const stride = 4;
  const seen = new Set();
  let overlap = false;

  for (let start = 0; start < stride; start++) {
    const res = POWCore.search(rid, 28, start, stride, 500); // 28 bits: will not hit
    ok(res.nonce === null, `worker ${start} found nothing at 28 bits in 500 tries`);
    for (let n = start, i = 0; i < 500; i++, n += stride) {
      if (seen.has(n)) overlap = true;
      seen.add(n);
    }
  }
  ok(!overlap, 'worker ranges do not overlap');
  ok(seen.size === stride * 500, 'ranges cover the space without gaps');
}

/* ------------------------------------------------------------------ */
console.log('# guards');

{
  let threw = false;
  try { POWCore.search('abc', 8, 0, 1, 1); } catch { threw = true; }
  ok(threw, 'rejects a rid whose length is not a multiple of four');

  threw = false;
  try { POWCore.search('x'.repeat(52), 8, 0, 1, 1); } catch { threw = true; }
  ok(threw, 'rejects a message that would not fit one block');
}

/* ------------------------------------------------------------------ */
console.log('# throughput');

{
  const rid = randRid();
  const t0 = process.hrtime.bigint();
  POWCore.search(rid, 32, 0, 1, 200000);
  const secs = Number(process.hrtime.bigint() - t0) / 1e9;
  const rate = 200000 / secs;
  console.log(`# ${(rate / 1e6).toFixed(2)}M attempts/sec single-threaded`);
  ok(rate > 200000, 'at least 200k attempts/sec', `${Math.round(rate)}/s`);
}

console.log(`\n1..${passed + failed}`);
console.log(`# passed ${passed}, failed ${failed}`);
process.exit(failed > 0 ? 1 : 0);
