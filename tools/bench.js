/*
 * Measures solver throughput on this machine and prints what each difficulty
 * setting would cost a visitor.
 *
 * Run: node tools/bench.js   (or: make bench)
 *
 * The point is to replace guessed numbers with measured ones. A difficulty
 * table copied from a native miner's performance will happily recommend a
 * setting at which real browsers cannot finish inside the expiry window.
 */
'use strict';

const path = require('path');
const os = require('os');
const { POWCore } = require(path.join(__dirname, '..', 'assets', 'pow-core.js'));

const SAMPLE = 400000;
const RID = 'BenchmarkRid';

function measure() {
  POWCore.search(RID, 32, 0, 1, 50000);           // warm up the JIT
  const t0 = process.hrtime.bigint();
  POWCore.search(RID, 32, 0, 1, SAMPLE);          // 32 bits: never hits
  return SAMPLE / (Number(process.hrtime.bigint() - t0) / 1e9);
}

const runs = [measure(), measure(), measure()];
const perCore = Math.max(...runs);

// The floor the module uses to size expiry windows, kept in step with
// FLOOR_HASHES_PER_SEC in lib/pow/challenge.lua.
const ASSUMED_FLOOR = 250000;

function fmtTime(secs) {
  if (secs < 1) return `${(secs * 1000).toFixed(0)} ms`;
  if (secs < 90) return `${secs.toFixed(1)} s`;
  return `${(secs / 60).toFixed(1)} min`;
}

function window(bits) {
  return Math.max(60, Math.min(1800, Math.ceil((Math.pow(2, bits) / ASSUMED_FLOOR) * 4)));
}

const cores = os.cpus().length;
const pool = Math.min(cores, 8);

console.log(`host          ${os.type()} ${os.arch()}, ${cores} logical cores`);
console.log(`node          ${process.version}`);
console.log(`per core      ${(perCore / 1e6).toFixed(2)}M attempts/sec`);
console.log(`worker pool   ${pool} (capped at 8)`);
console.log(`pool total    ${((perCore * pool) / 1e6).toFixed(2)}M attempts/sec`);
console.log();
console.log('Expected solve time. "weak device" assumes one tenth of this');
console.log('machine, which is roughly a budget phone several years old.');
console.log();
console.log('  bits   expected attempts   this machine   weak device   window');
console.log('  ----   -----------------   ------------   -----------   ------');

for (let bits = 12; bits <= 28; bits += 2) {
  const attempts = Math.pow(2, bits);
  const here = attempts / (perCore * pool);
  const weak = attempts / (perCore * pool / 10);
  const w = window(bits);
  const flag = weak > w ? '  <-- exceeds the window on a weak device' : '';

  console.log(
    `  ${String(bits).padStart(4)}   ${attempts.toLocaleString().padStart(17)}   ` +
    `${fmtTime(here).padStart(12)}   ${fmtTime(weak).padStart(11)}   ` +
    `${String(w).padStart(4)}s${flag}`
  );
}

console.log();
console.log('Pick the highest difficulty whose weak-device time stays well');
console.log('inside the window. Anything past that point locks out the slowest');
console.log('real visitors before it inconveniences anyone else.');
