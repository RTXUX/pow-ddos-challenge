/*
 * Challenge page controller.
 *
 * Fans the nonce space out across a pool of workers, reports progress, and
 * submits the first solution found. Everything here is about not stranding a
 * real user: a bounded number of attempts, a watchdog that gives up before
 * the challenge expires rather than after, and an explicit end state instead
 * of an endless reload loop.
 */
const meta = (name) => {
  const el = document.querySelector(`meta[name="${name}"]`);
  return el ? el.content : null;
};

const CHALLENGE = meta('pow-challenge');
const BITS      = parseInt(meta('pow-bits'), 10);
const WINDOW    = parseInt(meta('pow-window'), 10);
const RID       = CHALLENGE ? CHALLENGE.split('.')[3] : null;

const VERIFY_URL  = meta('pow-verify') || '/__pow/verify';
const WORKER_URL  = '/__pow/pow-worker.js';
const CORE_URL    = '/__pow/pow-core.js';
const MAX_WORKERS = 8;
const MAX_TRIES   = 3;
const TRIES_KEY   = 'pow-tries';

// Give up at 80% of the server's window. Submitting after expiry earns a 403
// and a fresh reload, which is the loop that makes a site unreachable at high
// difficulty; stopping early costs one round trip instead.
const DEADLINE_FRACTION = 0.8;

const $ = (id) => document.getElementById(id);
const setMsg  = (s) => { const e = $('msg');  if (e) e.textContent = s; };
const setStat = (s) => { const e = $('stat'); if (e) e.textContent = s; };
const setFill = (f) => {
  const e = $('fill');
  if (e) e.style.width = Math.max(0, Math.min(100, f * 100)).toFixed(1) + '%';
};

/* sessionStorage throws outright in some privacy configurations. */
const tries = {
  get() {
    try { return parseInt(sessionStorage.getItem(TRIES_KEY) || '0', 10) || 0; }
    catch { return 0; }
  },
  bump() {
    try { sessionStorage.setItem(TRIES_KEY, String(this.get() + 1)); } catch {}
  },
  clear() {
    try { sessionStorage.removeItem(TRIES_KEY); } catch {}
  },
};

function stop(message, detail) {
  const spin = $('spin');
  if (spin) spin.classList.add('stopped');
  setMsg(message);
  setStat(detail || '');
  setFill(0);
}

function fmt(n) {
  return n.toLocaleString(undefined, { maximumFractionDigits: 0 });
}

/* ------------------------------------------------------------------ */

function solveWithWorkers(count) {
  return new Promise((resolve, reject) => {
    let workers;
    try {
      workers = Array.from({ length: count }, () => new Worker(WORKER_URL));
    } catch (err) {
      (workers || []).forEach((w) => w.terminate());
      reject(Object.assign(new Error('worker-unavailable'), { cause: err }));
      return;
    }

    const tried = new Array(count).fill(0);
    const started = performance.now();
    const expected = Math.pow(2, BITS);
    let settled = false;

    const cleanup = () => {
      clearInterval(ticker);
      workers.forEach((w) => { try { w.terminate(); } catch {} });
    };

    const finish = (fn, arg) => {
      if (settled) return;
      settled = true;
      cleanup();
      fn(arg);
    };

    const ticker = setInterval(() => {
      const total = tried.reduce((a, b) => a + b, 0);
      const secs = (performance.now() - started) / 1000;

      if (secs > WINDOW * DEADLINE_FRACTION) {
        finish(reject, new Error('deadline'));
        return;
      }

      setFill(total / expected);
      setStat(`${fmt(total)} attempts · ${fmt(total / Math.max(secs, 0.001))}/s`);
    }, 200);

    workers.forEach((w, i) => {
      w.onmessage = (ev) => {
        const m = ev.data;
        if (m.type === 'progress') {
          tried[i] = m.tried;
        } else if (m.type === 'found') {
          tried[i] = m.tried;
          finish(resolve, {
            nonce: m.nonce,
            tried: tried.reduce((a, b) => a + b, 0),
            ms: Math.round(performance.now() - started),
          });
        } else if (m.type === 'exhausted') {
          finish(reject, new Error('exhausted'));
        }
      };
      w.onerror = () => finish(reject, new Error('worker-error'));
      w.postMessage({ cmd: 'solve', rid: RID, bits: BITS, start: i, stride: count });
    });
  });
}

/*
 * Fallback for environments where workers cannot be created. Loads the same
 * core rather than carrying a second copy of the hash, and yields between
 * batches so the tab stays interactive.
 */
function loadCore() {
  if (self.POWCore) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const s = document.createElement('script');
    s.src = CORE_URL;
    s.onload = resolve;
    s.onerror = () => reject(new Error('core-load-failed'));
    document.head.appendChild(s);
  });
}

async function solveOnMainThread() {
  await loadCore();

  const started = performance.now();
  const expected = Math.pow(2, BITS);
  let nonce = 0;
  let total = 0;

  for (;;) {
    const res = self.POWCore.search(RID, BITS, nonce, 1, 4000);
    total += res.tried;

    if (res.nonce !== null) {
      return { nonce: res.nonce, tried: total, ms: Math.round(performance.now() - started) };
    }
    if (res.exhausted) throw new Error('exhausted');

    const secs = (performance.now() - started) / 1000;
    if (secs > WINDOW * DEADLINE_FRACTION) throw new Error('deadline');

    nonce = res.next;
    setFill(total / expected);
    setStat(`${fmt(total)} attempts · ${fmt(total / Math.max(secs, 0.001))}/s`);
    await new Promise((r) => setTimeout(r, 0));
  }
}

/* ------------------------------------------------------------------ */

async function submit(solution) {
  setMsg('Submitting…');

  const res = await fetch(VERIFY_URL, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      challenge: CHALLENGE,
      nonce: solution.nonce,
      ms: solution.ms,
    }),
  });

  if (res.status === 204) {
    tries.clear();
    setMsg('Done. Loading the page…');
    setFill(1);
    const spin = $('spin');
    if (spin) spin.classList.add('done');
    setTimeout(() => location.reload(), 300);
    return;
  }

  if (res.status === 429) {
    const wait = parseInt(res.headers.get('Retry-After') || '60', 10);
    stop(`Too many attempts. Retrying in ${wait}s.`);
    setTimeout(() => location.reload(), wait * 1000);
    return;
  }

  const body = await res.json().catch(() => ({}));
  if (body.retry && tries.get() < MAX_TRIES) {
    tries.bump();
    setMsg('Getting a new challenge…');
    setTimeout(() => location.reload(), 500);
    return;
  }

  stop('Verification failed.', body.error || `HTTP ${res.status}`);
}

async function main() {
  if (!CHALLENGE || !RID || !Number.isFinite(BITS)) {
    stop('This page did not load correctly.', 'missing challenge');
    return;
  }

  // The counter is what turns a persistent failure -- an address that keeps
  // changing, a clock far out of step -- into a message instead of a reload
  // loop burning the visitor's battery.
  if (tries.get() >= MAX_TRIES) {
    stop('Could not complete the security check.',
         'Reload to try again, or contact the site owner.');
    tries.clear();
    return;
  }

  const cores = Math.min(navigator.hardwareConcurrency || 2, MAX_WORKERS);
  setMsg(`Working… (${cores} thread${cores > 1 ? 's' : ''})`);

  let solution;
  try {
    solution = await solveWithWorkers(cores);
  } catch (err) {
    if (err.message === 'deadline' || err.message === 'exhausted') {
      tries.bump();
      setMsg('Taking too long. Getting a new challenge…');
      setTimeout(() => location.reload(), 500);
      return;
    }
    try {
      setMsg('Working… (single thread)');
      solution = await solveOnMainThread();
    } catch (err2) {
      if (err2.message === 'deadline' || err2.message === 'exhausted') {
        tries.bump();
        setTimeout(() => location.reload(), 500);
        return;
      }
      stop('Could not complete the security check.', err2.message);
      return;
    }
  }

  try {
    await submit(solution);
  } catch (err) {
    stop('Could not reach the server.', err.message);
  }
}

main();
