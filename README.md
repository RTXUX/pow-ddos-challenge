# SHA-256 proof-of-work gate for nginx Lua

Puts a computational price on unauthenticated requests. A client that wants a
session solves a short proof-of-work in the browser; the server signs the
challenge, verifies the answer, and issues a cookie. No third party, no
tracking, no CAPTCHA.

```
GET /article
  |
  +- URI on the bypass list? ------------------- yes -> pass through
  +- valid __Host-pow cookie? ------------------ yes -> pass through
  +- issue budget exhausted? ------------------- yes -> 429, empty body
  |
  +- browser navigation -> 503 + challenge page (~1.5 KB)
     other client       -> 503 + JSON {"error":"pow_required", ...}
        |
        | workers search rid||nonce for a hash with N leading zero bits
        v
POST /__pow/verify  {"challenge": "...", "nonce": "1a2b3c4d"}
  |
  +- verify budget, field shapes, signature, freshness
  +- claim the challenge id atomically (single use)
  +- check the hash
  |
  +- 204 + Set-Cookie: __Host-pow=...
```

## Requirements

Use OpenResty 1.21 or newer with its bundled `resty.sha256`, `resty.random`
and `cjson.safe`, or the stock `ghcr.io/u-sb/nginx:1.31.11` image. On that
image the gate uses LuaJIT FFI with nginx's OpenSSL symbols and
`libjson-c.so.5`. No additional packages are needed. Keep the default
`include /etc/nginx/modules-enabled/*.conf;` in the main context, or load
NDK followed by HTTP Lua as in `t/nginx-stock.conf`.

## Installation

Two shapes, same code. The split tree is the source of truth;
`pow_ddos_challenge.lua` is generated from it by `make bundle`, and both are
covered by the same integration suite.

### Single file

```sh
install -D pow_ddos_challenge.lua /opt/pow/pow_ddos_challenge.lua
```

That is the whole install — the solver, worker and stylesheet are embedded and
served from memory, so there is nothing else on disk. The file dispatches on
the nginx phase it runs in, so it needs no `lua_package_path` and no `require`:

```nginx
init_by_lua_file /opt/pow/pow_ddos_challenge.lua;

location = /__pow/verify { content_by_lua_file /opt/pow/pow_ddos_challenge.lua; }
location /__pow/         { content_by_lua_file /opt/pow/pow_ddos_challenge.lua; }
location / {
    access_by_lua_file /opt/pow/pow_ddos_challenge.lua;
    proxy_pass http://backend;
}
```

It also works as an ordinary module if you prefer explicit calls:

```nginx
lua_package_path "/opt/pow/?.lua;;";
init_by_lua_block   { require("pow_ddos_challenge").init()  }
access_by_lua_block { require("pow_ddos_challenge").guard() }
```

Embedded assets keep their long-lived cache headers and gain an ETag, so they
are still fetched once per client rather than once per challenge. Rebuild after
any change to `lib/` or `assets/`; `make check-bundle` fails if the file has
fallen behind.

### Split tree

```sh
install -d /opt/pow
cp -r lib assets /opt/pow/
```

nginx serves the assets directly, which is what you want while developing:

```nginx
include mime.types;   # without it .js is served as octet-stream and
                      # browsers refuse to execute the module script

lua_package_path "/opt/pow/lib/?.lua;/opt/pow/lib/?/init.lua;;";
init_by_lua_block { require("pow").init() }

location /__pow/         { alias /opt/pow/assets/; }
location = /__pow/verify { content_by_lua_block { require("pow").verify() } }
location / {
    access_by_lua_block { require("pow").guard() }
    proxy_pass http://backend;
}
```

### Either way

Adapt `nginx.conf.example`. Four things are easy to get wrong, and each one
leaves the gate looking operational while providing nothing:

### 1. Declare the environment variables

nginx does not pass the environment to worker processes — only `TZ` survives.
Exporting `POW_SECRET` in a shell or a systemd unit is **not** enough. Without
these declarations in the **main** context, `os.getenv` returns nil in the
workers and startup aborts:

```nginx
env POW_SECRET;
env POW_DIFFICULTY_BITS;
env POW_EXPIRE;
# ... one line per variable you set
```

### 2. Declare three separate shared zones

```nginx
lua_shared_dict pow_rate  10m;
lua_shared_dict pow_nonce 10m;
lua_shared_dict pow_stats  1m;
```

Sharing one zone means a burst of challenge ids evicts the rate counters
through LRU, and rate limiting switches itself off — silently, because
eviction is not an error.

### 3. Attach the guard to the locations you mean to protect

Putting `access_by_lua_block` at server level catches
`/.well-known/acme-challenge/` — breaking certificate renewal — and your health
check, taking the backend out of rotation on a 503. Both are on the bypass
list, but anything else you rely on is not.

### 4. Raise the log level

```nginx
error_log /var/log/nginx/error.log notice;
```

The default is `error`, which hides everything this module reports.

## Configuration

| Variable | Range | Default | Notes |
|---|---|---|---|
| `POW_SECRET` | ≥ 32 bytes | **required** | Startup aborts without it |
| `POW_DIFFICULTY_BITS` | 8–28 | `20` | Leading zero bits; each step doubles the cost |
| `POW_EXPIRE` | 60–2592000 | `86400` | Session lifetime, from the moment of solving |
| `POW_RATE_LIMIT` | 1–100000 | `10` | Challenges issued per identity per minute |
| `POW_VERIFY_LIMIT` | 1–100000 | `30` | Verification attempts per identity per minute |
| `POW_PROXY_MODE` | `direct`/`proxy`/`cloudflare` | `direct` | Where the client address comes from |
| `POW_TRUSTED_PROXIES` | CIDR list, or `cloudflare` | empty | Required by both proxy modes |
| `POW_XFF_DEPTH` | 1–8 | `1` | Trusted hops, counted from the right |
| `POW_BIND_MODE` | `prefix`/`exact`/`none` | `prefix` | Granularity of session binding |
| `POW_FAIL_MODE` | `open`/`closed` | `closed` | Behaviour when a shared zone fails |
| `POW_COOKIE_SECURE` | `auto`/`on`/`off` | `auto` | `auto` follows the scheme, honouring `X-Forwarded-Proto` from a trusted proxy |
| `POW_BYPASS_PATTERN` | Lua pattern | empty | Extra paths to leave ungated |
| `POW_ADAPTIVE` | `on`/`off` | `off` | Raise difficulty automatically under load |
| `POW_ADAPTIVE_THRESHOLD` | 1–1000000 | `50` | Issues per second before difficulty climbs |

Values that parse but sit out of range are clamped and logged. Values that do
not parse fall back to the default. Configurations that cannot be made safe —
a missing secret, a proxy mode with no trusted list, an unparsable CIDR entry —
abort startup rather than degrade.

## Choosing a difficulty

Run `make bench` on hardware comparable to your visitors'. Measured on a
16-core desktop (Node 22 / V8, the same engine as Chrome), 8 workers:

| bits | attempts | this machine | ~10× slower device | expiry window |
|---|---|---|---|---|
| 16 | 65k | 2 ms | 18 ms | 60 s |
| 18 | 262k | 7 ms | 72 ms | 60 s |
| 20 | 1.0M | 29 ms | 289 ms | 60 s |
| 22 | 4.2M | 116 ms | 1.2 s | 68 s |
| 24 | 16.8M | 463 ms | 4.6 s | 269 s |
| 26 | 67M | 1.9 s | 18.5 s | 1074 s |
| 28 | 268M | 7.4 s | 74 s | 1800 s |

Single-threaded throughput is about 4.5M attempts/sec. The expiry window is
derived from the difficulty, so it always leaves room for a slow device — but
past roughly 24 bits the wait becomes the visible cost of visiting the site.

Rough guidance: `20` for general traffic, `22`–`24` for an API or while under
pressure. Prefer turning on `POW_ADAPTIVE` over setting a high fixed
difficulty; it charges more only when there is actually a flood.

## Running behind a proxy

Both proxy modes require `POW_TRUSTED_PROXIES`, and the module refuses to
start without it. The check is on the immediate peer: a forwarded header is
only honoured when `remote_addr` is inside the trusted list.

```nginx
env POW_PROXY_MODE;      # proxy
env POW_TRUSTED_PROXIES; # 10.0.0.0/8
env POW_XFF_DEPTH;       # 1
```

`X-Forwarded-For` is read **from the right**. Proxies append, so with one
trusted hop the last entry is the address your proxy wrote and everything to
its left was supplied by the client. Reading the leftmost entry — the usual
mistake — means the client names its own address, which defeats rate limiting
and session binding together.

For Cloudflare, `POW_TRUSTED_PROXIES=cloudflare` loads the published ranges
from `lib/pow/cidr/cloudflare.lua`. **Refresh it on a schedule** with
`tools/update-cf-ips.sh`: a stale list either stops trusting real edge nodes
(collapsing every visitor into one rate-limit bucket) or keeps trusting a range
Cloudflare has released.

## Session binding

`POW_BIND_MODE` decides what a session is tied to.

- **`prefix`** (default) — IPv4 /24, IPv6 /64. A phone moving between Wi-Fi and
  LTE, or any IPv6 host with privacy extensions, keeps its session. The cost is
  that a shared NAT shares one.
- **`exact`** — full address. Tighter, and it will re-challenge mobile users
  repeatedly.
- **`none`** — no binding. Rate limiting still counts per network prefix
  regardless of this setting.

## Programmatic clients

Anything that does not ask for `text/html` gets JSON instead of a page:

```json
{
  "error": "pow_required",
  "challenge": "c1.1800000000.20.k3Jd0aXbQ1zR.hR2n8QpLm4vTx7Yc0dFgA",
  "bits": 20,
  "expires_in": 60,
  "verify_url": "/__pow/verify",
  "hash": "sha256(rid .. nonce)",
  "nonce": "8 lowercase hex characters"
}
```

The `rid` is the fourth dot-separated field of the challenge. Find an
8-character lowercase-hex nonce such that `sha256(rid || nonce)` starts with
`bits` zero bits, then:

```sh
curl -X POST https://example.com/__pow/verify \
     -H 'Content-Type: application/json' \
     -d '{"challenge":"c1....","nonce":"0004a1f2"}'
```

A `204` carries the session cookie. Challenges are single-use.

## Operations

Events are logged with a fixed field order:

```
[PoW] ISSUED ip=203.0.113.7 bits=20 rid=k3Jd0aXbQ1zR signals=no_accept_language uri=/
[PoW] VERIFIED ip=203.0.113.7 bits=20 rid=k3Jd0aXbQ1zR age=3 ms=142
[PoW] RATE_LIMITED ip=203.0.113.7 count=10.4 limit=10 uri=/
[PoW] INVALID_CHALLENGE ip=203.0.113.7 reason=bad_signature
[PoW] REPLAY ip=203.0.113.7 rid=k3Jd0aXbQ1zR
[PoW] WRONG_SOLUTION ip=203.0.113.7 rid=k3Jd0aXbQ1zR nonce=00000000 bits=20
```

`ISSUED` and `VERIFIED` are INFO; everything else is NOTICE.

`/__pow/status` reports counters and zone occupancy — restrict it by address.
Watch `free_space`: a zone that is filling starts evicting, and eviction is
not an error.

Sizing: roughly 10 MB per 100k challenge ids in flight, and per 100k active
identities. Challenge ids expire with their window.

## Testing

```sh
make test              # everything, both install shapes
make test-unit         # Lua: crypto vectors, parsers, formats, config
make test-js           # solver against Node's reference SHA-256
make test-integration  # full request cycle against a real nginx
make test-bundle       # the same cycle against the single file
make bundle            # regenerate pow_ddos_challenge.lua
make check-bundle      # fail if the single file is out of date
make bench             # solver throughput on this machine
make test-stock RUNTIME=docker  # stock u-sb nginx, requires Python 3 on host
```

Except for the optional stock image test driver, everything runs in containers; nothing needs to be installed on the host
beyond `podman` (or `docker`, via `RUNTIME=docker`). The integration suite
starts a real nginx and solves every challenge for real, including the
configurations that are supposed to refuse to start.

Current coverage: 311 unit assertions, 29 solver assertions, and 87 end-to-end
assertions run twice — once against the split tree, once against the bundle.
A module that fails to bundle fails the build rather than surfacing later in
production.

## What this does and does not do

It makes unauthenticated traffic cost CPU. That is effective against volume:
scrapers, credential-stuffing sweeps, layer-7 floods, bulk collection. Each
identity pays once per session lifetime.

It is **not**:

- **A defence against a determined targeted attacker.** A botnet of 100k hosts
  pays 100k times and gets 100k sessions. That is inherent to the scheme; the
  only lever is a shorter `POW_EXPIRE`, which costs real users too.
- **Bot detection.** The header heuristics adjust difficulty by a few bits and
  never block. Client-side fingerprinting is collected for logging only and has
  no effect on verification — an attacker controls that code, so treating it as
  a control would be theatre.
- **A WAF.** It gates access; it does not inspect what passes through.
- **Protection against a stolen session cookie.** Binding to a TLS channel
  would be needed for that.

## Design notes

Choices that are load-bearing, and what goes wrong without them:

**Sessions expire from when the work was done.** The token carries its own
issue time. Deriving it from a global time bucket instead gives every client a
random fraction of the configured lifetime and expires everyone simultaneously
at each boundary — a self-inflicted traffic spike, once per period.

**The proof-of-work input is `rid || nonce`, not the whole challenge.** `rid` is
72 bits of single-use randomness, so binding the work to it is equally strong,
while keeping the hashed message at 20 bytes — inside one 64-byte SHA-256
block. One compression call per attempt instead of two.

**The solver is plain JavaScript in workers.** `crypto.subtle` does not exist
outside a secure context, and its async interface puts a promise job between
every hash, capping throughput around 10–50k attempts/sec. This runs about
100× that, which is the difference between 24 bits being usable and not.

**Signatures are checked before freshness.** Deciding whether a challenge has
expired from an unverified timestamp both leaks and mislabels.

**Challenge ids are claimed atomically, before the hash is computed.** A
get/set pair with verification in between lets concurrent duplicates through.
Claiming first also stops a flood from occupying workers with repeated work on
one challenge; a wrong answer releases the claim so an honest client is not
charged a whole challenge for one mistake.

**Blocked responses are small.** The challenge page is about 1.5 KB and the
styles, solver and worker are immutable static files fetched once per client.
A 10 KB page answering a 200-byte request turns the gate into a 50× outbound
amplifier — the defence funding the attack. Rate-limited responses have no
body at all.

**Unsafe configurations abort startup.** A missing secret, a proxy mode with no
trusted list, an unparsable CIDR entry. The alternative is a gate that appears
to work while anyone who can read the source can mint sessions.


## License

MIT.
