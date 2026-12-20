# SHA-256 proof-of-work gate for nginx Lua

Puts a computational price on unauthenticated requests. A client that wants a
session solves a short proof-of-work in the browser; the server signs the
challenge, verifies the answer, and issues a cookie. No third party, no
tracking, no CAPTCHA. For a request budget per solve and IP blocklisting,
see [Cerberus policy](#cerberus-policy).

**[Deployment guide](DEPLOYMENT.md)** · Install the gate on an existing nginx
site, configure policies by path, verify a rollout, and roll back changes.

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

The bundle embeds all solver assets. Pass its configuration once at startup.
The file handlers then dispatch by nginx phase.

```nginx
# http context
init_by_lua_block {
    dofile("/opt/pow/pow_ddos_challenge.lua").init {
        secret_file = "/etc/nginx/pow.key",
    }
}

# server context

location = /__pow/verify { content_by_lua_file /opt/pow/pow_ddos_challenge.lua; }
location /__pow/         { content_by_lua_file /opt/pow/pow_ddos_challenge.lua; }
location / {
    access_by_lua_file /opt/pow/pow_ddos_challenge.lua;
    proxy_pass http://backend;
}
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
init_by_lua_block {
    require("pow").init { secret_file = "/etc/nginx/pow.key" }
}

# server context

location /__pow/         { alias /opt/pow/assets/; }
location = /__pow/verify { content_by_lua_block { require("pow").verify() } }
location / {
    access_by_lua_block { require("pow").guard() }
    proxy_pass http://backend;
}
```

### Either way

See [nginx.conf.example](nginx.conf.example) for a complete example.

### 1. Configure the secret

Put at least 32 random bytes in a private file readable by the nginx master.
The gate reads the exact file contents at startup, including any newline.
Supply its path as `secret_file`, or pass `secret` directly from a Lua config.
The gate no longer reads environment variables. Migrate old settings into
the table passed to `init` and reload nginx. Replace the old bundle's
`init_by_lua_file` with the `init_by_lua_block` shown above.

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

Attach the guard to protected locations. The built-in bypass covers
`/.well-known/`, including ACME challenges. Give health checks their own
unguarded location so a challenge response cannot take the backend out of
rotation.

### 4. Raise the log level

```nginx
error_log /var/log/nginx/error.log notice;
```

The default is `error`, which hides everything this module reports.

## Configuration

### Named profiles

Top-level options configure `default`. Each entry in `profiles` inherits
those explicit options and can override them independently. Settings are
validated during startup. Use nginx `map` to select a profile by URI.

```nginx
# http context
init_by_lua_block {
    require("pow").init {
        secret_file = "/etc/nginx/pow.key",
        profiles = {
            api = { policy = "cerberus", access_per_approval = 2 },
            archive = { difficulty_bits = 22, expire = 600 },
        },
    }
}

map $uri $pow_profile {
    default       default;
    ~^/api/       api;
    ~^/archive/   archive;
}
```

Alternatively, put `set $pow_profile default;` in the server and
`set $pow_profile api;` inside a protected location. Call `guard()` as
usual. An undefined variable selects `default`. Unknown names fail closed.
Names start with a lowercase letter and contain up to 48 lowercase letters,
digits, hyphens or underscores. Select profiles using trusted nginx rules.

Locations using one profile share approvals, blocks and limits. Different
profiles use separate signing keys, cookie names, rate budgets, counters and
blocklists within the same shared memory zones. Named cookies have a suffix
such as `pow_session-api`. Query `/__pow/status?profile=api` for their counters.
Keep the status location restricted.

The browser submits to the verification URL in the page. Programmatic
clients must use the returned `verify_url`, including any `?profile=api`
query. Verification authenticates the profile through its signing key.
Deploy the updated browser script together with the server code.

### Per-route difficulty

Put this map in the nginx `http` context. Both policies read
`$pow_required_bits` automatically on each protected request.
Keep routes on the same profile to share approvals across difficulty levels.

```nginx
map $uri $pow_required_bits {
    default          20;
    ~^/search        22;
    ~^/api/          23;
    ~^/downloads/    24;
}
```

For example, a 20-bit cookie triggers a 22-bit challenge on `/search`
and remains valid at `/`. A 24-bit cookie satisfies all four routes in the
same profile. Verification uses the signed difficulty of the challenge
issued by the protected route, regardless of the map value at `/__pow/verify`.

A nonempty value sets the baseline directly, in the range 8–28. Invalid
values return HTTP 500. An empty or undefined variable uses the profile's
`difficulty_bits`. A literal `guard({ difficulty_bits = 16 })` takes
precedence over the map. The optional `difficulty_var` can then raise
the result, subject to the Cerberus profile's `max_difficulty_bits`.

On mapped routes the session policy uses the specified bits without
adding suspicion or adaptive adjustments. New stateless cookies (`s3`)
sign the solved difficulty. A legacy `s1` cookie needs a fresh solve on
a route with an explicit difficulty.

### Settings

| Option | Range | Default | Notes |
|---|---|---|---|
| `secret_file` or `secret` | ≥ 32 bytes | **required** | Specify one |
| `policy` | `session` or `cerberus` | `session` | Admission policy |
| `difficulty_bits` | 8–28 | `20` | Leading zero bits; each step doubles the cost |
| `expire` | 60–2592000 | `86400` | Session lifetime, from the moment of solving |
| `rate_limit` | 1–100000 | `10` | Challenges issued per identity per minute |
| `verify_limit` | 1–100000 | `30` | Verification attempts per identity per minute |
| `proxy_mode` | `direct`/`proxy`/`cloudflare` | `direct` | Where the client address comes from |
| `trusted_proxies` | CIDR list, or `cloudflare` | empty | Required by both proxy modes |
| `xff_depth` | 1–8 | `1` | Trusted hops, counted from the right |
| `bind_mode` | `prefix`/`exact`/`none` | `prefix` | Granularity of session binding |
| `fail_mode` | `open`/`closed` | `closed` | Behaviour when a shared zone fails |
| `cookie_secure` | `auto`/`on`/`off` | `auto` | `auto` follows the scheme, honouring `X-Forwarded-Proto` from a trusted proxy |
| `bypass_pattern` | Lua pattern | empty | Extra paths to leave ungated |
| `adaptive` | `on`/`off` | `off` | Raise difficulty automatically under load |
| `adaptive_threshold` | 1–1000000 | `50` | Issues per second before difficulty climbs |

For the default session policy, out-of-range numbers are clamped and logged. Values that do
not parse fall back to the default. Configurations that cannot be made safe —
a missing secret, a proxy mode with no trusted list, an unparsable CIDR entry —
abort startup rather than degrade.

## Cerberus policy

Set `policy = "cerberus"` to use the admission rules from Cerberus v0.6.0
(`48691fd`). The default `session` policy preserves the flow above. Both
policies use this project's SHA-256 solver, HMAC, verification endpoint,
and cookie names. Cerberus BLAKE3 proofs and JWTs are incompatible.

Keep the existing three zones and add these declarations. The sizes are
examples.

```nginx
# http context
lua_shared_dict pow_pending  10m;
lua_shared_dict pow_block     2m;
lua_shared_dict pow_approval 20m;
```

Each successful proof grants **eight protected requests within one hour**
by default. The first page reload spends one use. A signed `s2` cookie
identifies the approval and solved difficulty. Its fingerprint includes
the exact resolved IP, User-Agent and Accept-Language. Send the same values
on challenge, verification and subsequent requests. Switching policies
requires a new solve. The session settings `bind_mode`, `expire`,
header suspicion scoring and adaptive difficulty apply only to `session`.

An issued challenge counts against the client's IP prefix. A correct answer
retires one pending charge. A wrong answer consumes the challenge and leaves
the charge pending. When pending challenges **exceed** the limit, the prefix
is blocked immediately, including verification and requests with approvals.
The existing bypass list and unguarded locations stay outside this policy.
The issue and verification rate limits still apply independently. A 429
does not issue a challenge or increase the pending count.

| Option | Default in Cerberus mode | Meaning |
|---|---|---|
| `difficulty_bits` | 8 | Baseline in leading zero bits, 8–28 |
| `max_difficulty_bits` | 24 or the baseline if higher | Cap, baseline through 28 |
| `access_per_approval` | 8 | Positive request budget per solve |
| `approval_ttl` | 3600 | Approval and cookie lifetime in seconds |
| `max_pending` | 128 | Outstanding charges allowed per prefix |
| `pending_ttl` | 3600 | Pending window and step-up tracking time in seconds |
| `block_ttl` | 86400 | Block time in seconds |
| `v4_prefix` / `v6_prefix` | 32 / 64 | Block prefixes, 1–32 and 1–64 respectively |
| `drop` | `off` | `on` closes blocked requests with nginx 444, otherwise HTTP 403 |
| `header_name` | `X-Cerberus-Status` | Reports PASS, CHALLENGE, FAIL, BLOCKED or DISABLED |

TTL values accept 1–2592000 seconds. Invalid policy thresholds abort startup.
Cerberus counts two bits per difficulty unit. Multiply its settings by two
and keep them within the Lua solver's supported range. For example, a
Cerberus difficulty of 6 corresponds to 12 bits.

### Additional Cerberus location options

Use the following locations with either installation. The split tree uses
`require("pow")` and the bundle uses `require("pow.init")` after
`init_by_lua_block`. The example assumes an nginx `map` or another trusted
source sets `$risk_bits`.

```nginx
location /download/ {
    access_by_lua_block {
        require("pow").guard({ difficulty_bits = 12, difficulty_var = "risk_bits" })
    }
    proxy_pass http://backend;
}

location /public/ {
    access_by_lua_block { require("pow").guard({ block_only = true }) }
    proxy_pass http://backend;
}
```

The variable name in `difficulty_var` omits `$`. Only positive decimal integers in signed 64-bit
range can raise the target. The maximum applies last. An approval at or above
the target spends one use. A lower, active approval stays usable on easier
routes. Repeated challenges for the same approval and higher target incur
one pending charge during the pending window. A block-only location checks
the blocklist without spending an approval or requiring a challenge.

### State and capacity

All workers of **one nginx instance** share the counters. Route related
requests to the same instance. A full restart loses approvals and blocks.
Shared zones can survive a configuration reload. Size `pow_pending` for
prefix counters, outstanding challenges and repeated step-ups, `pow_block`
for blocked prefixes and `pow_approval` for live approval IDs. Check
`/__pow/status` for capacity and `store_failure`. In Cerberus mode, failure
to allocate policy state or a replay marker returns 503 even with
`fail_mode = "open"`. This prevents new entries from evicting live state.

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
pressure. Prefer turning on `adaptive` over setting a high fixed
difficulty; it charges more only when there is actually a flood.

## Running behind a proxy

Both proxy modes require `trusted_proxies`, and the module refuses to
start without it. The check is on the immediate peer: a forwarded header is
only honoured when `remote_addr` is inside the trusted list.

```lua
-- Inside the init table or a named profile
proxy_mode = "proxy",
trusted_proxies = "10.0.0.0/8",
xff_depth = 1,
```

`X-Forwarded-For` is read **from the right**. Proxies append, so with one
trusted hop the last entry is the address your proxy wrote and everything to
its left was supplied by the client. Reading the leftmost entry — the usual
mistake — means the client names its own address, which defeats rate limiting
and session binding together.

For Cloudflare, `trusted_proxies = "cloudflare"` loads the published ranges
from `lib/pow/cidr/cloudflare.lua`. **Refresh it on a schedule** with
`tools/update-cf-ips.sh`: a stale list either stops trusting real edge nodes
(collapsing every visitor into one rate-limit bucket) or keeps trusting a range
Cloudflare has released.

## Session binding (session policy)

`bind_mode` decides what a session is tied to.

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

The standard suite runs in containers with `podman` or `docker`
(via `RUNTIME=docker`). The integration suite
starts a real nginx and solves every challenge for real, including the
configurations that are supposed to refuse to start.

The optional stock-image suite uses two nginx workers and a random loopback
port. It checks the fallback dependencies, profile isolation, route maps,
real solves, concurrent approval spending, block and approval expiry, IPv4
and IPv6 prefixes, step-ups, replay rejection and connection drops. Run it after rebuilding the bundle.

## What this does and does not do

It makes unauthenticated traffic cost CPU. That is effective against volume:
scrapers, credential-stuffing sweeps, layer-7 floods, bulk collection. Under
the default policy each identity pays once per session lifetime. Cerberus
mode also limits the number of protected requests per solve.

It is **not**:

- **A defence against a determined targeted attacker.** A botnet of 100k hosts
  pays 100k times and gets 100k sessions. That is inherent to the scheme; the
  only lever is a shorter `expire`, which costs real users too.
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
one challenge. The default session policy releases the claim on a wrong
answer. Cerberus mode requires a fresh challenge.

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
