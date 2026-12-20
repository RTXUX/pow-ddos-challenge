# SHA-256 proof-of-work gate for nginx Lua

nginx asks a client to solve a SHA-256 puzzle before serving a protected
request. A browser solves it locally and reloads the page. An
[API client](#programmatic-clients) receives a JSON challenge and can retry
its original request after verification.

**[Deployment guide](DEPLOYMENT.md)** · Install the gate on an existing nginx
site, configure policies by path, verify a rollout, and roll back changes.

## Choose a policy

Use **`session`** for pages where one solve should cover a visit. Use
**[`cerberus`](#cerberus-policy)** when clients should repeat the work
after a fixed number of requests or when too many unanswered challenges
should temporarily block an IP prefix.

| Default behavior | `session` (default) | `cerberus` |
|---|---|---|
| Access per solve | Unlimited requests for 24 hours | 8 requests or 1 hour, whichever comes first |
| Baseline without a route override | 20 bits | 8 bits |
| Cookie binding | IPv4 /24 or IPv6 /64, configurable | Exact client IP, User-Agent and Accept-Language |
| Higher difficulty on another route | Requires a stronger proof | Requires a stronger proof without spending a use |
| Wrong solution | Can retry the same challenge | Must fetch a new challenge |
| Blocking for unanswered challenges | Disabled | 24 hours after exceeding 128 pending challenges |
| Server-side approval counter | None | Shared across workers on one nginx instance |

Use [`$pow_required_bits`](#per-route-difficulty) to set the cost of a
solve by path. Use [`$pow_profile`](#named-profiles) to give paths separate
cookies, request budgets and blocklists. A stronger proof covers easier
routes within the same profile.

### How a request passes the gate

1. The guard selects the profile and skips bypassed paths. Cerberus checks
   the blocklist before accepting any cookie. A blocked prefix gets HTTP
   403 or a closed connection if `drop` is enabled.
2. The guard checks the cookie's signature, lifetime, client binding and
   solved difficulty. If they pass, Cerberus atomically spends one use
   from the approval. nginx admits the request only if a use was available.
3. A client that needs a proof receives HTTP 503 with a challenge page or
   JSON, subject to rate and pending limits. The client searches for a
   nonce that gives the requested number of leading zero bits.
4. The client POSTs the challenge and nonce to the supplied `verify_url`.
   nginx checks the signature, freshness, replay state and proof. Success
   returns HTTP 204 with a signed cookie. The client then retries the request.

Both policies limit challenge issuance and verification separately. By
default each profile allows **10 challenges and 30 verification attempts
per minute** per IPv4 /24 or IPv6 /64. Exceeding either limit returns
HTTP 429 with `Retry-After`. A 429 adds no pending charge. Cerberus uses
separate, configurable prefixes for blocking.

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

### 2. Declare the shared zones

Both policies require these three zones in the nginx `http` block. If any
profile uses Cerberus, also declare its [three additional zones](#cerberus-policy).

```nginx
lua_shared_dict pow_rate  10m;
lua_shared_dict pow_nonce 10m;
lua_shared_dict pow_stats  1m;
```

Keep rate counters, replay markers and statistics in separate zones so a
burst of entries in one cannot evict entries in another.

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
validated during startup. In this [deployment example](DEPLOYMENT.md),
most paths use Cerberus. Articles get a 30-minute session and reports get
their own two-use approvals. For the bundle, pass the same options to
`dofile("/opt/pow/pow_ddos_challenge.lua").init` as in [Single file](#single-file).

```nginx
# http context
init_by_lua_block {
    require("pow").init {
        secret_file = "/etc/nginx/pow.key",
        policy = "cerberus",
        difficulty_bits = 20,
        profiles = {
            articles = { policy = "session", expire = 1800 },
            reports = { access_per_approval = 2, max_pending = 32 },
        },
    }
}

map $uri $pow_profile {
    default       default;
    ~^/articles/  articles;
    ~^/reports/   reports;
}
```

Alternatively, put `set $pow_profile default;` in the server and
`set $pow_profile reports;` inside a protected location. Call `guard()` as
usual. An undefined variable selects `default`. Unknown names fail closed.
Names start with a lowercase letter and contain up to 48 lowercase letters,
digits, hyphens or underscores. Select profiles using trusted nginx rules.

Locations using one profile share approvals, blocks and limits. Different
profiles use separate signing keys, cookie names, rate budgets, counters and
blocklists within the same shared memory zones. Named cookies have a suffix
such as `pow_session-reports`. Query `/__pow/status?profile=reports` for
that profile's counters. Keep the status location restricted.

The browser submits to the verification URL in the page. Programmatic
clients must use the returned `verify_url`, including any `?profile=reports`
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

Each extra bit doubles the expected work. With the two maps above, all
four routes below share the `default` profile.

| Example request | Required bits | Expected attempts | Relative work |
|---|---:|---:|---:|
| `/` | 20 | 1,048,576 | 1× |
| `/search?q=nginx` | 22 | 4,194,304 | 4× |
| `/api/items` | 23 | 8,388,608 | 8× |
| `/downloads/file` | 24 | 16,777,216 | 16× |

Suppose a client solves 20 bits at `/` and has seven uses left after
the page reload. Opening `/downloads/file` triggers a **step-up** to 24
bits. The challenge leaves all seven uses available on 20-bit routes.
Repeated requests for that same step-up with the active approval count
as one pending charge during the pending window.

Solving the 24-bit challenge gives the browser a fresh eight-use approval
that covers all four routes. The download retry spends its first use.
The verifier checks the signed difficulty from the original challenge,
regardless of the map value at `/__pow/verify`.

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
| `difficulty_bits` | 8–28 | `20` for session, `8` for Cerberus | Baseline leading zero bits |
| `expire` | 60–2592000 | `86400` | Session lifetime, from the moment of solving |
| `rate_limit` | 1–100000 | `10` | Challenges per IPv4 /24 or IPv6 /64 per minute |
| `verify_limit` | 1–100000 | `30` | Verification attempts per IPv4 /24 or IPv6 /64 per minute |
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
(`48691fd`). Both policies use this project's SHA-256 solver, HMAC,
verification endpoint and cookie names. Cerberus BLAKE3 proofs and JWTs
are incompatible.

Keep the existing three zones and add these declarations. The sizes are
examples.

```nginx
# http context
lua_shared_dict pow_pending  10m;
lua_shared_dict pow_block     2m;
lua_shared_dict pow_approval 20m;
```

### Approvals and pending challenges

An **approval** belongs to a client. Its signed `s2` cookie identifies the
approval and solved difficulty. The exact resolved IP, User-Agent and
Accept-Language must stay the same from challenge through verification
and later requests. Each admitted request spends one use, including
guarded scripts, images and background API calls. When the budget runs
out or the approval expires, the client needs a fresh proof.

The **pending count** belongs to an IP prefix. Issuing a challenge adds
one charge, subject to [step-up deduplication](#per-route-difficulty).
A correct answer clears the corresponding charge once. An unanswered
challenge or wrong solution leaves the charge in the pending window.

By default, a prefix can accumulate 128 pending charges in a one-hour
window. The **129th charge** immediately blocks the prefix for 24 hours.
The block applies to verification and to guarded requests even when the
client has an active approval. Bypassed paths and unguarded locations
remain accessible. The default blocking prefixes are IPv4 /32 and IPv6 /64.

### Cerberus settings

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

The variable name in `difficulty_var` omits `$`. Only positive decimal
integers in signed 64-bit range can raise the target. The maximum applies
last. A block-only location checks the blocklist without spending an
approval or requiring a challenge.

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

Try 20 bits for general traffic and 22–24 for expensive API routes.
On session routes without an explicit difficulty, `adaptive` can raise
the cost when challenge traffic increases.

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

- **`prefix`** (default) — IPv4 /24, IPv6 /64. A client can change addresses
  within the same prefix and keep its session. Moving to a different
  prefix requires a fresh proof.
- **`exact`** — full address. Tighter, and it will re-challenge mobile users
  repeatedly.
- **`none`** — no binding. Rate limiting still counts per network prefix
  regardless of this setting.

## Programmatic clients

An API request with `Accept: application/json` receives a challenge like this.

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
`bits` zero bits. Submit the answer to the returned `verify_url`, preserving
the profile query string if present. This example uses the default profile.

```sh
curl -X POST https://example.com/__pow/verify \
     -H 'Content-Type: application/json' \
     -d '{"challenge":"c1....","nonce":"0004a1f2"}'
```

A `204` carries the cookie. Send it when retrying the original request.
Each challenge can be redeemed only once.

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

## Limitations

Proof of work raises the CPU cost of collecting pages at scale. Automated
clients can still solve challenges and distribute the work across hosts.
Header checks cannot establish that a client is human. A copied cookie
can still work for a client that matches its binding. Keep application
authentication, authorization and request filtering in place.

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
