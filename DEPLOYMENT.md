# Deploy the proof-of-work gate on nginx

This guide adds the bundled gate to an existing HTTPS reverse proxy. It uses
nginx configuration and a private key file. The same configuration works
with OpenResty and compatible nginx builds with Lua enabled.

Start on a staging hostname or one low-traffic location. A new browser should
receive a challenge, solve it, and reach the origin on reload. Keep a copy
of the current nginx configuration and bundle for rollback.

## 1. Check the runtime and install the bundle

- Use OpenResty or nginx with the HTTP Lua module, LuaJIT and
  `lua-resty-core`. For dynamic modules, enable NDK before HTTP Lua using
  your distribution's module configuration. Skip this if already loaded.
- Check the [runtime dependencies](README.md#requirements). The usual
  Lua modules are `resty.sha256`, `resty.random` and `cjson.safe`. A custom
  nginx build may need those packages installed separately.
- Reserve `/__pow/` for the gate. Identify the locations that currently
  serve protected content, including any separate API or regex locations.
  Restrict direct access to the origin so clients must pass through nginx.

Run these commands from the project root with permission to write the
destination directories. Adjust paths for your installation.

```sh
install -d -m 0755 /opt/pow
install -m 0644 pow_ddos_challenge.lua /opt/pow/pow_ddos_challenge.lua
```

The bundle includes the browser scripts and styles. If you maintain a split
installation, follow the [split-tree instructions](README.md#split-tree)
and deploy `lib/` and `assets/` from the same revision. Use `require("pow")`
consistently for that installation and serve the assets by alias. The
handlers below use the bundle's `require("pow.init")`.

Supply **at least 32 random bytes** through a secret manager or a local file
readable by the nginx master. For a new installation on Linux, the following
creates a key and refuses to overwrite an existing one.

```sh
install -d -m 0700 /etc/nginx/pow
(umask 077; set -C; head -c 32 /dev/urandom > /etc/nginx/pow/secret)
```

Keep the key outside the web root and source control. Preserve the exact
bytes across deployments. Changing even a trailing newline invalidates
outstanding challenges and cookies.

## 2. Configure policies in the existing `http` block

Add the following once. Merge the Lua initialization into any existing
`init_by_lua_block`. The six shared zones below total 53 MiB. Adjust them
to suit the number of active clients and outstanding challenges.

```nginx
lua_shared_dict pow_rate     10m;
lua_shared_dict pow_nonce    10m;
lua_shared_dict pow_stats     1m;
lua_shared_dict pow_pending  10m;
lua_shared_dict pow_block     2m;
lua_shared_dict pow_approval 20m;

init_by_lua_block {
    dofile("/opt/pow/pow_ddos_challenge.lua").init {
        secret_file = "/etc/nginx/pow/secret",
        policy = "cerberus",
        difficulty_bits = 20,
        max_difficulty_bits = 24,
        access_per_approval = 8,
        approval_ttl = 3600,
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

map $uri $pow_required_bits {
    default          20;
    ~^/search        22;
    ~^/api/          23;
    ~^/downloads/    24;
}
```

Use **`$pow_required_bits`** to change the work required while sharing a
budget. Use **`$pow_profile`** to separate cookies, approvals, rate limits
and blocklists. Profiles inherit explicitly configured top-level settings.

| Request | Profile | Bits | Access after solving |
|---|---|---:|---|
| `/` | default | 20 | 8 requests within one hour |
| `/search?q=nginx` | default | 22 | Same default budget at sufficient difficulty |
| `/api/items` | default | 23 | Same default budget at sufficient difficulty |
| `/downloads/file` | default | 24 | Same default budget at sufficient difficulty |
| `/articles/intro` | articles | 20 | 30-minute session |
| `/reports/daily` | reports | 20 | 2 requests within one hour |

A 20-bit approval still works at `/` while a 24-bit challenge is pending.
A successful step-up issues a new approval. The browser reload spends its
first use. The example caps Cerberus challenges at 24 bits. Raise
`max_difficulty_bits` as well if you want a higher target, up to 28.
See [difficulty precedence](README.md#per-route-difficulty) and
[policy settings](README.md#cerberus-policy) before tuning the limits.

### If another proxy handles client connections

The default assumes `remote_addr` identifies the client. If it identifies
a load balancer instead, configure the trusted hops before enabling blocks.
For example, add these fields to the initialization table for one trusted
proxy that appends the client address to `X-Forwarded-For`. Replace the
example address with your proxy's actual source address.

```lua
proxy_mode = "proxy",
trusted_proxies = "192.0.2.10/32",
xff_depth = 1,
```

Have the TLS terminator overwrite `X-Forwarded-Proto` with the external
scheme. If nginx already resolves the client with its real IP module,
check the resulting `remote_addr` before enabling a second lookup.
Temporarily enable `info` logging and confirm that requests from two
different networks have distinct client addresses in the `ISSUED` logs. Otherwise many
visitors may share a single block or rate budget.

### If you run multiple replicas

Keep challenge issuance, verification and subsequent
requests on the same nginx instance. Workers share local memory. Independent
instances have separate approval, replay and block state even with the same key.

## 3. Connect the HTTPS virtual host

Merge these locations into your existing TLS `server`. Replace
`http://backend` with the site's current upstream. If a location already
exists, keep its proxy headers and application settings and add the guard
there. Repeat the guard in every other protected location that nginx can
select. A URI map alone does not run the guard.

```nginx
location = /__pow/verify {
    content_by_lua_block { require("pow.init").verify() }
}

location ^~ /__pow/ {
    content_by_lua_block { require("pow.init").asset() }
}

location = /healthz {
    return 204;
}

location / {
    access_by_lua_block { require("pow.init").guard() }
    proxy_pass http://backend;
}
```

The example health check confirms nginx is answering. Keep an existing
upstream readiness check if the load balancer also needs to test the origin.
The guard skips `/.well-known/`, `/__pow/`, robots, favicon and matching
sitemap paths. Review any additional public paths before rollout.

Every guarded request can spend an approval, including images, scripts
and background API calls. Check the browser's network panel for a typical
page load. Give public static assets their own unguarded location or size
the budget to cover the requests that need protection.

Keep the verification POST body, query string and `Set-Cookie` header
intact through intermediate proxies. A named profile uses a URL such as
`/__pow/verify?profile=reports`. Preserve the gate's 503 body and
`Cache-Control: no-store`. Disable shared caching, automatic retries and
custom error pages for challenge responses. Only solver assets should
receive long-lived public caching.

Optionally add this **separate server inside `http`** for local monitoring.
Choose an unused port. Keep this listener off public ingress.

```nginx
server {
    listen 127.0.0.1:9081;
    location = /__pow/status {
        content_by_lua_block { require("pow.init").status() }
    }
    location / { return 404; }
}
```

## 4. Validate and roll out

Use the nginx binary, prefix and configuration path used by your running
service. Substitute `openresty` if that is your executable. Use your service
manager's reload action or the [nginx reload command](https://nginx.org/en/docs/control.html).

```sh
nginx -t && nginx -s reload
```

Check the error log after reload. At `notice` level, expect a
`[PoW] ready: profile=` line for each profile. A successful syntax test
alone does not establish that Lua initialization or an HTTP request works.

Replace the hostname below. These requests deliberately send no cookies.
Run the checks once on staging. Repeated unsolved challenges count against
the pending limit and can trigger a block.

```sh
site=https://example.com
curl -sS -o /dev/null -w 'health %{http_code}\n' "$site/healthz"
curl -sS -I "$site/__pow/pow.js?v=2"
for path in / /search /api/items /downloads/file /articles/intro /reports/daily; do
    printf '\n%s\n' "$path"
    curl -sS -H 'Accept: application/json' -D - "$site$path"
done
```

Expect **204** on health, **200** with a JavaScript content type on the
solver, and **503** with a JSON `error` of `pow_required` on protected routes. Compare
`X-PoW-Bits` with the table above. Check that the last two responses include
the correct profile in `verify_url`.

In a fresh browser session, open a protected page that exists on the origin.
In the network panel, confirm the verification POST returns **204** with
a cookie and the reloaded page reaches the origin. Then visit a harder
route and check that it asks for more work. For API clients, follow the
[JSON verification flow](README.md#programmatic-clients) and retry the
original request only after a successful solve.

If monitoring is enabled, run these on the nginx host.

```sh
curl -fsS http://127.0.0.1:9081/__pow/status
curl -fsS 'http://127.0.0.1:9081/__pow/status?profile=reports'
```

Compare `issued`, `verified`, `passed`, `blocked` and `rate_limited` by
profile. Watch zone `free_space` and investigate any `store_failure`.
Expand coverage gradually after confirming legitimate clients reach the origin.

## 5. Troubleshooting and rollback

| Symptom | Check first |
|---|---|
| Unknown Lua directive or startup failure | Module loading order, required Lua libraries, key permissions and all six zone declarations |
| Unexpected origin response without a challenge | Test without cookies. Check the selected location, built-in bypass paths and any cache in front of nginx |
| Repeated solves | Check cookie delivery, instance affinity and the verification URL. Cerberus also requires stable client IP, User-Agent and Accept-Language |
| 403 with `BLOCKED` or many clients receiving 429 | Check proxy trust and client grouping before raising limits. Use a separate health endpoint |
| 500 from the guard | Check for unknown profile names or a nonempty `$pow_required_bits` outside the integer range 8–28 |
| 503 with `unavailable` | Check shared memory capacity and the error log for allocation failures |

To roll back, restore the saved nginx configuration and matching bundle,
keep the previous key if still trusted, then test and reload. Check the
logs and repeat the health and origin checks. On a first deployment,
restoring the previous configuration removes the gate. Confirm any
pre-existing access controls remain in place.

A graceful reload can retain compatible shared zones and existing blocks.
A full restart clears in-memory approvals, replay markers and blocks.
Plan key rotation separately because it forces every client to solve again.
