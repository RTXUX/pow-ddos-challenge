-- Entry points.
--
--   init()   -- init_by_lua_block, once per master start
--   guard()  -- access_by_lua_block on protected locations
--   verify() -- content_by_lua_block on /__pow/verify
--   status() -- optional content_by_lua_block for metrics

local json      = require "pow.json"
local config    = require "pow.config"
local store     = require "pow.store"
local identity  = require "pow.identity"
local challenge = require "pow.challenge"
local session   = require "pow.session"
local policy    = require "pow.policy"
local detect    = require "pow.detect"
local render    = require "pow.render"
local crypto    = require "pow.crypto"
local log       = require "pow.log"

-- Present only in the single-file build, where tools/build.lua embeds the
-- solver and stylesheet so that a monolith install is one file plus config.
-- In the split tree they are served from disk by an nginx alias and this is
-- absent.
local has_assets, ASSETS = pcall(require, "pow.assets")
if not has_assets then ASSETS = nil end

local M = {}

local MAX_BODY    = 2048
local ASSET_CACHE = "public, max-age=31536000, immutable"

-- Paths that must answer before a client can possibly hold a session.
-- Gating these is how certificate renewal silently stops working and how a
-- load balancer decides the whole backend is down.
local BYPASS = {
    "^/%.well%-known/",
    "^/__pow/",
    "^/robots%.txt$",
    "^/sitemap[%w%-_]*%.xml$",
    "^/favicon%.ico$",
}

--------------------------------------------------------------------------

local profiles

local function init_profile(cfg)
    local missing
    cfg.store, missing = store.new(cfg)
    if #missing > 0 then
        local examples = {}
        for _, name in ipairs(missing) do
            examples[#examples + 1] = "    lua_shared_dict " .. name .. " 10m;"
        end
        error("[PoW] missing lua_shared_dict zone(s): " ..
              table.concat(missing, ", ") ..
              "\n  Declare them in the http context, for example:\n" ..
              table.concat(examples, "\n"), 0)
    end

    ngx.log(ngx.NOTICE, "[PoW] ready: profile=", cfg.name,
        " policy=", cfg.policy, " bits=", cfg.difficulty_bits,
        " expire=", cfg.expire, " proxy_mode=", cfg.proxy_mode,
        " bind_mode=", cfg.policy == "cerberus" and "fingerprint" or cfg.bind_mode,
        " fail_mode=", cfg.fail_mode,
        " trusted_proxies=", #cfg.trusted,
        " adaptive=", tostring(cfg.policy == "session" and cfg.adaptive),
        " assets=", ASSETS and "embedded" or "on-disk")
end

function M.init(opts)
    local compiled = config.profiles(opts)
    for _, cfg in pairs(compiled) do init_profile(cfg) end
    profiles = compiled
    return profiles.default
end

local function profile(name)
    if not profiles then error("[PoW] call init() in init_by_lua_block") end
    if name == nil then name = "default" end
    return profiles[name]
end

function M.bypassed(cfg, uri)
    for i = 1, #BYPASS do
        if uri:find(BYPASS[i]) then return true end
    end
    if cfg.bypass_pattern and uri:find(cfg.bypass_pattern) then
        return true
    end
    return false
end

--------------------------------------------------------------------------

local function difficulty_for(cfg, headers)
    local extra, signals = detect.suspicion(headers)
    local adaptive = 0
    if cfg.adaptive then
        adaptive = cfg.store:adaptive_bits(cfg.adaptive_threshold)
    end
    local bits = cfg.difficulty_bits + extra + adaptive
    if bits > 28 then bits = 28 end
    if bits < 8  then bits = 8  end
    return bits, signals, adaptive
end

local function blocked(cfg)
    cfg.store:bump("blocked")
    if cfg.drop then return ngx.exit(444) end
    ngx.header[cfg.header_name] = "BLOCKED"
    return render.json(403, { error = "ip_blocked" })
end

local function issue_and_respond(cfg, id, headers, http_ok, required, step)
    local bits, signals, adaptive = required, {}, 0
    if not bits then bits, signals, adaptive = difficulty_for(cfg, headers) end

    local str, rid, window = challenge.issue(cfg, id.bind, bits)
    if not str then
        -- Weakening the id source instead would let an attacker precompute
        -- answers to challenges that have not been handed out yet.
        log.err("CSPRNG_UNAVAILABLE", { ip = id.ip })
        return render.plain(503, "Temporarily unavailable")
    end

    if cfg.policy == "cerberus" then
        local ok = cfg.store:pending(cfg, id.block_key, rid, window + 1, step)
        if ok == nil then return render.json(503, { error = "unavailable" }) end
        if not ok then
            log.notice("BLOCKED", { ip = id.ip, limit = cfg.max_pending })
            return blocked(cfg)
        end
        ngx.header[cfg.header_name] = "CHALLENGE"
    end

    cfg.store:record_issue()
    cfg.store:bump("issued")
    log.info("ISSUED", {
        ip       = id.ip,
        bits     = bits,
        rid      = rid,
        -- Both recorded so a difficulty that surprises someone reading the
        -- log can be traced to the heuristics or to load, not guessed at.
        signals  = #signals > 0 and table.concat(signals, ",") or nil,
        adaptive = adaptive > 0 and adaptive or nil,
        uri      = ngx.var.uri,
    })

    if http_ok and render.wants_html(headers) then
        return render.challenge_page(str, bits, window, cfg.verify_url)
    end
    return render.challenge_json(str, bits, window, cfg.verify_url)
end

--------------------------------------------------------------------------

function M.guard(route)
    local name = ngx.var.pow_profile
    local cfg = profile(name)
    if not cfg then
        log.err("UNKNOWN_PROFILE", { reason = name })
        return render.plain(500, "Unknown challenge profile")
    end

    local uri = ngx.var.uri or "/"
    if M.bypassed(cfg, uri) then return end

    local headers = ngx.req.get_headers()
    local id = identity.resolve(cfg, headers)

    route = route or {}
    if cfg.policy == "cerberus" then
        ngx.header[cfg.header_name] = "FAIL"
        if cfg.store:blocked(id.block_key) then return blocked(cfg) end
        if route.block_only then
            ngx.header[cfg.header_name] = "DISABLED"
            return
        end
    end

    local required, overridden = policy.difficulty(cfg, route, ngx.var)
    if not required then
        log.err("INVALID_REQUIRED_BITS", { uri = uri })
        return render.plain(500, "Invalid challenge difficulty")
    end
    local token, secure = session.read(cfg, headers, id.forwarded)
    local step
    if cfg.policy == "cerberus" then
        local passed
        passed, step = policy.access(cfg, token, id.bind, required)
        if passed then
            cfg.store:bump("passed")
            ngx.header[cfg.header_name] = "PASS"
            return
        end
        if token and not step then
            ngx.header["Set-Cookie"] = session.set_cookie(cfg, "", secure)
        end
    else
        -- Unmapped session routes retain their existing issue-time heuristics.
        if not overridden then required = nil end
        if token and session.verify(cfg, token, id.bind, nil, required) then
            cfg.store:bump("passed")
            return
        end
    end

    local allowed, count = cfg.store:rate_check("i", id.rate_key, cfg.rate_limit)
    if not allowed then
        cfg.store:bump("rate_limited")
        log.notice("RATE_LIMITED", {
            ip = id.ip, count = string.format("%.1f", count),
            limit = cfg.rate_limit, uri = uri,
        })
        return render.too_many(store.RATE_WINDOW)
    end

    local method = ngx.req.get_method()
    if method ~= "GET" and method ~= "HEAD" then
        -- Serving a challenge page here would discard the request body and
        -- then reload as a GET, quietly losing whatever the client sent.
        -- Answering with the challenge as data lets the caller solve it and
        -- replay the original request intact.
        return issue_and_respond(cfg, id, headers, false, required, step)
    end

    -- Any body on a challenged request has to be drained before the response,
    -- or the connection cannot be reused.
    ngx.req.discard_body()
    return issue_and_respond(cfg, id, headers, true, required, step)
end

--------------------------------------------------------------------------

local function read_json_body()
    ngx.req.read_body()

    if ngx.req.get_body_file() then
        return nil, "body_too_large"
    end
    local raw = ngx.req.get_body_data()
    if not raw or raw == "" then return nil, "empty_body" end
    if #raw > MAX_BODY then return nil, "body_too_large" end

    local body = json.decode(raw)
    if type(body) ~= "table" then return nil, "bad_json" end
    return body
end

function M.verify()
    -- This request has its own location. The query selects a candidate
    -- profile and its rate budget. The signature authenticates that choice.
    local cfg = profile(ngx.var.arg_profile)
    if not cfg then return render.json(400, { error = "unknown_profile" }) end

    local headers = ngx.req.get_headers()
    local id = identity.resolve(cfg, headers)
    if cfg.policy == "cerberus" then
        ngx.header[cfg.header_name] = "FAIL"
        if cfg.store:blocked(id.block_key) then return blocked(cfg) end
    end
    if ngx.req.get_method() ~= "POST" then
        return render.json(405, { error = "method_not_allowed" })
    end

    -- Checked first: everything below this line costs more than a counter
    -- increment, and the budget is separate from the issue budget so a client
    -- retrying a solution cannot lock itself out of being challenged.
    local allowed, count = cfg.store:rate_check("v", id.rate_key, cfg.verify_limit)
    if not allowed then
        cfg.store:bump("rate_limited")
        log.notice("RATE_LIMITED", {
            ip = id.ip, count = string.format("%.1f", count),
            limit = cfg.verify_limit, uri = "verify",
        })
        return render.too_many(store.RATE_WINDOW)
    end

    local body, berr = read_json_body()
    if not body then
        return render.json(400, { error = berr })
    end

    local info, reason = challenge.verify(cfg, body.challenge, id.bind)
    if not info then
        cfg.store:bump("invalid_challenge")
        log.notice("INVALID_CHALLENGE", { ip = id.ip, reason = reason })
        -- `expired` and `bad_signature` are both recoverable by fetching a
        -- fresh challenge; the client is told so rather than left looping.
        return render.json(403, {
            error = reason,
            retry = (reason == "expired" or reason == "bad_signature"),
        })
    end

    if cfg.max_difficulty_bits and info.bits > cfg.max_difficulty_bits then
        return render.json(403, { error = "difficulty", retry = true })
    end
    if not challenge.valid_nonce(body.nonce) then
        return render.json(400, { error = "bad_nonce" })
    end

    -- Claimed before the hash is computed, so a flood cannot occupy a worker
    -- with repeated work on one challenge. `add` is atomic: a get/set pair
    -- with verification in between lets concurrent duplicates both through.
    -- Cover the inclusive final second and any accepted clock skew.
    local lifetime = info.ts + challenge.window(info.bits) - ngx.time() + 1
    local claimed = cfg.store:claim(info.rid, math.max(1, lifetime))
    if claimed == nil then
        return render.json(503, { error = "unavailable" })
    end
    if not claimed then
        cfg.store:bump("replay")
        log.notice("REPLAY", { ip = id.ip, rid = info.rid })
        return render.json(403, { error = "replay", retry = true })
    end

    if not challenge.check_solution(info.rid, body.nonce, info.bits) then
        -- Cerberus burns a signed attempt even when the answer is wrong.
        if cfg.policy == "session" then cfg.store:release(info.rid) end
        cfg.store:bump("wrong_solution")
        log.notice("WRONG_SOLUTION", {
            ip = id.ip, rid = info.rid, nonce = body.nonce, bits = info.bits,
        })
        return render.json(403, { error = "wrong_solution", retry = true })
    end

    local secure = session.is_secure(cfg, headers, id.forwarded)
    local token
    if cfg.policy == "cerberus" then
        local tag
        token, tag = session.approve(cfg, id.bind, info)
        if not cfg.store:approve(cfg, id.block_key, info.rid, tag) then
            return render.json(503, { error = "unavailable" })
        end
        ngx.header[cfg.header_name] = "PASS"
    else
        token = session.issue(cfg, id.bind, nil, info.bits)
    end
    ngx.header["Set-Cookie"] = session.set_cookie(cfg, token, secure)
    ngx.header["Cache-Control"] = "no-store"

    cfg.store:bump("verified")
    log.info("VERIFIED", {
        ip   = id.ip,
        bits = info.bits,
        rid  = info.rid,
        age  = ngx.time() - info.ts,
        ms   = tonumber(body.ms) or nil,
    })

    ngx.status = 204
    return ngx.exit(204)
end

--------------------------------------------------------------------------

-- Content is fixed for the life of a build, so the tag can be derived from the
-- body once per worker and reused. Assets are the one thing every new client
-- fetches, which makes a conditional request worth supporting.
local function asset_etag(a)
    if not a.etag then
        a.etag = '"' .. crypto.b64url(crypto.sha256(a.body)):sub(1, 16) .. '"'
    end
    return a.etag
end

-- Serves the embedded solver assets. Used by the single-file build in place of
-- an nginx alias directive.
function M.asset()
    if not ASSETS then
        ngx.log(ngx.ERR, "[PoW] asset() was called but no assets are embedded. ",
                "Either serve the assets/ directory with an nginx alias, or ",
                "install the single-file build from `make bundle`.")
        return render.plain(500, "Assets not available")
    end

    local name = (ngx.var.uri or ""):match("^/__pow/([%w%._%-]+)$")
    local a = name and ASSETS[name]
    if not a then return render.plain(404, "Not found") end

    local etag = asset_etag(a)
    ngx.header["ETag"]                   = etag
    ngx.header["Cache-Control"]          = ASSET_CACHE
    ngx.header["X-Content-Type-Options"] = "nosniff"

    if ngx.var.http_if_none_match == etag then
        ngx.status = 304
        return ngx.exit(304)
    end

    ngx.status = 200
    ngx.header["Content-Type"] = a.type
    ngx.print(a.body)
    return ngx.exit(200)
end

--------------------------------------------------------------------------

-- Optional. Restrict it by address in nginx; it reports internal state.
function M.status()
    local cfg = profile(ngx.var.arg_profile)
    if not cfg then return render.json(400, { error = "unknown_profile" }) end
    local counters = cfg.store:counters()
    local health   = cfg.store:health()
    return render.json(200, { counters = counters, zones = health })
end

return M
