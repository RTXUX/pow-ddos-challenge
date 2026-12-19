-- Configuration loading and validation.
--
-- Runs once from init_by_lua. Every failure here is fatal: a proof-of-work
-- gate that starts with a broken configuration is worse than one that refuses
-- to start, because the failure mode is silent and looks like it is working.

local crypto = require "pow.crypto"
local ipaddr = require "pow.ipaddr"

local M = {}

local MIN_SECRET_BYTES = 32

-- Defaults live here rather than being scattered through `or` expressions, so
-- that the documented table and the code cannot drift apart.
local DEFAULTS = {
    policy             = "session",
    difficulty_bits    = 20,
    expire             = 86400,
    rate_limit         = 10,
    verify_limit       = 30,
    proxy_mode         = "direct",
    xff_depth          = 1,
    bind_mode          = "prefix",
    fail_mode          = "closed",
    cookie_secure      = "auto",
    adaptive           = false,
    adaptive_threshold = 50,
    dict_rate          = "pow_rate",
    dict_nonce         = "pow_nonce",
    dict_stats         = "pow_stats",
}

local BOUNDS = {
    difficulty_bits    = { 8, 28 },
    expire             = { 60, 2592000 },
    rate_limit         = { 1, 100000 },
    verify_limit       = { 1, 100000 },
    xff_depth          = { 1, 8 },
    adaptive_threshold = { 1, 1000000 },
}

local ENUMS = {
    policy        = { session = true, cerberus = true },
    drop          = { on = true, off = true },
    proxy_mode    = { direct = true, proxy = true, cloudflare = true },
    bind_mode     = { prefix = true, exact = true, none = true },
    fail_mode     = { open = true, closed = true },
    cookie_secure = { auto = true, on = true, off = true },
}

--------------------------------------------------------------------------

local function fatal(fmt, ...)
    error("[PoW] " .. string.format(fmt, ...), 0)
end

-- nil / NaN / "abc" all fall back to the default. Values that parse but sit
-- outside the supported range are clamped rather than defaulted, because an
-- operator who wrote POW_EXPIRE=99999999 meant "very long", not "one day".
local function clamp_int(raw, name, default)
    if raw == nil or raw == "" then return default end
    local v = tonumber(raw)
    if not v or v ~= v then
        ngx.log(ngx.WARN, "[PoW] ", name, "=", tostring(raw),
                          " is not a number, using ", default)
        return default
    end
    v = math.floor(v)
    local lo, hi = BOUNDS[name][1], BOUNDS[name][2]
    if v < lo then
        ngx.log(ngx.WARN, "[PoW] ", name, "=", v, " below minimum, clamped to ", lo)
        return lo
    end
    if v > hi then
        ngx.log(ngx.WARN, "[PoW] ", name, "=", v, " above maximum, clamped to ", hi)
        return hi
    end
    return v
end

local function pick_enum(raw, name, default)
    if raw == nil or raw == "" then return default end
    raw = raw:lower()
    if not ENUMS[name][raw] then
        local allowed = {}
        for k in pairs(ENUMS[name]) do allowed[#allowed + 1] = k end
        table.sort(allowed)
        fatal("%s=%q is not one of: %s", name, raw, table.concat(allowed, ", "))
    end
    return raw
end

local function split_csv(s)
    local out = {}
    for item in (s or ""):gmatch("[^,]+") do
        item = item:match("^%s*(.-)%s*$")
        if item ~= "" then out[#out + 1] = item end
    end
    return out
end

--------------------------------------------------------------------------

local function build_trusted(raw)
    local entries, seen = {}, {}
    for _, item in ipairs(split_csv(raw)) do
        if item:lower() == "cloudflare" then
            for _, c in ipairs(require "pow.cidr.cloudflare") do
                if not seen[c] then seen[c] = true; entries[#entries + 1] = c end
            end
        elseif not seen[item] then
            seen[item] = true
            entries[#entries + 1] = item
        end
    end

    local compiled, bad = ipaddr.compile_cidrs(entries)
    if #bad > 0 then
        -- Refusing to start on a typo is the point: silently dropping one
        -- entry means the operator believes a proxy is trusted when it is not.
        fatal("POW_TRUSTED_PROXIES contains unparsable entries: %s",
              table.concat(bad, ", "))
    end
    return compiled
end

local function validate_pattern(p)
    if not p or p == "" then return nil end
    local ok, err = pcall(string.find, "sample/uri", p)
    if not ok then
        fatal("POW_BYPASS_PATTERN is not a valid Lua pattern: %s", tostring(err))
    end
    return p
end

--------------------------------------------------------------------------

-- Cerberus thresholds change who gets blocked, so reject typos instead
-- of clamping them into a potentially much broader block.
local function load_policy(cfg, get)
    local function integer(key, default, lo, hi)
        local name = "POW_" .. key:upper()
        local raw = get(name, key)
        if raw == nil or raw == "" then return default end
        local n = tonumber(raw)
        if not n or n % 1 ~= 0 or n < lo or n > hi then
            fatal("%s must be an integer between %d and %d", name, lo, hi)
        end
        return n
    end

    cfg.difficulty_bits = integer("difficulty_bits", 8, 8, 28)
    cfg.max_difficulty_bits = integer("max_difficulty_bits",
        math.max(24, cfg.difficulty_bits), cfg.difficulty_bits, 28)
    cfg.access_per_approval = integer("access_per_approval", 8, 1, 2147483647)
    cfg.max_pending = integer("max_pending", 128, 1, 2147483647)
    cfg.pending_ttl = integer("pending_ttl", 3600, 1, 2592000)
    cfg.block_ttl = integer("block_ttl", 86400, 1, 2592000)
    cfg.expire = integer("approval_ttl", 3600, 1, 2592000)
    cfg.v4_prefix = integer("v4_prefix", 32, 1, 32)
    cfg.v6_prefix = integer("v6_prefix", 64, 1, 64)
    cfg.drop = pick_enum(get("POW_DROP", "drop"), "drop", "off") == "on"
    cfg.header_name = get("POW_HEADER_NAME", "header_name") or "X-Cerberus-Status"
    if not cfg.header_name:match("^[%w%-]+$") then fatal("invalid POW_HEADER_NAME") end
end

-- `opts` overrides the environment; it exists so the specs can build a
-- configuration without mutating process state.
function M.load(opts)
    opts = opts or {}
    local function get(env_name, key)
        local v = opts[key]
        if v ~= nil then return v end
        return os.getenv(env_name)
    end

    local secret = get("POW_SECRET", "secret")
    if not secret or #secret < MIN_SECRET_BYTES then
        fatal("POW_SECRET is missing or shorter than %d bytes (got %d).\n" ..
              "  nginx does not pass the environment to worker processes: the\n" ..
              "  variable must be declared with `env POW_SECRET;` in the main\n" ..
              "  context of nginx.conf, not only exported in the shell.",
              MIN_SECRET_BYTES, secret and #secret or 0)
    end

    local cfg = {}
    cfg.policy = pick_enum(get("POW_POLICY", "policy"), "policy", DEFAULTS.policy)
    if cfg.policy == "cerberus" then
        load_policy(cfg, get)
    else
        cfg.difficulty_bits = clamp_int(get("POW_DIFFICULTY_BITS", "difficulty_bits"),
                                        "difficulty_bits", DEFAULTS.difficulty_bits)
        cfg.expire = clamp_int(get("POW_EXPIRE", "expire"), "expire", DEFAULTS.expire)
    end

    for _, k in ipairs({ "rate_limit",
                         "verify_limit", "xff_depth", "adaptive_threshold" }) do
        local env_name = "POW_" .. k:upper()
        cfg[k] = clamp_int(get(env_name, k), k, DEFAULTS[k])
    end

    cfg.proxy_mode = pick_enum(get("POW_PROXY_MODE", "proxy_mode"),
                               "proxy_mode", DEFAULTS.proxy_mode)
    cfg.bind_mode  = pick_enum(get("POW_BIND_MODE", "bind_mode"),
                               "bind_mode", DEFAULTS.bind_mode)
    cfg.fail_mode  = pick_enum(get("POW_FAIL_MODE", "fail_mode"),
                               "fail_mode", DEFAULTS.fail_mode)

    -- `auto` keeps the module usable behind a TLS-terminating proxy that
    -- forwards over plain HTTP, where ngx.var.scheme says "http" even though
    -- the client is on TLS. Pinning it to `on` there would issue a Secure
    -- cookie the browser stores but nginx never sees again.
    cfg.cookie_secure = pick_enum(get("POW_COOKIE_SECURE", "cookie_secure"),
                                  "cookie_secure", DEFAULTS.cookie_secure)

    local adaptive = get("POW_ADAPTIVE", "adaptive")
    cfg.adaptive = (adaptive == true) or (adaptive == "on") or (adaptive == "1")

    cfg.trusted = build_trusted(get("POW_TRUSTED_PROXIES", "trusted_proxies"))

    -- The one combination that must never be reachable: trusting forwarded
    -- headers from anyone who sends them. In that state the client names its
    -- own address, which nullifies rate limiting and session binding at once.
    if cfg.proxy_mode ~= "direct" and #cfg.trusted == 0 then
        fatal("POW_PROXY_MODE=%s requires POW_TRUSTED_PROXIES to be set.\n" ..
              "  Without it any client could set its own address via %s.",
              cfg.proxy_mode,
              cfg.proxy_mode == "cloudflare" and "CF-Connecting-IP"
                                              or "X-Forwarded-For")
    end
    if cfg.proxy_mode == "direct" and #cfg.trusted > 0 then
        ngx.log(ngx.WARN, "[PoW] POW_TRUSTED_PROXIES is set but ",
                          "POW_PROXY_MODE=direct; forwarded headers stay ignored")
    end

    cfg.bypass_pattern = validate_pattern(get("POW_BYPASS_PATTERN", "bypass_pattern"))

    cfg.dict_rate  = get("POW_DICT_RATE", "dict_rate")   or DEFAULTS.dict_rate
    cfg.dict_nonce = get("POW_DICT_NONCE", "dict_nonce") or DEFAULTS.dict_nonce
    cfg.dict_stats = get("POW_DICT_STATS", "dict_stats") or DEFAULTS.dict_stats

    -- Domain-separated subkeys. A tag minted for a session must never verify
    -- as a challenge signature, whatever the field layout happens to be.
    cfg.k_session   = crypto.prepare_key(crypto.hmac_sha256(secret, "pow/session/v1"))
    cfg.k_challenge = crypto.prepare_key(crypto.hmac_sha256(secret, "pow/challenge/v1"))

    M.cfg = cfg
    return cfg
end

function M.get()
    if not M.cfg then
        fatal("configuration not loaded; call require(\"pow.config\").load() " ..
              "from init_by_lua_block")
    end
    return M.cfg
end

M.DEFAULTS = DEFAULTS
M.BOUNDS   = BOUNDS

return M
