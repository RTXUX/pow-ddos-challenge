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
-- operator who wrote expire=99999999 meant "very long", not "one day".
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
        fatal("trusted_proxies contains unparsable entries: %s",
              table.concat(bad, ", "))
    end
    return compiled
end

local function validate_pattern(p)
    if not p or p == "" then return nil end
    local ok, err = pcall(string.find, "sample/uri", p)
    if not ok then
        fatal("bypass_pattern is not a valid Lua pattern: %s", tostring(err))
    end
    return p
end

--------------------------------------------------------------------------

-- Cerberus thresholds change who gets blocked, so reject typos instead
-- of clamping them into a potentially much broader block.
local function load_policy(cfg, opts)
    local function integer(key, default, lo, hi)
        local raw = opts[key]
        if raw == nil or raw == "" then return default end
        local n = tonumber(raw)
        if not n or n % 1 ~= 0 or n < lo or n > hi then
            fatal("%s must be an integer between %d and %d", key, lo, hi)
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
    cfg.drop = opts.drop == true or pick_enum(opts.drop or "off", "drop", "off") == "on"
    cfg.header_name = opts.header_name or "X-Cerberus-Status"
    if not cfg.header_name:match("^[%w%-]+$") then fatal("invalid header_name") end
end

local function read_secret(opts)
    if opts.secret_file then
        if opts.secret ~= nil then fatal("choose either secret or secret_file") end
        local file, err = io.open(opts.secret_file, "rb")
        if not file then fatal("cannot open secret_file: %s", err) end
        local secret = file:read("*a")
        file:close()
        return secret
    end
    return opts.secret
end

local EXTRA_KEYS = {
    secret = true, secret_file = true, trusted_proxies = true, bypass_pattern = true,
    max_difficulty_bits = true, access_per_approval = true, max_pending = true,
    pending_ttl = true, block_ttl = true, approval_ttl = true, v4_prefix = true,
    v6_prefix = true, drop = true, header_name = true,
}

-- Compile each profile once. Request handlers never mutate these tables.
function M.load(opts, name)
    name = name or "default"
    if type(name) ~= "string" or #name > 48 or not name:match("^[a-z][a-z0-9_%-]*$") then
        fatal("invalid profile name %q", tostring(name))
    end
    for key in pairs(opts) do
        if DEFAULTS[key] == nil and not EXTRA_KEYS[key] then
            fatal("unknown setting %q in profile %s", tostring(key), name)
        end
    end
    local secret = read_secret(opts)
    if type(secret) ~= "string" or #secret < MIN_SECRET_BYTES then
        fatal("secret must contain at least %d bytes, set secret_file or secret in init_by_lua_block",
              MIN_SECRET_BYTES)
    end

    local cfg = { name = name }
    cfg.cookie_suffix = name == "default" and "" or "-" .. name
    cfg.verify_url = "/__pow/verify" .. (name == "default" and "" or "?profile=" .. name)
    cfg.policy = pick_enum(opts.policy, "policy", DEFAULTS.policy)
    if cfg.policy == "cerberus" then
        load_policy(cfg, opts)
    else
        cfg.difficulty_bits = clamp_int(opts.difficulty_bits, "difficulty_bits", DEFAULTS.difficulty_bits)
        cfg.expire = clamp_int(opts.expire, "expire", DEFAULTS.expire)
    end
    for _, k in ipairs({ "rate_limit", "verify_limit", "xff_depth", "adaptive_threshold" }) do
        cfg[k] = clamp_int(opts[k], k, DEFAULTS[k])
    end
    for _, k in ipairs({ "proxy_mode", "bind_mode", "fail_mode", "cookie_secure" }) do
        cfg[k] = pick_enum(opts[k], k, DEFAULTS[k])
    end
    cfg.adaptive = opts.adaptive == true or opts.adaptive == "on" or opts.adaptive == "1"
    cfg.trusted = build_trusted(opts.trusted_proxies)
    if cfg.proxy_mode ~= "direct" and #cfg.trusted == 0 then
        fatal("proxy_mode=%s requires trusted_proxies before trusting %s", cfg.proxy_mode,
              cfg.proxy_mode == "cloudflare" and "CF-Connecting-IP" or "X-Forwarded-For")
    end
    if cfg.proxy_mode == "direct" and #cfg.trusted > 0 then
        ngx.log(ngx.WARN, "[PoW] trusted_proxies ignored in direct mode")
    end
    cfg.bypass_pattern = validate_pattern(opts.bypass_pattern)
    cfg.dict_rate = opts.dict_rate or DEFAULTS.dict_rate
    cfg.dict_nonce = opts.dict_nonce or DEFAULTS.dict_nonce
    cfg.dict_stats = opts.dict_stats or DEFAULTS.dict_stats

    -- Preserve default keys. Named profiles can share a secret without
    -- accepting each other's proofs, even if the verifier URL is changed.
    local scope = name == "default" and "" or "/" .. name
    cfg.k_session = crypto.prepare_key(crypto.hmac_sha256(secret, "pow/session/v1" .. scope))
    cfg.k_challenge = crypto.prepare_key(crypto.hmac_sha256(secret, "pow/challenge/v1" .. scope))
    return cfg
end

function M.profiles(opts)
    opts = opts or {}
    local defaults = {}
    for k, v in pairs(opts) do
        if k ~= "profiles" and k ~= "secret_file" then defaults[k] = v end
    end
    defaults.secret = read_secret(opts)
    local profiles = { default = M.load(defaults) }
    for name, overrides in pairs(opts.profiles or {}) do
        if name == "default" then fatal("default is reserved for top-level settings") end
        local settings = {}
        for k, v in pairs(defaults) do settings[k] = v end
        if overrides.secret_file then settings.secret = nil end
        for k, v in pairs(overrides) do settings[k] = v end
        profiles[name] = M.load(settings, name)
    end
    return profiles
end

M.DEFAULTS = DEFAULTS
M.BOUNDS   = BOUNDS

return M
