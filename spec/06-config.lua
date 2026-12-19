local t      = require "spec.helper"
local config = require "pow.config"

local GOOD_SECRET = "a-secret-of-at-least-thirty-two-bytes!!"

local function load(opts)
    opts = opts or {}
    if opts.secret == nil then opts.secret = GOOD_SECRET end
    return pcall(config.load, opts)
end

local function must_fail(opts, name)
    local ok, err = load(opts)
    if ok then
        t.ok(false, name .. " -- expected a startup failure")
        return ""
    end
    t.ok(true, name)
    return tostring(err)
end

local function must_load(opts, name)
    local ok, cfg = load(opts)
    if not ok then
        t.ok(false, name .. " -- unexpected failure: " .. tostring(cfg))
        return nil
    end
    t.ok(true, name)
    return cfg
end

--------------------------------------------------------------------------
t.section("the secret is mandatory")
--------------------------------------------------------------------------

-- Starting with a weak or absent secret is worse than not starting: the gate
-- looks operational while anyone able to read the source can mint sessions.
local err = must_fail({ secret = false }, "refuses to start without a secret")
t.ok(err:find("secret", 1, true), "the message names the variable")
t.ok(err:find("secret_file", 1, true),
     "the message points at the secret file option")

must_fail({ secret = "short" }, "refuses a secret under 32 bytes")
must_fail({ secret = ("x"):rep(31) }, "refuses 31 bytes")
must_load({ secret = ("x"):rep(32) }, "accepts exactly 32 bytes")

--------------------------------------------------------------------------
t.section("numeric parameters are bounded")
--------------------------------------------------------------------------

local cfg = must_load({}, "defaults load")
t.eq(cfg.difficulty_bits, 20, "default difficulty")
t.eq(cfg.expire, 86400, "default session lifetime")
t.eq(cfg.rate_limit, 10, "default issue budget")
t.eq(cfg.verify_limit, 30, "default verify budget")

-- Zero is truthy in Lua, so an `or` fallback would let it through. Both of
-- these took the site down in the previous implementation: rate_limit=0
-- refused every request, expire=0 divided by zero.
t.eq(must_load({ rate_limit = "0" }, "rate_limit=0 loads").rate_limit, 1,
     "rate_limit=0 is clamped, not accepted")
t.eq(must_load({ expire = "0" }, "expire=0 loads").expire, 60,
     "expire=0 is clamped, not accepted")
t.eq(must_load({ expire = "-5" }, "negative expire loads").expire, 60,
     "a negative lifetime is clamped")

t.eq(must_load({ difficulty_bits = "99" }, "high difficulty loads").difficulty_bits, 28,
     "difficulty is capped")
t.eq(must_load({ difficulty_bits = "1" }, "low difficulty loads").difficulty_bits, 8,
     "difficulty has a floor")
t.eq(must_load({ difficulty_bits = "20.7" }, "fractional difficulty loads").difficulty_bits, 20,
     "a fraction is floored, not passed to string.rep")
t.eq(must_load({ difficulty_bits = "abc" }, "junk difficulty loads").difficulty_bits, 20,
     "unparsable values fall back to the default")
t.eq(must_load({ difficulty_bits = "" }, "empty difficulty loads").difficulty_bits, 20,
     "an empty value falls back to the default")

--------------------------------------------------------------------------
t.section("enumerated parameters")
--------------------------------------------------------------------------

must_fail({ proxy_mode = "sideways" }, "unknown proxy mode")
must_fail({ bind_mode = "loose" }, "unknown bind mode")
must_fail({ fail_mode = "maybe" }, "unknown fail mode")
must_fail({ cookie_secure = "sometimes" }, "unknown cookie mode")

t.eq(must_load({ bind_mode = "NONE" }, "case is normalised").bind_mode, "none",
     "uppercase accepted")

--------------------------------------------------------------------------
t.section("forwarded headers cannot be trusted by accident")
--------------------------------------------------------------------------

-- The combination that must be unreachable: honouring a forwarded header
-- from anyone who sends one. In that state a client names its own address,
-- which defeats rate limiting and session binding together.
err = must_fail({ proxy_mode = "proxy" }, "proxy mode without a trusted list")
t.ok(err:find("trusted_proxies", 1, true), "the message names the variable")
t.ok(err:find("X-Forwarded-For", 1, true), "the message names the header at risk")

err = must_fail({ proxy_mode = "cloudflare" }, "cloudflare mode without a trusted list")
t.ok(err:find("CF-Connecting-IP", 1, true), "the message names the header at risk")

must_fail({ proxy_mode = "proxy", trusted_proxies = "" },
          "an empty trusted list is not a list")

-- Dropping a malformed entry silently would leave the operator believing a
-- proxy is trusted when it is not.
err = must_fail({ proxy_mode = "proxy", trusted_proxies = "10.0.0.0/8,nonsense" },
                "an unparsable CIDR entry aborts startup")
t.ok(err:find("nonsense", 1, true), "the message names the bad entry")

must_fail({ proxy_mode = "proxy", trusted_proxies = "10.0.0.0/33" },
          "an out-of-range prefix aborts startup")

cfg = must_load({ proxy_mode = "proxy", trusted_proxies = "10.0.0.0/8, 192.168.0.0/16" },
                "a valid list loads")
t.eq(#cfg.trusted, 2, "both entries compiled")

cfg = must_load({ proxy_mode = "cloudflare", trusted_proxies = "cloudflare" },
                "the cloudflare keyword expands")
t.ok(#cfg.trusted > 10, "the published ranges are loaded")

cfg = must_load({ proxy_mode = "proxy", trusted_proxies = "cloudflare,10.0.0.0/8" },
                "the keyword mixes with explicit entries")
t.ok(#cfg.trusted > 11, "both sources are present")

must_load({ proxy_mode = "direct", trusted_proxies = "10.0.0.0/8" },
          "a trusted list with direct mode is allowed but pointless")

--------------------------------------------------------------------------
t.section("bypass pattern")
--------------------------------------------------------------------------

must_fail({ bypass_pattern = "%" }, "an invalid Lua pattern aborts startup")
cfg = must_load({ bypass_pattern = "^/health$" }, "a valid pattern loads")
t.eq(cfg.bypass_pattern, "^/health$", "the pattern is kept")

--------------------------------------------------------------------------
t.section("subkeys are domain-separated")
--------------------------------------------------------------------------

cfg = must_load({}, "config for key comparison")
t.ok(cfg.k_session.ipad ~= cfg.k_challenge.ipad,
     "session and challenge keys differ")

local a = must_load({ secret = ("a"):rep(40) }, "config A")
local b = must_load({ secret = ("b"):rep(40) }, "config B")
t.ok(a.k_session.ipad ~= b.k_session.ipad, "different secrets give different keys")

t.section("named profiles")
local profiles = config.profiles({
    secret = GOOD_SECRET, rate_limit = 42,
    profiles = { api = { policy = "cerberus", access_per_approval = 2 } },
})
t.eq(profiles.default.policy, "session", "default stays independent")
t.eq(profiles.api.rate_limit, 42, "inherits explicit common values")
t.eq(profiles.api.difficulty_bits, 8, "policy-specific defaults")
t.eq(profiles.api.access_per_approval, 2, "named override")
t.eq(profiles.api.verify_url, "/__pow/verify?profile=api", "verification URL")
t.ok(profiles.api.k_session.ipad ~= profiles.default.k_session.ipad, "separate cookie keys")
t.ok(profiles.api.k_challenge.ipad ~= profiles.default.k_challenge.ipad, "separate proof keys")
for _, name in ipairs({ "default", "", "a/b", '"><', "a&b", "a=b", ("a"):rep(49) }) do
    t.ok(not pcall(config.profiles, {secret = GOOD_SECRET, profiles = {[name] = {}}}),
         "reject invalid profile " .. name)
end
t.ok(not pcall(config.profiles, {secret_file = "/nonexistent/pow.key"}), "missing file")
t.ok(not pcall(config.profiles, {secret = GOOD_SECRET, secret_file = "ignored"}), "ambiguous secret")
t.ok(not pcall(config.profiles, {secret = GOOD_SECRET, profiles = {api = {policy = "bad"}}}),
     "invalid named settings abort startup")
must_fail({ V4_PREFIX = 25 }, "unknown settings rejected instead of silently falling back")
t.finish()
