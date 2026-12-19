local t       = require "spec.helper"
local crypto  = require "pow.crypto"
local session = require "pow.session"

local cfg = {
    k_session = crypto.prepare_key("session-subkey-for-tests-01234567890"),
    expire    = 3600,
}
local other = {
    k_session = crypto.prepare_key("some-other-session-subkey-9876543210"),
    expire    = 3600,
}

local BIND = "4:203.0.113"
local NOW  = 1800000000

--------------------------------------------------------------------------
t.section("issue and verify")
--------------------------------------------------------------------------

local token = session.issue(cfg, BIND, NOW)
t.ok(token:match("^s1%.%d+%."), "versioned prefix")
t.ok(session.verify(cfg, token, BIND, NOW), "round-trips")

--------------------------------------------------------------------------
t.section("validity is measured from when the work was done")
--------------------------------------------------------------------------

-- The property that matters: a token issued at any moment lasts exactly
-- `expire` seconds. Deriving it from a global time bucket instead would give
-- each client a random fraction of that, and expire everyone at once.
for _, offset in ipairs({ 0, 1, 60, 3599 }) do
    t.ok(session.verify(cfg, token, BIND, NOW + offset),
         "valid " .. offset .. "s after issue")
end

t.ok(not session.verify(cfg, token, BIND, NOW + 3600), "expires exactly on time")
t.ok(not session.verify(cfg, token, BIND, NOW + 100000), "long past expiry")

-- Issued a second apart, expiring a second apart: no shared boundary where
-- every session in the system lapses simultaneously.
local later = session.issue(cfg, BIND, NOW + 1)
t.ok(not session.verify(cfg, token, BIND, NOW + 3600), "earlier token has lapsed")
t.ok(session.verify(cfg, later, BIND, NOW + 3600), "later token has not")

--------------------------------------------------------------------------
t.section("rejections")
--------------------------------------------------------------------------

t.ok(not session.verify(cfg, token, "4:198.51.100", NOW), "wrong network")
t.ok(not session.verify(other, token, BIND, NOW), "wrong key")
t.ok(not session.verify(cfg, token, BIND, NOW - 120), "dated in the future")
t.ok(session.verify(cfg, token, BIND, NOW - 30), "small clock skew tolerated")

for _, bad in ipairs({
    "", "s1", "s1..", "garbage", "s1.abc.def",
    "s1.1800000000.",
    "s1.1800000000.has spaces",
    "c1.1800000000.16.AAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA",
}) do
    t.ok(not session.verify(cfg, bad, BIND, NOW),
         "rejected: " .. (bad == "" and "<empty>" or bad))
end

t.ok(not session.verify(cfg, nil, BIND, NOW), "nil token")
t.ok(not session.verify(cfg, 12345, BIND, NOW), "number token")
t.ok(not session.verify(cfg, {}, BIND, NOW), "table token")
t.ok(not session.verify(cfg, ("s"):rep(9000), BIND, NOW), "oversized token")

-- A token minted as a challenge signature must not verify as a session, and
-- vice versa; that is what the subkey separation buys.
local cross = "s1." .. NOW .. "." .. crypto.tag(
    crypto.prepare_key("session-subkey-for-tests-01234567890"),
    "pow.c1|" .. BIND .. "|" .. NOW .. "|16|AAAAAAAAAAAA")
t.ok(not session.verify(cfg, cross, BIND, NOW), "a challenge tag is not a session tag")

--------------------------------------------------------------------------
t.section("cookie construction")
--------------------------------------------------------------------------

local secure_cookie = session.set_cookie(cfg, token, true)
t.ok(secure_cookie:find("__Host-pow=", 1, true), "secure deployments use __Host-")
t.ok(secure_cookie:find("; Secure", 1, true), "__Host- requires Secure")
t.ok(secure_cookie:find("HttpOnly", 1, true), "not readable from script")
t.ok(secure_cookie:find("SameSite=Lax", 1, true), "SameSite is set")
t.ok(secure_cookie:find("Path=/", 1, true), "scoped to the whole site")
t.ok(not secure_cookie:find("Domain", 1, true), "__Host- forbids Domain")

local plain_cookie = session.set_cookie(cfg, token, false)
t.ok(plain_cookie:find("pow_session=", 1, true), "plain deployments use a plain name")
t.ok(not plain_cookie:find("Secure", 1, true), "no Secure without TLS")
t.ok(not plain_cookie:find("__Host-", 1, true), "__Host- is not claimed without Secure")

--------------------------------------------------------------------------
t.section("cookie parsing")
--------------------------------------------------------------------------

local function read(raw, name)
    return session.from_header({ cookie = raw }, name or "pow_session")
end

t.eq(read("pow_session=abc"), "abc", "single cookie")
t.eq(read("a=1; pow_session=abc; b=2"), "abc", "among others")
t.eq(read("a=1;pow_session=abc"), "abc", "no space after the separator")
t.eq(read("  pow_session=abc  "), "abc", "surrounding whitespace")
t.is_nil(read("other=abc"), "name not present")
t.is_nil(read(""), "empty header")
t.is_nil(session.from_header({}, "pow_session"), "no cookie header at all")

-- Repeated Cookie headers arrive as a table.
t.eq(session.from_header({ cookie = { "a=1", "pow_session=abc" } }, "pow_session"),
     "abc", "cookie split across repeated headers")

-- A prefix of the name must not match it.
t.is_nil(read("pow_session_extra=abc"), "longer name does not match")
t.is_nil(read("xpow_session=abc"), "suffix match does not count")

t.section("stateless route difficulty")
local tiered = session.issue(cfg, BIND, NOW, 22)
t.ok(session.verify(cfg, tiered, BIND, NOW, 20), "stronger session passes easier route")
t.ok(session.verify(cfg, tiered, BIND, NOW, 22), "same tier passes")
t.ok(not session.verify(cfg, tiered, BIND, NOW, 23), "higher tier requires new proof")
t.ok(not session.verify(cfg, token, BIND, NOW, 20), "legacy session has no tier")
t.ok(not session.verify(cfg, tiered:gsub("%.22%.", ".24."), BIND, NOW, 24), "tier tampering")
t.ok(not session.verify(cfg, tiered, BIND, NOW + cfg.expire, 20), "tiered session expires")
t.finish()
