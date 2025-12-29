local t         = require "spec.helper"
local crypto    = require "pow.crypto"
local challenge = require "pow.challenge"

local cfg = {
    k_challenge = crypto.prepare_key("challenge-subkey-for-tests-0123456789"),
}
local other = {
    k_challenge = crypto.prepare_key("a-completely-different-subkey-987654"),
}

local BIND = "4:203.0.113"
local NOW  = 1800000000

--------------------------------------------------------------------------
t.section("issue and verify")
--------------------------------------------------------------------------

local str, rid, window = challenge.issue(cfg, BIND, 16, NOW)

t.ok(str:match("^c1%."), "versioned prefix")
t.eq(#rid, 12, "rid is 12 characters")
t.ok(window >= 60, "window has a floor")

local info = challenge.verify(cfg, str, BIND, NOW)
t.ok(info, "round-trips")
t.eq(info and info.bits, 16, "difficulty survives")
t.eq(info and info.rid, rid, "rid survives")
t.eq(info and info.ts, NOW, "timestamp survives")

t.ok(challenge.verify(cfg, str, BIND, NOW + 30), "still valid inside the window")

--------------------------------------------------------------------------
t.section("rejections")
--------------------------------------------------------------------------

local function reason(s, bind, now)
    local _, r = challenge.verify(cfg, s, bind or BIND, now or NOW)
    return r
end

t.eq(reason(str, "4:198.51.100"), "bad_signature", "bound to the wrong network")
t.eq(select(2, challenge.verify(other, str, BIND, NOW)), "bad_signature",
     "signed with a different key")

-- The difficulty is inside the signed payload; editing it in place is the
-- most obvious attack on the format and must not survive.
local lowered = str:gsub("^(c1%.%d+%.)%d+", "%18")
t.eq(reason(lowered), "bad_signature", "difficulty lowered in place")

local moved = str:gsub("^(c1%.)%d+", "%1" .. (NOW - 100))
t.eq(reason(moved), "bad_signature", "timestamp moved in place")

t.eq(reason(str, BIND, NOW + window + 1), "expired", "past the window")
t.eq(reason(str, BIND, NOW - 120), "future", "issued beyond the skew allowance")
t.ok(challenge.verify(cfg, str, BIND, NOW - 30), "small clock skew is tolerated")

--------------------------------------------------------------------------
t.section("malformed input")
--------------------------------------------------------------------------

for _, bad in ipairs({
    "", "c1", "c1...", "garbage",
    "c1.1800000000.16.short.AAAAAAAAAAAAAAAAAAAAAA",
    "c1.1800000000.16.AAAAAAAAAAAA.has spaces in it here",
    "c1.1800000000.16.AAAAAAAAAAAA.tag.extra",
    "s1.1800000000.AAAAAAAAAAAAAAAAAAAAAA",
}) do
    t.eq(reason(bad), "malformed", "rejected: " .. (bad == "" and "<empty>" or bad))
end

-- A repeated header or a JSON array arrives as a table, a JSON number as a
-- number. Neither may reach a string method.
t.eq(reason({ "a", "b" }), "malformed", "table input")
t.eq(reason(12345), "malformed", "number input")
t.eq(reason(nil), "malformed", "nil input")
t.eq(reason(("A"):rep(9000)), "malformed", "oversized input")

-- Difficulty is range-checked before it can reach 2^bits in window().
t.eq(reason("c1.1800000000.99.AAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA"),
     "malformed", "difficulty above the supported range")
t.eq(reason("c1.1800000000.0.AAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA"),
     "malformed", "difficulty below the supported range")

--------------------------------------------------------------------------
t.section("expiry window scales with difficulty")
--------------------------------------------------------------------------

-- A window that does not grow with difficulty is what makes high settings
-- unusable: the solve outlasts the challenge and every client loops forever.
local prev = 0
for bits = 8, 28 do
    local w = challenge.window(bits)
    t.ok(w >= prev, "window is non-decreasing at " .. bits .. " bits")
    prev = w
end

t.eq(challenge.window(8), 60, "floor applies at low difficulty")
t.eq(challenge.window(28), 1800, "ceiling applies at high difficulty")
t.ok(challenge.window(24) > challenge.window(20), "grows in the middle")

--------------------------------------------------------------------------
t.section("nonce format")
--------------------------------------------------------------------------

t.ok(challenge.valid_nonce("00000000"), "eight hex digits")
t.ok(challenge.valid_nonce("deadbeef"), "letters allowed")
t.ok(not challenge.valid_nonce("DEADBEEF"), "uppercase rejected")
t.ok(not challenge.valid_nonce("0000000"), "too short")
t.ok(not challenge.valid_nonce("000000000"), "too long")
t.ok(not challenge.valid_nonce("zzzzzzzz"), "non-hex rejected")
t.ok(not challenge.valid_nonce(12345678), "number rejected")
t.ok(not challenge.valid_nonce(nil), "nil rejected")
t.ok(not challenge.valid_nonce({}), "table rejected")

--------------------------------------------------------------------------
t.section("solution checking")
--------------------------------------------------------------------------

local test_rid = "AAAAAAAAAAAA"
local found
for n = 0, 200000 do
    local nonce = string.format("%08x", n)
    if challenge.check_solution(test_rid, nonce, 12) then found = nonce; break end
end

t.ok(found, "a 12-bit solution exists and is found")
t.ok(challenge.check_solution(test_rid, found, 12), "accepted at the target")
t.ok(not challenge.check_solution(test_rid, found, 28),
     "the same nonce fails a much harder target")
t.ok(not challenge.check_solution("BBBBBBBBBBBB", found, 12),
     "a solution does not carry over to another challenge id")

t.finish()
