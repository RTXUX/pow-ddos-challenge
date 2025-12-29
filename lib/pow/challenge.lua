-- Challenge minting and verification.
--
-- Wire format:
--     c1.<ts>.<bits>.<rid>.<tag>
--
-- The separator is "." because it is outside the base64url alphabet
-- (A-Z a-z 0-9 - _), so parsing is a plain anchored match with no ambiguity
-- about where the tag ends.
--
-- The proof-of-work input is `rid .. nonce`, not the whole challenge string.
-- `rid` is 72 bits of unpredictable, single-use randomness, so binding the
-- work to it is exactly as strong as binding it to the full challenge --
-- while keeping the hashed message at 20 bytes, inside one 64-byte SHA-256
-- block. That halves the client's cost per attempt for free.

local crypto = require "pow.crypto"

local M = {}

local RID_BYTES  = 9    -- encodes to 12 base64url characters
local RID_CHARS  = 12
local NONCE_LEN  = 8    -- fixed-width lowercase hex, 32 bits of search space
local CLOCK_SKEW = 60   -- seconds a challenge may appear to come from the future

-- Conservative single-device throughput used to size the expiry window.
-- Deliberately pessimistic: it is set for a weak phone, not the machine the
-- operator benchmarked on.
local FLOOR_HASHES_PER_SEC = 250000

--------------------------------------------------------------------------

-- How long a challenge stays valid, derived from its own difficulty.
--
-- A fixed window is the bug that makes high difficulties unusable: once the
-- expected solve time passes the window, every honest client loops on
-- expired -> reload -> expired and the site is unreachable for everyone.
function M.window(bits)
    local expected = (2 ^ bits) / FLOOR_HASHES_PER_SEC
    return math.max(60, math.min(1800, math.ceil(expected * 4)))
end

local function sign(cfg, bind, ts, bits, rid)
    return crypto.tag(cfg.k_challenge,
        "pow.c1|" .. bind .. "|" .. ts .. "|" .. bits .. "|" .. rid)
end

--------------------------------------------------------------------------

-- Returns challenge string, rid, window seconds -- or nil, err.
function M.issue(cfg, bind, bits, now)
    local rid = crypto.rand_b64url(RID_BYTES)
    if not rid then
        -- Never fall back to a weaker source. Predictable ids would let an
        -- attacker precompute solutions before the challenge is issued.
        return nil, "csprng unavailable"
    end
    local ts = now or ngx.time()
    local str = table.concat({
        "c1", ts, bits, rid, sign(cfg, bind, ts, bits, rid)
    }, ".")
    return str, rid, M.window(bits)
end

-- Returns a table {ts, bits, rid} -- or nil plus a machine-readable reason.
function M.verify(cfg, str, bind, now)
    if type(str) ~= "string" or #str < 30 or #str > 128 then
        return nil, "malformed"
    end

    local ts, bits, rid, tag =
        str:match("^c1%.(%d+)%.(%d+)%.([A-Za-z0-9_%-]+)%.([A-Za-z0-9_%-]+)$")
    if not ts then return nil, "malformed" end
    if #rid ~= RID_CHARS then return nil, "malformed" end

    ts, bits = tonumber(ts), tonumber(bits)
    if not ts or not bits then return nil, "malformed" end
    -- Range-check before signing anything: bits feeds 2^bits in window().
    if bits < 8 or bits > 28 then return nil, "malformed" end

    -- Authenticate before acting on any field. Deciding freshness from an
    -- unverified timestamp both leaks whether a forged challenge happens to
    -- fall inside the window, and reports a tampered field as "expired" when
    -- the real answer is that the challenge was never ours.
    if not crypto.const_eq(tag, sign(cfg, bind, ts, bits, rid)) then
        -- Covers both forgery and a client whose address moved between issue
        -- and submission; the caller distinguishes them for logging only.
        return nil, "bad_signature"
    end

    now = now or ngx.time()
    if ts > now + CLOCK_SKEW then return nil, "future" end
    if now - ts > M.window(bits) then return nil, "expired" end

    return { ts = ts, bits = bits, rid = rid }
end

--------------------------------------------------------------------------

-- Fixed-width lowercase hex. The width is part of the contract: the worker's
-- hot loop overwrites exactly two 32-bit words of a precomputed block, which
-- only works if the nonce never changes length.
function M.valid_nonce(nonce)
    return type(nonce) == "string"
       and #nonce == NONCE_LEN
       and nonce:match("^[0-9a-f]+$") ~= nil
end

function M.check_solution(rid, nonce, bits)
    return crypto.has_leading_zero_bits(crypto.sha256(rid .. nonce), bits)
end

M.RID_CHARS  = RID_CHARS
M.NONCE_LEN  = NONCE_LEN
M.CLOCK_SKEW = CLOCK_SKEW

return M
