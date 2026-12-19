-- Cryptographic primitives. Prefer OpenResty's helpers when installed.
local have_sha, resty_sha256 = pcall(require, "resty.sha256")
local have_rand, resty_random = pcall(require, "resty.random")
local bit          = require "bit"

local band, bxor, bnot   = bit.band, bit.bxor, bit.bnot
local lshift, rshift     = bit.lshift, bit.rshift
local str_char, str_byte = string.char, string.byte
local str_sub, str_rep   = string.sub, string.rep
local concat             = table.concat
local encode_base64      = ngx.encode_base64

local BLOCK_SIZE = 64

local M = {}

--------------------------------------------------------------------------
-- Hashing
--------------------------------------------------------------------------

local sha256, random_bytes
if have_sha and have_rand then
    local ctx = resty_sha256:new()
    sha256 = function(s)
        ctx:reset()
        ctx:update(s)
        return ctx:final()
    end
    random_bytes = resty_random.bytes
else
    -- nginx-n.wtf exports its linked OpenSSL symbols to LuaJIT. Resolve
    -- both at startup. No yields occur while the digest buffer is in use.
    local ffi = require "ffi"
    ffi.cdef[[
        unsigned char *SHA256(const unsigned char *, size_t, unsigned char *);
        int RAND_bytes(unsigned char *, int);
    ]]
    local hash, rand = ffi.C.SHA256, ffi.C.RAND_bytes
    local digest = ffi.new("unsigned char[32]")
    sha256 = function(s)
        if hash(s, #s, digest) == nil then error("SHA256 failed") end
        return ffi.string(digest, 32)
    end
    random_bytes = function(n)
        local buf = ffi.new("unsigned char[?]", n)
        if rand(buf, n) ~= 1 then return nil end
        return ffi.string(buf, n)
    end
end
M.sha256 = sha256

--------------------------------------------------------------------------
-- HMAC-SHA256
--------------------------------------------------------------------------

local function xor_pad(key, pad)
    local out = {}
    for i = 1, BLOCK_SIZE do
        out[i] = str_char(bxor(str_byte(key, i) or 0, pad))
    end
    return concat(out)
end

-- Precompute the padded key blocks once per key. Keys are fixed at startup
-- (see config.lua), so the per-request cost is two SHA-256 passes and no
-- table allocation.
function M.prepare_key(key)
    if #key > BLOCK_SIZE then
        key = sha256(key)
    end
    return {
        ipad = xor_pad(key, 0x36),
        opad = xor_pad(key, 0x5c),
    }
end

-- Raw 32-byte MAC.
function M.mac(k, msg)
    return sha256(k.opad .. sha256(k.ipad .. msg))
end

-- One-shot form, used by the RFC 4231 test vectors.
function M.hmac_sha256(key, msg)
    return M.mac(M.prepare_key(key), msg)
end

--------------------------------------------------------------------------
-- Encoding
--------------------------------------------------------------------------

local B64URL_MAP = { ["+"] = "-", ["/"] = "_" }

-- base64url without padding. Wrapped in parentheses: gsub returns a second
-- value (the replacement count) that must not leak into the caller's
-- expression list.
function M.b64url(raw)
    return (encode_base64(raw, true):gsub("[+/]", B64URL_MAP))
end

-- Authentication tag: MAC truncated to 128 bits, 22 base64url characters.
-- 128 bits is well beyond forgery reach and halves the size of every
-- challenge and cookie we put on the wire.
function M.tag(k, msg)
    return M.b64url(str_sub(M.mac(k, msg), 1, 16))
end

--------------------------------------------------------------------------
-- Comparison
--------------------------------------------------------------------------

-- Constant-time within a length class. Length is not secret here (both
-- operands are fixed-width tags), so the early length check leaks nothing.
--
-- Empty input is a non-match by construction: no caller legitimately compares
-- empty tags, so treating "" == "" as success would only ever paper over a
-- pair of failed computations.
function M.const_eq(a, b)
    if type(a) ~= "string" or type(b) ~= "string" then return false end
    if #a == 0 or #a ~= #b then return false end
    local diff = 0
    for i = 1, #a do
        diff = bit.bor(diff, bxor(str_byte(a, i), str_byte(b, i)))
    end
    return diff == 0
end

--------------------------------------------------------------------------
-- Randomness
--------------------------------------------------------------------------

-- Returns nil when the CSPRNG is unavailable. Callers must treat that as a
-- hard failure: falling back to math.random would make challenge ids
-- predictable, which is the one property the whole scheme rests on.
function M.rand_b64url(nbytes)
    local raw = random_bytes(nbytes, true)
    if not raw then return nil end
    return M.b64url(raw)
end

--------------------------------------------------------------------------
-- Proof-of-work target
--------------------------------------------------------------------------

-- True when `digest` starts with at least `bits` zero bits.
-- Operates on the raw digest; hex conversion would allocate on every check
-- and restrict difficulty to multiples of four bits.
function M.has_leading_zero_bits(digest, bits)
    local full = rshift(bits, 3)
    for i = 1, full do
        if str_byte(digest, i) ~= 0 then return false end
    end
    local rem = band(bits, 7)
    if rem ~= 0 then
        local mask = band(lshift(0xFF, 8 - rem), 0xFF)
        if band(str_byte(digest, full + 1), mask) ~= 0 then return false end
    end
    return true
end

--------------------------------------------------------------------------
-- Hex (diagnostics only, never in the hot path)
--------------------------------------------------------------------------

function M.to_hex(raw, n)
    local out = {}
    n = n or #raw
    for i = 1, n do
        out[i] = string.format("%02x", str_byte(raw, i))
    end
    return concat(out)
end

return M
