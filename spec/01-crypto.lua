local t      = require "spec.helper"
local crypto = require "pow.crypto"

local function unhex(s)
    return (s:gsub("%x%x", function(b) return string.char(tonumber(b, 16)) end))
end

--------------------------------------------------------------------------
t.section("HMAC-SHA256 / RFC 4231 test vectors")
--------------------------------------------------------------------------

-- These pin the hand-rolled RFC 2104 construction in crypto.lua. If any of
-- them break, every signature the module has ever issued is suspect.

-- Case 1
t.eq(crypto.to_hex(crypto.hmac_sha256(unhex("0b"):rep(20), "Hi There")),
     "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
     "vector 1")

-- Case 2 (key shorter than block size, text key)
t.eq(crypto.to_hex(crypto.hmac_sha256("Jefe", "what do ya want for nothing?")),
     "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
     "vector 2")

-- Case 3
t.eq(crypto.to_hex(crypto.hmac_sha256(unhex("aa"):rep(20), unhex("dd"):rep(50))),
     "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
     "vector 3")

-- Case 4 (non-trivial key bytes)
t.eq(crypto.to_hex(crypto.hmac_sha256(
        unhex("0102030405060708090a0b0c0d0e0f10111213141516171819"),
        unhex("cd"):rep(50))),
     "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
     "vector 4")

-- Case 6 (key longer than the 64-byte block, forcing the hash-the-key branch)
t.eq(crypto.to_hex(crypto.hmac_sha256(unhex("aa"):rep(131),
        "Test Using Larger Than Block-Size Key - Hash Key First")),
     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
     "vector 6")

-- Case 7
t.eq(crypto.to_hex(crypto.hmac_sha256(unhex("aa"):rep(131),
        "This is a test using a larger than block-size key and a larger " ..
        "than block-size data. The key needs to be hashed before being used" ..
        " by the HMAC algorithm.")),
     "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
     "vector 7")

--------------------------------------------------------------------------
t.section("SHA-256")
--------------------------------------------------------------------------

t.eq(crypto.to_hex(crypto.sha256("")),
     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
     "empty string")
t.eq(crypto.to_hex(crypto.sha256("abc")),
     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
     "abc")

-- The reusable context must not leak state between calls.
crypto.sha256("poison")
t.eq(crypto.to_hex(crypto.sha256("abc")),
     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
     "context reset between calls")

--------------------------------------------------------------------------
t.section("base64url")
--------------------------------------------------------------------------

t.eq(crypto.b64url("\xfb\xff"), "-_8", "maps + and / to - and _")
t.eq(crypto.b64url("a"), "YQ", "strips padding")
t.ok(not crypto.b64url(("\xff"):rep(32)):find("[+/=]"), "no reserved chars in output")

local k = crypto.prepare_key("0123456789abcdef0123456789abcdef")
t.eq(#crypto.tag(k, "x"), 22, "tag is 22 base64url chars (128 bits)")
t.ok(crypto.tag(k, "a") ~= crypto.tag(k, "b"), "tag varies with message")

--------------------------------------------------------------------------
t.section("const_eq")
--------------------------------------------------------------------------

t.ok(crypto.const_eq("abc", "abc"), "equal strings")
t.ok(not crypto.const_eq("abc", "abd"), "differ in last byte")
t.ok(not crypto.const_eq("abc", "bbc"), "differ in first byte")
t.ok(not crypto.const_eq("abc", "abcd"), "different lengths")
t.ok(not crypto.const_eq("", ""), "empty is not a match")
t.ok(not crypto.const_eq(nil, "abc"), "nil operand")
t.ok(not crypto.const_eq({}, "abc"), "table operand")
t.ok(not crypto.const_eq("abc", 123), "number operand")

--------------------------------------------------------------------------
t.section("leading zero bits")
--------------------------------------------------------------------------

local z = string.char(0x00, 0x00, 0x0F, 0xFF) .. ("\xff"):rep(28)
t.ok(crypto.has_leading_zero_bits(z, 16), "16 bits over two zero bytes")
t.ok(crypto.has_leading_zero_bits(z, 20), "20 bits, low nibble of byte 3")
t.ok(not crypto.has_leading_zero_bits(z, 21), "21 bits fails")
t.ok(not crypto.has_leading_zero_bits(z, 24), "24 bits fails")

local one = string.char(0x00, 0x80) .. ("\x00"):rep(30)
t.ok(crypto.has_leading_zero_bits(one, 8), "byte boundary, 8")
t.ok(not crypto.has_leading_zero_bits(one, 9), "bit 9 is set")

local all = ("\x00"):rep(32)
t.ok(crypto.has_leading_zero_bits(all, 28), "all zeros, max difficulty")
t.ok(crypto.has_leading_zero_bits(all, 7), "all zeros, sub-byte")

local none = ("\xff"):rep(32)
t.ok(not crypto.has_leading_zero_bits(none, 1), "one bit against all ones")

--------------------------------------------------------------------------
t.section("randomness")
--------------------------------------------------------------------------

local a, b = crypto.rand_b64url(9), crypto.rand_b64url(9)
t.eq(#a, 12, "9 random bytes encode to 12 chars")
t.ok(a ~= b, "successive draws differ")
t.ok(not a:find("[+/=]"), "random id is base64url-clean")

t.finish()
