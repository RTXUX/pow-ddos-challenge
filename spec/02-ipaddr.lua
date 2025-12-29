local t  = require "spec.helper"
local ip = require "pow.ipaddr"

--------------------------------------------------------------------------
t.section("IPv4 parsing")
--------------------------------------------------------------------------

t.ok(ip.parse_v4("0.0.0.0"), "all zeros")
t.ok(ip.parse_v4("255.255.255.255"), "all ones")
t.ok(ip.parse_v4("192.168.1.1"), "typical")
t.eq(ip.normalise("203.0.113.7"), "203.0.113.7", "round-trips")

t.is_nil(ip.parse_v4("256.0.0.1"), "octet out of range")
t.is_nil(ip.parse_v4("1.2.3"), "too few octets")
t.is_nil(ip.parse_v4("1.2.3.4.5"), "too many octets")
t.is_nil(ip.parse_v4("1.2.3.4 "), "trailing space")
t.is_nil(ip.parse_v4(" 1.2.3.4"), "leading space")
t.is_nil(ip.parse_v4("1.2.3.4\n"), "trailing newline")
t.is_nil(ip.parse_v4(""), "empty")
t.is_nil(ip.parse_v4("abc"), "not an address")
t.is_nil(ip.parse_v4(nil), "nil")
t.is_nil(ip.parse_v4(("9"):rep(8000)), "oversized input")

-- Leading zeros are how you get an allowlist and the next hop to disagree
-- about which host an address refers to.
t.is_nil(ip.parse_v4("01.2.3.4"), "leading zero rejected")
t.is_nil(ip.parse_v4("1.2.3.04"), "leading zero in last octet")
t.ok(ip.parse_v4("0.1.2.3"), "bare zero octet is fine")

--------------------------------------------------------------------------
t.section("IPv6 parsing")
--------------------------------------------------------------------------

t.list_eq(ip.parse_v6("::"), { 0, 0, 0, 0, 0, 0, 0, 0 }, "unspecified")
t.list_eq(ip.parse_v6("::1"), { 0, 0, 0, 0, 0, 0, 0, 1 }, "loopback")
t.list_eq(ip.parse_v6("2001:db8::1"),
          { 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }, "compressed middle")
t.list_eq(ip.parse_v6("2001:0db8:0000:0000:0000:0000:0000:0001"),
          { 0x2001, 0xdb8, 0, 0, 0, 0, 0, 1 }, "fully written")
t.list_eq(ip.parse_v6("fe80::"), { 0xfe80, 0, 0, 0, 0, 0, 0, 0 }, "trailing ::")
t.list_eq(ip.parse_v6("::ffff:192.0.2.128"),
          { 0, 0, 0, 0, 0, 0xffff, 0xc000, 0x0280 }, "IPv4-mapped")

t.eq(ip.normalise("2001:0DB8::0001"), "2001:db8:0:0:0:0:0:1",
     "normalises case and compression")
t.eq(ip.normalise("::1"), ip.normalise("0:0:0:0:0:0:0:1"),
     "two spellings normalise identically")

t.is_nil(ip.parse_v6("1::2::3"), "two :: groups")
t.is_nil(ip.parse_v6("1:2:3:4:5:6:7"), "too few groups without ::")
t.is_nil(ip.parse_v6("1:2:3:4:5:6:7:8:9"), "too many groups")
t.is_nil(ip.parse_v6("1:2:3:4:5:6:7:8::"), ":: standing for zero groups")
t.is_nil(ip.parse_v6("12345::"), "group too long")
t.is_nil(ip.parse_v6(":1:2"), "leading single colon")
t.is_nil(ip.parse_v6("1:2:"), "trailing single colon")
t.is_nil(ip.parse_v6("2001:db8::zz"), "non-hex digit")
t.is_nil(ip.parse_v6("192.0.2.1::1"), "IPv4 literal not in final position")
t.is_nil(ip.parse_v6(("f"):rep(8000)), "oversized input")

--------------------------------------------------------------------------
t.section("generic validation")
--------------------------------------------------------------------------

t.ok(ip.is_valid("10.0.0.1"), "v4 accepted")
t.ok(ip.is_valid("2001:db8::1"), "v6 accepted")
t.ok(not ip.is_valid("10.0.0.1, 10.0.0.2"), "comma-joined list rejected")
t.ok(not ip.is_valid("evil"), "junk rejected")
t.ok(not ip.is_valid("10.0.0.1:8080"), "host:port rejected")

--------------------------------------------------------------------------
t.section("CIDR matching")
--------------------------------------------------------------------------

local function m(addr, cidr)
    local c = ip.parse_cidr(cidr)
    if not c then return "BAD_CIDR" end
    return ip.match_any(addr, { c })
end

t.eq(m("10.1.2.3", "10.0.0.0/8"), true, "inside /8")
t.eq(m("11.1.2.3", "10.0.0.0/8"), false, "outside /8")
t.eq(m("192.168.1.255", "192.168.1.0/24"), true, "top of /24")
t.eq(m("192.168.2.0", "192.168.1.0/24"), false, "just past /24")
t.eq(m("1.2.3.4", "1.2.3.4"), true, "bare address is /32")
t.eq(m("1.2.3.5", "1.2.3.4"), false, "bare address excludes neighbour")
t.eq(m("0.0.0.0", "0.0.0.0/0"), true, "/0 matches everything (v4)")
t.eq(m("203.0.113.9", "0.0.0.0/0"), true, "/0 matches high addresses")

-- Addresses above 127.255.255.255 go negative under tobit; the mask
-- arithmetic has to stay consistent across that boundary.
t.eq(m("224.0.0.1", "224.0.0.0/4"), true, "high address inside /4")
t.eq(m("223.255.255.255", "224.0.0.0/4"), false, "high address outside /4")
t.eq(m("172.64.5.6", "172.64.0.0/13"), true, "Cloudflare-style /13")
t.eq(m("172.72.0.1", "172.64.0.0/13"), false, "past a /13 boundary")

t.eq(m("2001:db8:1:2::5", "2001:db8::/32"), true, "inside v6 /32")
t.eq(m("2001:db9::1", "2001:db8::/32"), false, "outside v6 /32")
t.eq(m("2a06:98c7::1", "2a06:98c0::/29"), true, "inside a /29 (sub-group mask)")
t.eq(m("2a06:98c8::1", "2a06:98c0::/29"), false, "outside a /29")
t.eq(m("2001:db8::1", "10.0.0.0/8"), false, "family mismatch v6 against v4")
t.eq(m("10.0.0.1", "2001:db8::/32"), false, "family mismatch v4 against v6")

t.is_nil(ip.parse_cidr("10.0.0.0/33"), "prefix beyond v4 range")
t.is_nil(ip.parse_cidr("2001:db8::/129"), "prefix beyond v6 range")
t.is_nil(ip.parse_cidr("10.0.0.0/-1"), "negative prefix")
t.is_nil(ip.parse_cidr("garbage/8"), "unparsable network")

local ok_list, bad = ip.compile_cidrs({ "10.0.0.0/8", "nonsense", "2001:db8::/32" })
t.eq(#ok_list, 2, "compiles the valid entries")
t.list_eq(bad, { "nonsense" }, "reports the invalid entry")

--------------------------------------------------------------------------
t.section("prefix key")
--------------------------------------------------------------------------

t.eq(ip.prefix_key("203.0.113.45"), "4:203.0.113", "IPv4 collapses to /24")
t.eq(ip.prefix_key("203.0.113.1"), ip.prefix_key("203.0.113.254"),
     "same /24 shares a key")
t.ok(ip.prefix_key("203.0.113.1") ~= ip.prefix_key("203.0.114.1"),
     "different /24 differs")

t.eq(ip.prefix_key("2001:db8:1:2:3:4:5:6"), "6:2001:db8:1:2",
     "IPv6 collapses to /64")
t.eq(ip.prefix_key("2001:db8:1:2::aaaa"), ip.prefix_key("2001:db8:1:2::bbbb"),
     "privacy-extension rotation stays in one bucket")
t.ok(ip.prefix_key("2001:db8:1:2::1") ~= ip.prefix_key("2001:db8:1:3::1"),
     "different /64 differs")

t.is_nil(ip.prefix_key("nonsense"), "unparsable input yields nil")

t.finish()
