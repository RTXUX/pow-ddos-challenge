local t = require "spec.helper"
local config = require "pow.config"
local policy = require "pow.policy"
local session = require "pow.session"
local ipaddr = require "pow.ipaddr"

local function load(opts)
    opts.secret = ("s"):rep(32)
    opts.policy = opts.policy or "cerberus"
    return config.load(opts)
end

t.section("policy configuration")
local cfg = load({})
t.eq(cfg.max_pending, 128, "default pending")
t.eq(cfg.pending_ttl, 3600, "default pending window")
t.eq(cfg.block_ttl, 86400, "default block time")
t.eq(cfg.access_per_approval, 8, "default access budget")
t.eq(cfg.expire, 3600, "default approval lifetime")
t.eq(cfg.difficulty_bits, 8, "two bits per Cerberus difficulty unit")
t.eq(cfg.max_difficulty_bits, 24, "default cap")
t.eq(load({ difficulty_bits = 26 }).max_difficulty_bits, 26, "baseline above default cap")
for key, value in pairs({
    policy = "typo", drop = "maybe", max_pending = 0, pending_ttl = 0,
    approval_ttl = -1, block_ttl = "1h", access_per_approval = 2.5,
    v4_prefix = 33, v6_prefix = 65, header_name = "a\nb", max_difficulty_bits = 29,
}) do
    t.ok(not pcall(load, { [key] = value }), "reject invalid " .. key)
end
t.ok(not pcall(load, { difficulty_bits = 10, max_difficulty_bits = 9 }), "invalid cap")

t.section("subnets")
local function key(ip) return ipaddr.block_key(ip, 25, 53) end
t.eq(key("192.0.2.1"), key("::ffff:192.0.2.127"), "mapped IPv4 uses same block")
t.ok(key("192.0.2.1") ~= key("192.0.2.128"), "non-octet IPv4 split")
t.eq(key("2001:db8:1:800::1"), key("2001:db8:1:fff::2"), "non-word IPv6 prefix")
t.ok(key("2001:db8:1:800::1") ~= key("2001:db8:1:1000::1"), "different IPv6 subnet")

t.section("difficulty")
cfg = load({ difficulty_bits = 12 })
local function bits(n, raw)
    return policy.difficulty(cfg, { difficulty_bits = n, difficulty_var = "risk" }, { risk = raw })
end
t.eq(bits(nil), 12, "global")
t.eq(bits(9), 9, "route can lower baseline")
t.eq(bits(16, "8"), 16, "variable cannot lower route")
t.eq(bits(12, " 18 "), 18, "variable escalates")
t.eq(bits(28), 24, "route is capped")
t.eq(bits(nil, "9223372036854775807"), 24, "large int64 is capped")
for _, raw in ipairs({ "0", "12.5", "-15", "1e2", "0xff", "9223372036854775808", "garbage" }) do
    t.eq(bits(nil, raw), 12, "ignore " .. raw)
end

t.section("nginx required bits")
local vars = {pow_required_bits = "21", risk = "23"}
t.eq(policy.difficulty(cfg, {}, vars), 21, "nginx route baseline")
t.eq(policy.difficulty(cfg, {difficulty_bits = 16}, vars), 16, "literal override wins")
t.eq(policy.difficulty(cfg, {difficulty_var = "risk"}, vars), 23, "risk raises mapped baseline")
t.eq(policy.difficulty(cfg, {}, {pow_required_bits = "28"}), 24, "mapped cap")
t.eq(policy.difficulty(cfg, {}, {pow_required_bits = ""}), 12, "empty uses profile")
for _, bad in ipairs({"oops", "21.5", "1e1", "7", "29"}) do
    t.is_nil(policy.difficulty(cfg, {}, {pow_required_bits = bad}), "invalid map " .. bad)
end

t.section("authenticated approval")
local now = 1800000000
local info = { rid = "AAAAAAAAAAAA", bits = 12 }
local token, tag = session.approve(cfg, "alice", info, now)
local id, tier = session.approval(cfg, token, "alice", now)
t.eq(id, tag, "approval ID round trip")
t.eq(tier, 12, "signed tier")
t.is_nil(session.approval(cfg, token, "bob", now), "different identity")
t.is_nil(session.approval(cfg, token, "alice", now + cfg.expire), "expired")
t.is_nil(session.approval(cfg, token:gsub("%.12%.", ".24."), "alice", now), "tier tampering")
t.is_nil(session.approval(cfg, session.issue(cfg, "alice", now), "alice", now), "stateless token")
t.ok(not session.verify(cfg, token, "alice", now), "approval cannot grant a stateless session")
t.finish()
