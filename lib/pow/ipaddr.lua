-- IP address parsing, normalisation and CIDR matching.
--
-- Everything that reaches this module may be attacker-controlled: forwarded
-- headers are raw request data. Anything that fails to parse is rejected
-- rather than passed through, because the parsed value ends up in shared-dict
-- keys and in MAC inputs.

local bit = require "bit"

local band, bor, bnot = bit.band, bit.bor, bit.bnot
local rshift, tobit   = bit.rshift, bit.tobit
local str_find, str_sub, str_match = string.find, string.sub, string.match
local format = string.format
local floor  = math.floor

local M = {}

--------------------------------------------------------------------------
-- IPv4
--------------------------------------------------------------------------

-- Returns a normalised int32 (via tobit, so 224.0.0.0 and up come back
-- negative -- consistent with the mask arithmetic below) or nil.
function M.parse_v4(s)
    if type(s) ~= "string" or #s < 7 or #s > 15 then return nil end
    local a, b, c, d = str_match(s, "^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
    if not a then return nil end

    local parts = { a, b, c, d }
    local acc = 0
    for i = 1, 4 do
        local p = parts[i]
        -- Reject "01" and friends: leading zeros are read as octal by some
        -- parsers, which is a classic way to smuggle a different address past
        -- an allowlist than the one the next hop will see.
        if #p > 3 or (#p > 1 and str_sub(p, 1, 1) == "0") then return nil end
        local n = tonumber(p)
        if n > 255 then return nil end
        acc = acc * 256 + n
    end
    return tobit(acc)
end

--------------------------------------------------------------------------
-- IPv6
--------------------------------------------------------------------------

local function push_group(list, tok, allow_v4)
    if str_find(tok, ".", 1, true) then
        if not allow_v4 then return false end
        local v4 = M.parse_v4(tok)
        if not v4 then return false end
        list[#list + 1] = band(rshift(v4, 16), 0xFFFF)
        list[#list + 1] = band(v4, 0xFFFF)
        return true
    end
    if #tok > 4 then return false end
    local n = tonumber(tok, 16)
    if not n then return false end
    list[#list + 1] = n
    return true
end

local function scan_groups(s, list, tail_allows_v4)
    if not s or s == "" then return true end
    if str_sub(s, 1, 1) == ":" or str_sub(s, -1) == ":" then return false end
    -- Collect first so the "IPv4 suffix must be last" rule can be enforced.
    local toks = {}
    for tok in s:gmatch("[^:]+") do
        toks[#toks + 1] = tok
    end
    for i = 1, #toks do
        local last = (i == #toks)
        if not push_group(list, toks[i], last and tail_allows_v4) then
            return false
        end
    end
    return true
end

-- Returns an array of 8 uint16 groups, or nil.
function M.parse_v6(s)
    if type(s) ~= "string" or #s < 2 or #s > 45 then return nil end
    if str_find(s, "[^0-9a-fA-F:%.]") then return nil end

    local dc_s, dc_e = str_find(s, "::", 1, true)
    if dc_s and str_find(s, "::", dc_e + 1, true) then return nil end -- two "::"

    -- An embedded IPv4 literal is only legal as the final component.
    local dot = str_find(s, ".", 1, true)
    if dot then
        local last_colon = str_match(s, "^.*()%:")
        if not last_colon or dot < last_colon then return nil end
    end

    local head, tail
    if dc_s then
        head, tail = str_sub(s, 1, dc_s - 1), str_sub(s, dc_e + 1)
    else
        head, tail = s, nil
    end

    local h, t = {}, {}
    if not scan_groups(head, h, tail == nil) then return nil end
    if not scan_groups(tail, t, true) then return nil end

    local total = #h + #t
    if dc_s then
        -- "::" must stand for at least one group; a fully written address
        -- has no business containing it.
        if total > 7 then return nil end
    elseif total ~= 8 then
        return nil
    end

    local out = {}
    for i = 1, #h do out[#out + 1] = h[i] end
    for _ = 1, 8 - total do out[#out + 1] = 0 end
    for i = 1, #t do out[#out + 1] = t[i] end
    return out
end

--------------------------------------------------------------------------
-- Generic entry points
--------------------------------------------------------------------------

-- Returns family (4 or 6) and the parsed value, or nil.
function M.parse(s)
    local v4 = M.parse_v4(s)
    if v4 then return 4, v4 end
    local v6 = M.parse_v6(s)
    if v6 then return 6, v6 end
    return nil
end

function M.is_valid(s)
    return M.parse(s) ~= nil
end

-- Canonical text form. Used wherever an address becomes part of a key or a
-- MAC input, so that two spellings of one address cannot become two
-- identities.
function M.normalise(s)
    local fam, v = M.parse(s)
    if not fam then return nil end
    if fam == 4 then
        return format("%d.%d.%d.%d",
            band(rshift(v, 24), 0xFF), band(rshift(v, 16), 0xFF),
            band(rshift(v, 8), 0xFF),  band(v, 0xFF))
    end
    return format("%x:%x:%x:%x:%x:%x:%x:%x",
        v[1], v[2], v[3], v[4], v[5], v[6], v[7], v[8])
end

--------------------------------------------------------------------------
-- CIDR
--------------------------------------------------------------------------

local function v4_mask(prefix)
    if prefix <= 0 then return tobit(0) end
    if prefix >= 32 then return tobit(-1) end
    return tobit(bnot(rshift(tobit(-1), prefix)))
end

-- "10.0.0.0/8" | "2400:cb00::/32" | bare address (implicit /32 or /128)
function M.parse_cidr(s)
    if type(s) ~= "string" then return nil end
    local addr, plen = str_match(s, "^([^/]+)/(%d+)$")
    if not addr then
        addr, plen = s, nil
    end

    local fam, v = M.parse(addr)
    if not fam then return nil end

    local maxlen = (fam == 4) and 32 or 128
    local prefix
    if plen then
        prefix = tonumber(plen)
        if not prefix or prefix < 0 or prefix > maxlen then return nil end
    else
        prefix = maxlen
    end

    if fam == 4 then
        local mask = v4_mask(prefix)
        return { fam = 4, net = band(v, mask), mask = mask, prefix = prefix }
    end
    return { fam = 6, net = v, prefix = prefix }
end

local function v6_in(g, net, prefix)
    local full = floor(prefix / 16)
    for i = 1, full do
        if g[i] ~= net[i] then return false end
    end
    local rem = prefix % 16
    if rem > 0 then
        local mask = band(bnot(rshift(0xFFFF, rem)), 0xFFFF)
        if band(g[full + 1], mask) ~= band(net[full + 1], mask) then
            return false
        end
    end
    return true
end

function M.in_cidr(fam, v, cidr)
    if fam ~= cidr.fam then return false end
    if fam == 4 then return band(v, cidr.mask) == cidr.net end
    return v6_in(v, cidr.net, cidr.prefix)
end

-- Compiles a list of CIDR strings; returns the compiled list plus any entries
-- that failed to parse, so the caller can refuse to start on a typo instead of
-- silently trusting a smaller set of proxies than the operator intended.
function M.compile_cidrs(list)
    local out, bad = {}, {}
    for i = 1, #list do
        local c = M.parse_cidr(list[i])
        if c then out[#out + 1] = c else bad[#bad + 1] = list[i] end
    end
    return out, bad
end

function M.match_any(addr, cidrs)
    local fam, v = M.parse(addr)
    if not fam then return false end
    for i = 1, #cidrs do
        if M.in_cidr(fam, v, cidrs[i]) then return true end
    end
    return false
end

--------------------------------------------------------------------------
-- Network prefix key
--------------------------------------------------------------------------

-- Collapses an address to the unit we rate-limit and bind sessions to:
-- /24 for IPv4, /64 for IPv6.
--
-- Binding to a full address breaks real clients -- a phone moving between
-- Wi-Fi and LTE, or any IPv6 host with privacy extensions, changes address
-- mid-flow and would be handed an unsolvable loop. The trade is that a shared
-- NAT shares a session; that is the lesser problem.
function M.prefix_key(s)
    local fam, v = M.parse(s)
    if not fam then return nil end
    if fam == 4 then
        return format("4:%d.%d.%d",
            band(rshift(v, 24), 0xFF), band(rshift(v, 16), 0xFF),
            band(rshift(v, 8), 0xFF))
    end
    return format("6:%x:%x:%x:%x", v[1], v[2], v[3], v[4])
end

-- Configurable block prefixes are independent of the existing rate keys.
-- net.IP.To4 in Cerberus also treats IPv4-mapped IPv6 addresses as IPv4.
function M.block_key(ip, v4_prefix, v6_prefix)
    local fam, v = M.parse(ip)
    if not fam then return "raw:" .. ip end
    if fam == 6 and v[1] == 0 and v[2] == 0 and v[3] == 0 and v[4] == 0
       and v[5] == 0 and v[6] == 0xffff then
        fam, v = 4, tobit(v[7] * 65536 + v[8])
    end
    if fam == 4 then
        return "4/" .. v4_prefix .. ":" .. bit.tohex(band(v, v4_mask(v4_prefix)))
    end
    for i = 1, 4 do
        local bits = math.max(0, math.min(16, v6_prefix - (i - 1) * 16))
        v[i] = band(v[i], bnot(rshift(0xffff, bits)))
    end
    return format("6/%d:%x:%x:%x:%x", v6_prefix, v[1], v[2], v[3], v[4])
end

return M
