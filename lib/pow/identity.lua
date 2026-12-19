-- Resolving who the request is from.
--
-- Two distinct notions come out of here and they must not be conflated:
--
--   bind     -- what a session and a challenge are cryptographically tied to.
--               Follows POW_BIND_MODE and may be empty.
--   rate_key -- what rate limiting counts against. Always derived from the
--               network prefix, regardless of bind mode, because
--               POW_BIND_MODE=none must not collapse every client in the world
--               into one shared counter.

local ipaddr = require "pow.ipaddr"

local M = {}

local WARN_INTERVAL = 10          -- seconds, per worker, per message kind
local last_warn = {}

-- Forwarded headers are attacker-controlled and an attacker who wants the
-- disk full will happily send them on every request.
local function warn_throttled(kind, msg)
    local now = ngx.now()
    if (last_warn[kind] or 0) + WARN_INTERVAL > now then return end
    last_warn[kind] = now
    ngx.log(ngx.WARN, "[PoW] ", msg)
end

-- A repeated header arrives as a table. Anything that is not a single string
-- is not usable input.
local function single(headers, name)
    local v = headers[name]
    if type(v) ~= "string" then return nil end
    if #v == 0 or #v > 512 then return nil end
    return v
end

local function split_csv(s)
    local out = {}
    for item in s:gmatch("[^,]+") do
        out[#out + 1] = item:match("^%s*(.-)%s*$")
    end
    return out
end

--------------------------------------------------------------------------

-- Returns the client address as a string.
--
-- The address is only taken from a forwarded header when the immediate peer
-- is in the trusted list. Skipping that check is the difference between "our
-- proxy tells us the client address" and "the client tells us its address".
local function resolve_ip(cfg, headers)
    local peer = ngx.var.remote_addr or ""

    if cfg.proxy_mode == "direct" then
        if headers["x-forwarded-for"] or headers["cf-connecting-ip"] then
            warn_throttled("direct_fwd",
                "forwarded headers present but POW_PROXY_MODE=direct, ignoring")
        end
        return peer, false
    end

    if not ipaddr.match_any(peer, cfg.trusted) then
        warn_throttled("untrusted_peer",
            "forwarded headers from peer outside POW_TRUSTED_PROXIES (" ..
            peer .. "), ignoring")
        return peer, false
    end

    local raw
    if cfg.proxy_mode == "cloudflare" then
        raw = single(headers, "cf-connecting-ip")
    else
        local xff = single(headers, "x-forwarded-for")
        if xff then
            local list = split_csv(xff)
            -- Proxies append. The rightmost entries were written by hops we
            -- trust; everything to their left came from the client and is
            -- worth exactly nothing.
            raw = list[#list - cfg.xff_depth + 1]
        end
    end

    if not raw then return peer, false end

    -- Normalising rather than passing the literal through keeps two spellings
    -- of one address from becoming two identities, and keeps unbounded junk
    -- out of shared-dict keys and MAC inputs.
    local norm = ipaddr.normalise(raw)
    if not norm then
        warn_throttled("bad_fwd",
            "unparsable address in forwarded header from " .. peer)
        return peer, false
    end
    return norm, true
end

--------------------------------------------------------------------------

function M.resolve(cfg, headers)
    local ip, forwarded = resolve_ip(cfg, headers)

    -- remote_addr is not always an IP literal (unix: for unix sockets). It
    -- comes from nginx rather than the wire, so using it verbatim is safe.
    local prefix = ipaddr.prefix_key(ip) or ("raw:" .. ip)

    local bind, block_key
    if cfg.policy == "cerberus" then
        block_key = ipaddr.block_key(ip, cfg.v4_prefix, cfg.v6_prefix)
        -- Length-prefix the request headers so delimiters inside a field
        -- cannot move bytes from one part of the fingerprint to another.
        local function field(name)
            local value = headers[name] or ""
            if type(value) == "table" then value = value[1] end
            return #value .. ":" .. value
        end
        bind = "cerberus:" .. (ipaddr.normalise(ip) or ip) .. "|" ..
               field("user-agent") .. field("accept-language")
    elseif cfg.bind_mode == "none" then
        bind = ""
    elseif cfg.bind_mode == "exact" then
        bind = "x:" .. (ipaddr.normalise(ip) or ip)
    else
        bind = prefix
    end

    return {
        ip        = ip,
        forwarded = forwarded,
        bind      = bind,
        rate_key  = prefix,
        block_key = block_key,
    }
end

M.single_header = single
M.split_csv     = split_csv

return M
