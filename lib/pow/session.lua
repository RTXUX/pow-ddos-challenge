-- Session token and cookie handling.
--
-- Wire format:
--     s1.<issued_at>.<tag>         (legacy, no route difficulty)
--     s2.<issued_at>.<bits>.<rid>.<tag>  (Cerberus approval)
--     s3.<issued_at>.<bits>.<tag>   (stateless session)
--
-- The issue time travels inside the signed token, so validity is measured
-- from when the work was actually done. Deriving the token from a global time
-- bucket instead -- f(bind, floor(now/expire)) -- gives every client a session
-- of random length between zero and the configured maximum, and expires all of
-- them simultaneously at each bucket boundary. That produces the exact traffic
-- spike this module exists to absorb, once per period, self-inflicted.

local crypto = require "pow.crypto"

local M = {}

local CLOCK_SKEW = 60

-- Two names because __Host- is only honoured alongside Secure. A deployment
-- that is not on TLS still gets a working cookie, just without the extra
-- guarantee that no sibling host can overwrite it.
local NAME_SECURE   = "__Host-pow"
local NAME_INSECURE = "pow_session"

--------------------------------------------------------------------------

local function sign(cfg, bind, issued_at)
    return crypto.tag(cfg.k_session, "pow.s1|" .. bind .. "|" .. issued_at)
end

-- TLS is decided from the connection unless a trusted proxy says otherwise;
-- behind a TLS-terminating proxy ngx.var.scheme reports the internal hop.
local function is_secure(cfg, headers, forwarded_ok)
    if cfg.cookie_secure == "on"  then return true end
    if cfg.cookie_secure == "off" then return false end
    if ngx.var.scheme == "https" then return true end
    if forwarded_ok then
        local proto = headers["x-forwarded-proto"]
        if type(proto) == "string" and proto:lower() == "https" then
            return true
        end
    end
    return false
end

function M.cookie_name(secure)
    return secure and NAME_SECURE or NAME_INSECURE
end

--------------------------------------------------------------------------

function M.issue(cfg, bind, now, bits)
    local issued_at = now or ngx.time()
    if bits then
        local payload = "s3." .. issued_at .. "." .. bits
        return payload .. "." .. crypto.tag(cfg.k_session, payload .. "|" .. bind)
    end
    return "s1." .. issued_at .. "." .. sign(cfg, bind, issued_at)
end

function M.verify(cfg, token, bind, now, required)
    if type(token) ~= "string" or #token < 10 or #token > 128 then
        return false
    end

    local payload, ts, bits, tag = token:match("^(s3%.(%d+)%.(%d+))%.([%w_%-]+)$")
    if payload then
        if not crypto.const_eq(tag, crypto.tag(cfg.k_session, payload .. "|" .. bind)) then
            return false
        end
        if tonumber(bits) < (required or cfg.difficulty_bits) then return false end
    else
        -- A legacy cookie cannot demonstrate which tier it solved.
        if required then return false end
        ts, tag = token:match("^s1%.(%d+)%.([%w_%-]+)$")
        if not ts or not crypto.const_eq(tag, sign(cfg, bind, ts)) then return false end
    end

    ts = tonumber(ts)
    if not ts then return false end

    now = now or ngx.time()
    if ts > now + CLOCK_SKEW then return false end
    if now - ts >= cfg.expire then return false end

    return true
end

--------------------------------------------------------------------------

-- Cerberus approvals carry the verified difficulty and a unique challenge
-- ID. The authenticated tag doubles as the shared counter key. Separate
-- versioning ensures a stateless s1 cookie can never grant a paid use.
function M.approve(cfg, bind, info, now)
    local payload = table.concat({ "s2", now or ngx.time(), info.bits, info.rid }, ".")
    local tag = crypto.tag(cfg.k_session, payload .. "|" .. bind)
    return payload .. "." .. tag, tag
end

function M.approval(cfg, token, bind, now)
    if type(token) ~= "string" or #token > 128 then return nil end
    local payload, ts, bits, rid, tag =
        token:match("^(s2%.(%d+)%.(%d+)%.([%w_%-]+))%.([%w_%-]+)$")
    if not payload or #rid ~= 12 then return nil end
    if not crypto.const_eq(tag, crypto.tag(cfg.k_session, payload .. "|" .. bind)) then
        return nil
    end
    now = now or ngx.time()
    ts, bits = tonumber(ts), tonumber(bits)
    if ts > now + CLOCK_SKEW or now - ts >= cfg.expire then return nil end
    if bits < 8 or bits > 28 then return nil end
    return tag, bits
end

-- Reads whichever cookie name the current scheme implies.
--
-- Parsed from the header rather than via $cookie_*: the secure name contains
-- a hyphen, and how nginx resolves a prefix variable with one is not
-- something worth depending on.
function M.read(cfg, headers, forwarded_ok)
    local secure = is_secure(cfg, headers, forwarded_ok)
    return M.from_header(headers, M.cookie_name(secure) .. (cfg.cookie_suffix or "")), secure
end

function M.from_header(headers, name)
    local raw = headers["cookie"]
    if type(raw) == "table" then raw = table.concat(raw, "; ") end
    if type(raw) ~= "string" then return nil end
    for pair in raw:gmatch("[^;]+") do
        local k, v = pair:match("^%s*([^=%s]+)%s*=%s*(.-)%s*$")
        if k == name then return v end
    end
    return nil
end

function M.set_cookie(cfg, token, secure)
    local parts = {
        M.cookie_name(secure), cfg.cookie_suffix or "", "=", token,
        "; Path=/; Max-Age=", token == "" and 0 or cfg.expire,
        "; HttpOnly; SameSite=Lax",
    }
    if secure then parts[#parts + 1] = "; Secure" end
    return table.concat(parts)
end

M.is_secure     = is_secure
M.NAME_SECURE   = NAME_SECURE
M.NAME_INSECURE = NAME_INSECURE

return M
