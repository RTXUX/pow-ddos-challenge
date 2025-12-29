-- Structured logging.
--
-- Fields are emitted in a declared order rather than by iterating a table:
-- pairs() ordering is undefined, and log lines whose field order changes
-- between requests cannot be parsed by anything downstream.
--
-- Levels matter as much as content. The default nginx error_log level is
-- `error`, so anything logged at INFO is invisible in a stock install --
-- which is how an event table ends up documenting lines nobody ever sees.
-- Security-relevant events go out at NOTICE.

local M = {}

local ORDER = {
    "ip", "bind", "event", "reason", "bits", "adaptive", "rid", "nonce",
    "age", "count", "limit", "ms", "signals", "uri",
}

-- Header-derived values reach the log. nginx rejects control characters in
-- header values, but a defence that relies on the layer below staying strict
-- is one refactor away from being a log-injection hole.
local function clean(v)
    v = tostring(v)
    if #v > 200 then v = v:sub(1, 200) .. "~" end
    return (v:gsub("[%z\1-\31\127]", "?"):gsub("%s", "_"))
end

function M.emit(level, event, fields)
    local parts = { "[PoW] ", event }
    for _, key in ipairs(ORDER) do
        local v = fields and fields[key]
        if v ~= nil then
            parts[#parts + 1] = " "
            parts[#parts + 1] = key
            parts[#parts + 1] = "="
            parts[#parts + 1] = clean(v)
        end
    end
    ngx.log(level, table.concat(parts))
end

function M.notice(event, fields) M.emit(ngx.NOTICE, event, fields) end
function M.info(event, fields)   M.emit(ngx.INFO,   event, fields) end
function M.warn(event, fields)   M.emit(ngx.WARN,   event, fields) end
function M.err(event, fields)    M.emit(ngx.ERR,    event, fields) end

M.clean = clean

return M
