-- Cerberus v0.6 difficulty resolution in the Lua solver's native bit units.
local store = require "pow.store"
local session = require "pow.session"
local M = {}

-- nginx variables are strings. Reject decimals, exponents and signed
-- 64-bit overflow before conversion to a Lua double.
local function escalation(raw)
    if type(raw) ~= "string" then return 0 end
    local digits = raw:match("^%s*%+?(%d+)%s*$")
    if not digits then return 0 end
    digits = digits:gsub("^0+", "")
    if #digits > 19 or (#digits == 19 and digits > "9223372036854775807") then
        return 0
    end
    return tonumber(digits) or 0
end

function M.difficulty(cfg, route, vars)
    local base = route.difficulty_bits or cfg.difficulty_bits
    assert(type(base) == "number" and base % 1 == 0 and base >= 8 and base <= 28,
           "route difficulty_bits must be an integer between 8 and 28")
    local raised = route.difficulty_var and escalation(vars[route.difficulty_var]) or 0
    return math.min(cfg.max_difficulty_bits, math.max(base, raised))
end

-- Check the signed fingerprint and tier before touching the budget.
-- A live lower-tier approval remains usable while a step-up is pending.
function M.access(cfg, token, bind, required)
    local tag, bits = session.approval(cfg, token, bind)
    if not tag then return false end
    if bits >= required then return store.spend(tag) end
    if store.has_approval(tag) then
        return false, "step:" .. tag .. ":" .. required
    end
    return false
end

return M
