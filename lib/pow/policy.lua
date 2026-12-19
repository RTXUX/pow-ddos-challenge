-- Cerberus v0.6 difficulty resolution in the Lua solver's native bit units.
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

-- A trusted nginx map supplies the location baseline. A literal Lua
-- location override takes precedence. A separate request variable can
-- only raise that baseline. Invalid nonempty settings fail closed.
function M.difficulty(cfg, route, vars)
    local base = route.difficulty_bits
    if base == nil then
        local mapped = vars.pow_required_bits
        if mapped and mapped ~= "" then
            if not mapped:match("^%d+$") then return nil end
            base = tonumber(mapped)
        end
    end
    local overridden = base ~= nil
    if not overridden then base = cfg.difficulty_bits end
    if type(base) ~= "number" or base % 1 ~= 0 or base < 8 or base > 28 then
        return nil
    end
    local raised = route.difficulty_var and escalation(vars[route.difficulty_var]) or 0
    return math.min(cfg.max_difficulty_bits or 28, math.max(base, raised)), overridden or raised > base
end

-- Check the signed fingerprint and tier before touching the budget.
-- A live lower-tier approval remains usable while a step-up is pending.
function M.access(cfg, token, bind, required)
    local tag, bits = session.approval(cfg, token, bind)
    if not tag then return false end
    if bits >= required then return cfg.store:spend(tag) end
    if cfg.store:has_approval(tag) then
        return false, "step:" .. tag .. ":" .. required
    end
    return false
end

return M
