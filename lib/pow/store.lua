-- Shared-memory state: rate limiting, single-use challenge ids, counters.
--
-- Rate counters and challenge ids live in separate zones on purpose. Sharing
-- one zone means a flood of challenge ids evicts the rate counters through
-- LRU, and rate limiting switches itself off at exactly the moment it is
-- needed -- silently, because eviction is not an error.

local M = {}

local RATE_WINDOW  = 60     -- seconds
local BUCKET_TTL   = 120    -- two windows, so the previous bucket survives
local STATS_TTL    = 0      -- counters never expire on their own

M.__index = M

function M.new(cfg)
    local self = setmetatable({
        dicts = {},
        prefix = cfg.name == "default" and "" or "@" .. cfg.name .. ":",
        fail_mode = cfg.fail_mode,
        enforce_approval = cfg.policy == "cerberus",
    }, M)
    local shared = ngx.shared or {}
    local missing = {}

    local wanted = {
        rate  = cfg.dict_rate,
        nonce = cfg.dict_nonce,
        stats = cfg.dict_stats,
    }
    if cfg.policy == "cerberus" then
        wanted.approval = "pow_approval"
        wanted.pending = "pow_pending"
        wanted.block = "pow_block"
    end
    for key, name in pairs(wanted) do
        self.dicts[key] = shared[name]
        if not self.dicts[key] then missing[#missing + 1] = name end
    end
    return self, missing
end

-- What to do when the backing store cannot answer. `closed` is the default:
-- an unenforceable gate should say so rather than wave everything through.
function M:on_failure(what, err)
    ngx.log(ngx.ERR, "[PoW] store failure in ", what, ": ", tostring(err),
                     " (fail_mode=", self.fail_mode, ")")
    self:bump("store_failure")
    return self.fail_mode == "open"
end

--------------------------------------------------------------------------
-- Rate limiting
--------------------------------------------------------------------------

-- Sliding window over two fixed buckets: the current one plus a decaying
-- share of the previous. A single tumbling window lets twice the limit
-- through across a bucket boundary, which is precisely when a flood arrives.
--
-- Returns: allowed (boolean), estimate (number)
function M:rate_check(kind, key, limit)
    local d = self.dicts.rate
    if not d then return self:on_failure("rate_check", "zone not configured"), 0 end

    local now  = ngx.now()
    local slot = math.floor(now / RATE_WINDOW)
    local base = self.prefix .. kind .. ":" .. key .. ":"

    local cur, err = d:incr(base .. slot, 1, 0, BUCKET_TTL)
    if not cur then return self:on_failure("rate_check", err), 0 end

    local prev = d:get(base .. (slot - 1)) or 0
    local carry = 1 - ((now % RATE_WINDOW) / RATE_WINDOW)
    local estimate = prev * carry + cur

    return estimate <= limit, estimate
end

--------------------------------------------------------------------------
-- Single-use challenge ids
--------------------------------------------------------------------------

-- Atomic claim. `add` succeeds only if the key is absent, so two workers
-- racing on the same id cannot both win -- unlike a get/set pair with a
-- proof-of-work verification sitting between the two halves.
--
-- Returns: true | false,"replay" | nil,err
function M:claim(rid, ttl)
    local d = self.dicts.nonce
    if not d then
        if self:on_failure("claim", "zone not configured") and not self.enforce_approval then return true end
        return nil, "unavailable"
    end

    -- Session and Cerberus profiles can share this zone. Never evict a live claim.
    local ok, err = d:safe_add(self.prefix .. "n:" .. rid, 1, ttl)
    if ok then return true end
    if err == "exists" then return false, "replay" end

    if self:on_failure("claim", err) and not self.enforce_approval then return true end
    return nil, err
end

-- Releases a claim taken before verification, so an honest client that
-- submitted a wrong answer does not burn its challenge.
function M:release(rid)
    local d = self.dicts.nonce
    if d then d:delete(self.prefix .. "n:" .. rid) end
end

--------------------------------------------------------------------------
-- Cerberus policy. Never evict a live block or replay marker to make
-- space. An allocation failure must not issue an untracked approval.
--------------------------------------------------------------------------

function M:blocked(key)
    return self.dicts.block:get(self.prefix .. key) ~= nil
end

function M:has_approval(tag)
    return (self.dicts.approval:get(self.prefix .. tag) or 0) > 0
end

function M:spend(tag)
    -- No initial value: a missing or expired counter cannot be recreated.
    local left = self.dicts.approval:incr(self.prefix .. tag, -1)
    return left and left >= 0
end

function M:failed(what, err)
    self:on_failure(what, err)
    return nil
end

-- One pending charge per unauthenticated issue, or per live approval
-- and target difficulty. Repeated step-ups still get fresh challenges.
function M:pending(cfg, key, rid, window, step)
    key = self.prefix .. key
    rid = self.prefix .. rid
    local d = self.dicts.pending
    if step then
        step = self.prefix .. step
        local first, err = d:safe_add(step, rid, cfg.pending_ttl)
        if not first then
            if err ~= "exists" then return self:failed("step", err) end
            local original = d:get(step)
            if not original then return self:failed("step", "expired") end
            local ok, why = d:safe_add("alias:" .. rid, original, window)
            if not ok then return self:failed("alias", why) end
            return true
        end
    end

    local function abort(what, err)
        if step then d:delete(step) end
        return self:failed(what, err)
    end
    -- Name each pending window after its first random challenge ID. A
    -- block can end before old challenges expire. Those challenges can
    -- still earn an approval, but cannot settle charges in a new window.
    local fresh, err = d:safe_add(key, rid, cfg.pending_ttl)
    if not fresh and err ~= "exists" then return abort("window", err) end
    local generation = fresh and rid or d:get(key)
    if not generation then return abort("window", "expired") end
    local counter = "count:" .. generation
    local added, init_err = d:safe_add(counter, 0, cfg.pending_ttl)
    if not added and init_err ~= "exists" then return abort("pending", init_err) end
    local count, why = d:incr(counter, 1)
    if not count then return abort("pending", why) end
    if count > cfg.max_pending then
        local ok, reason = self.dicts.block:safe_add(key, true, cfg.block_ttl)
        if not ok and reason ~= "exists" then return abort("block", reason) end
        d:delete(key)
        d:delete(counter)
        return false
    end

    -- Restart the window when a fully paid prefix gets a new challenge.
    if count == 1 and not fresh then
        d:expire(counter, cfg.pending_ttl)
        d:expire(key, cfg.pending_ttl)
    end
    local ttl = step and cfg.pending_ttl or math.min(cfg.pending_ttl, window)
    local ok, reason = d:safe_add("due:" .. generation .. ":" .. rid, 1, ttl)
    if not ok then
        d:incr(counter, -1)
        return abort("receipt", reason)
    end
    return true
end

function M:approve(cfg, key, rid, tag)
    key = self.prefix .. key
    rid = self.prefix .. rid
    local ok, err = self.dicts.approval:safe_add(self.prefix .. tag, cfg.access_per_approval, cfg.expire)
    if not ok then return self:failed("approval", err) end
    local d = self.dicts.pending
    local generation = d:get(key)
    if not generation then return true end
    local original = d:get("alias:" .. rid) or rid
    local due = "due:" .. generation .. ":" .. original
    if d:incr(due, -1) == 0 then
        d:delete(due)
        d:incr("count:" .. generation, -1)
    end
    return true
end

--------------------------------------------------------------------------
-- Counters
--------------------------------------------------------------------------

function M:bump(name, by)
    local d = self.dicts.stats
    if not d then return end
    d:incr(self.prefix .. "c:" .. name, by or 1, 0, STATS_TTL)
end

function M:counters()
    local d = self.dicts.stats
    if not d then return {} end
    local out = {}
    local prefix = self.prefix .. "c:"
    for _, k in ipairs(d:get_keys(256)) do
        if k:sub(1, #prefix) == prefix then out[k:sub(#prefix + 1)] = d:get(k) end
    end
    return out
end

--------------------------------------------------------------------------
-- Adaptive difficulty
--------------------------------------------------------------------------

-- Issue rate is tracked in 10-second buckets. The extra difficulty is
-- recomputed from the previous complete bucket, so a burst raises the price
-- within ten seconds instead of whenever an operator happens to notice.
local ADAPT_BUCKET = 10

function M:record_issue()
    local d = self.dicts.stats
    if not d then return end
    d:incr(self.prefix .. "a:" .. math.floor(ngx.now() / ADAPT_BUCKET), 1, 0, ADAPT_BUCKET * 3)
end

function M:adaptive_bits(threshold)
    local d = self.dicts.stats
    if not d then return 0 end

    local prev = d:get(self.prefix .. "a:" .. (math.floor(ngx.now() / ADAPT_BUCKET) - 1))
    if not prev then return 0 end

    local rate = prev / ADAPT_BUCKET
    if rate <= threshold then return 0 end

    -- One extra bit per doubling past the threshold: the cost to an attacker
    -- rises with the size of the flood, and stops at +6 so a bad threshold
    -- cannot lock out humans entirely.
    local bits = math.floor(math.log(rate / threshold) / math.log(2)) + 1
    return math.max(0, math.min(6, bits))
end

--------------------------------------------------------------------------
-- Health
--------------------------------------------------------------------------

-- Capacity headroom, reported so that a zone filling up is visible before it
-- starts evicting.
function M:health()
    local out = {}
    for key, d in pairs(self.dicts) do
        if d then
            -- Indexed, not called: `d:capacity` is a call with no arguments.
            -- Both methods postdate OpenResty 1.11, so the guard is only for
            -- very old builds.
            out[key] = {
                capacity   = d.capacity   and d:capacity()   or nil,
                free_space = d.free_space and d:free_space() or nil,
            }
        end
    end
    return out
end

M.RATE_WINDOW = RATE_WINDOW

return M
