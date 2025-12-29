-- Server-side request fingerprinting.
--
-- Produces extra difficulty bits, never a verdict. Nothing here blocks a
-- request: a false positive costs a suspicious client some CPU, not access.
-- That asymmetry is what makes the heuristics tolerable at all -- they are
-- guesses about a client from headers it fully controls.

local M = {}

local MAX_BITS = 6

-- Substring markers for clients that do not pretend to be browsers. Matched
-- anchored where the tool name is conventionally the first token, so that a
-- browser UA merely containing the word is not caught.
local TOOL_PREFIXES = {
    "^curl/", "^wget/", "^python%-", "^python/", "^go%-http%-client",
    "^java/", "^okhttp/", "^ruby", "^php/", "^node%-fetch", "^axios/",
    "^libwww%-perl", "^apache%-httpclient", "^scrapy/", "^http%.rb",
    "^guzzlehttp", "^postmanruntime", "^insomnia", "^lwp%-request",
}

-- Anchored at the end of a word via the frontier pattern. Crawlers name
-- themselves with the marker as a word suffix ("googlebot/2.1"), so a leading
-- boundary cannot be required -- but a trailing one keeps ordinary words that
-- merely contain the letters ("Abbotsford") from being charged for it.
local CRAWLER_MARKERS = {
    "bot%f[%A]", "crawler%f[%A]", "spider%f[%A]", "scraper%f[%A]", "crawl%f[%A]",
}

--------------------------------------------------------------------------

local function header(headers, name)
    local v = headers[name]
    if type(v) == "table" then return v[1] end
    if type(v) ~= "string" then return nil end
    return v
end

--------------------------------------------------------------------------

-- Returns extra bits (0..MAX_BITS) and the list of signals that fired, for
-- logging. The signal list is what makes a threshold change reviewable
-- afterwards instead of guesswork.
function M.suspicion(headers)
    local score, signals = 0, {}

    local function hit(bits, name)
        score = score + bits
        signals[#signals + 1] = name
    end

    if not headers["accept-language"] then hit(2, "no_accept_language") end
    if not headers["accept-encoding"] then hit(1, "no_accept_encoding") end
    if not headers["accept"]          then hit(1, "no_accept") end

    local ua = header(headers, "user-agent")
    if not ua or ua == "" then
        hit(3, "no_user_agent")
    else
        local lower = ua:lower()
        local matched = false
        for _, p in ipairs(TOOL_PREFIXES) do
            if lower:find(p) then hit(2, "tool_user_agent"); matched = true; break end
        end
        if not matched then
            for _, m in ipairs(CRAWLER_MARKERS) do
                if lower:find(m) then
                    hit(2, "crawler_user_agent")
                    break
                end
            end
        end

        -- A UA claiming a current Chromium build should be sending Client
        -- Hints. Absence is a cheap tell on spoofed strings, and costs a real
        -- Chrome user nothing because it always sends them.
        if lower:find("chrome/", 1, true)
           and not lower:find("edg/", 1, true)
           and not headers["sec-ch-ua"] then
            hit(2, "chrome_without_client_hints")
        end
    end

    -- Deliberately not scored, unlike the original heuristics:
    --   Connection: close   -- meaningless under HTTP/2 and HTTP/3
    --   missing Sec-Fetch-* -- penalises old but genuine browsers
    -- Both fired on real traffic more often than on the automation they were
    -- meant to catch.

    if score > MAX_BITS then score = MAX_BITS end
    return score, signals
end

M.MAX_BITS = MAX_BITS

return M
