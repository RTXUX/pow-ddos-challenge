local t      = require "spec.helper"
local detect = require "pow.detect"

local CHROME = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 " ..
               "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"

local function browser(overrides)
    local h = {
        ["user-agent"]      = CHROME,
        ["accept"]          = "text/html,application/xhtml+xml",
        ["accept-language"] = "en-US,en;q=0.9",
        ["accept-encoding"] = "gzip, deflate, br",
        ["sec-ch-ua"]       = '"Chromium";v="126"',
    }
    for k, v in pairs(overrides or {}) do
        if v == false then h[k] = nil else h[k] = v end
    end
    return h
end

local function score(overrides)
    return (detect.suspicion(browser(overrides)))
end

--------------------------------------------------------------------------
t.section("a normal browser is not penalised")
--------------------------------------------------------------------------

-- The cost of a false positive lands entirely on a real visitor, so the
-- baseline has to be zero for ordinary traffic.
t.eq(score(), 0, "current Chrome scores zero")

t.eq(score({ ["user-agent"] = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) " ..
                              "AppleWebKit/605.1.15 (KHTML, like Gecko) " ..
                              "Version/17.4 Safari/605.1.15",
             ["sec-ch-ua"] = false }), 0,
     "Safari scores zero without Client Hints")

t.eq(score({ ["user-agent"] = "Mozilla/5.0 (X11; Linux x86_64; rv:127.0) " ..
                              "Gecko/20100101 Firefox/127.0",
             ["sec-ch-ua"] = false }), 0,
     "Firefox scores zero without Client Hints")

-- Signals removed on purpose: neither survives contact with real traffic.
t.eq(score({ ["connection"] = "close" }), 0,
     "Connection: close is not scored -- meaningless under HTTP/2 and /3")
t.eq(score({ ["sec-fetch-mode"] = false, ["sec-fetch-site"] = false }), 0,
     "missing Sec-Fetch-* is not scored -- penalises old but genuine browsers")

--------------------------------------------------------------------------
t.section("missing headers")
--------------------------------------------------------------------------

t.eq(score({ ["accept-language"] = false }), 2, "no Accept-Language")
t.eq(score({ ["accept-encoding"] = false }), 1, "no Accept-Encoding")
t.eq(score({ ["accept"] = false }), 1, "no Accept")
t.eq(score({ ["user-agent"] = false }), 3, "no User-Agent")
t.eq(score({ ["user-agent"] = "" }), 3, "empty User-Agent")

--------------------------------------------------------------------------
t.section("clients that do not claim to be browsers")
--------------------------------------------------------------------------

for _, ua in ipairs({
    "curl/8.7.1", "Wget/1.21.4", "python-requests/2.32.3",
    "Python/3.12 aiohttp/3.9", "Go-http-client/2.0", "Java/17.0.2",
    "okhttp/4.12.0", "axios/1.7.2", "Scrapy/2.11", "PostmanRuntime/7.39.0",
    "GuzzleHttp/7", "libwww-perl/6.77",
}) do
    t.eq((detect.suspicion({ ["user-agent"] = ua, ["accept"] = "*/*",
                             ["accept-encoding"] = "gzip",
                             ["accept-language"] = "en" })), 2,
         "tool: " .. ua)
end

for _, ua in ipairs({
    "Mozilla/5.0 (compatible; SomeBot/1.0)",
    "GenericCrawler/2.0", "example-spider", "SiteScraper/1",
}) do
    t.eq((detect.suspicion({ ["user-agent"] = ua, ["accept"] = "*/*",
                             ["accept-encoding"] = "gzip",
                             ["accept-language"] = "en" })), 2,
         "crawler: " .. ua)
end

-- "bot" as a substring of an ordinary word must not fire.
t.eq(score({ ["user-agent"] = "Mozilla/5.0 Abbotsford/1.0 Chrome/126.0.0.0" }), 0,
     "a word merely containing 'bot' is not a crawler")

--------------------------------------------------------------------------
t.section("Client Hints")
--------------------------------------------------------------------------

t.eq(score({ ["sec-ch-ua"] = false }), 2,
     "a UA claiming Chrome but sending no Client Hints")
t.eq(score({ ["user-agent"] = "Mozilla/5.0 Chrome/126.0.0.0 Edg/126.0.0.0",
             ["sec-ch-ua"] = false }), 0,
     "Edge is exempted")

--------------------------------------------------------------------------
t.section("accumulation and cap")
--------------------------------------------------------------------------

t.eq((detect.suspicion({})), 6, "a bare request accumulates to the cap")
t.eq((detect.suspicion({ ["user-agent"] = "curl/8.7.1" })), 6,
     "a plain curl request reaches the cap")

-- Capped so no combination of guesses can push a real visitor into an
-- unusable difficulty on its own.
local worst = detect.suspicion({ ["user-agent"] = "python-requests/2.32.3" })
t.ok(worst <= detect.MAX_BITS, "never exceeds the cap")

--------------------------------------------------------------------------
t.section("signals are reported for review")
--------------------------------------------------------------------------

local _, signals = detect.suspicion({})
t.ok(#signals > 0, "signals are returned")

local joined = table.concat(signals, ",")
t.ok(joined:find("no_user_agent", 1, true), "names the missing user agent")
t.ok(joined:find("no_accept_language", 1, true), "names the missing language")

local _, none = detect.suspicion(browser())
t.eq(#none, 0, "a clean request reports no signals")

--------------------------------------------------------------------------
t.section("repeated headers")
--------------------------------------------------------------------------

-- A duplicated header arrives as a table; it must be handled, not indexed
-- as a string.
local okp = pcall(detect.suspicion, { ["user-agent"] = { "curl/8", "curl/8" } })
t.ok(okp, "a repeated User-Agent does not raise an error")

t.finish()
