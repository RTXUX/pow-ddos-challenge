#!/bin/sh
# End-to-end suite. Runs inside the OpenResty container:
#
#   podman run --rm -v "$PWD:/w:z" -w /w openresty/openresty:alpine-fat sh t/run.sh
#
# Drives a real nginx over HTTP and solves every challenge for real, so the
# tests exercise the same path a browser takes.
#
# POW_TEST_CONF selects the server under test. The same assertions run against
# the split tree and against the single-file build, so the bundle cannot drift
# from the source unnoticed:
#
#   POW_TEST_CONF=t/nginx-bundle.conf sh t/run.sh

set -u

W=/w
PREFIX=/tmp/pow-test
NGINX=/usr/local/openresty/nginx/sbin/nginx
RESTY=/usr/local/openresty/bin/resty
LUACONF='lua_package_path "/w/lib/?.lua;/w/lib/?/init.lua;;";'
CONF=${POW_TEST_CONF:-t/nginx.conf}
BASE=http://127.0.0.1:8080
BODY=$PREFIX/body
HDR=$PREFIX/hdr
BROWSER="-K $W/t/browser.curlrc"

PASS=0
FAIL=0

section() { printf '\n# %s\n' "$*"; }
ok()      { PASS=$((PASS + 1)); }
bad()     { FAIL=$((FAIL + 1)); printf 'not ok - %s\n' "$*"; }

is() {
    if [ "$1" = "$2" ]; then ok; else bad "$3 -- got '$1', want '$2'"; fi
}
isnt() {
    if [ "$1" != "$2" ]; then ok; else bad "$3 -- got '$1', want anything else"; fi
}
body_has() {
    if grep -qF "$1" "$BODY"; then ok; else
        bad "$2 -- body lacks '$1'"; head -c 300 "$BODY" | sed 's/^/    /'
    fi
}
body_hasnt() {
    if grep -qF "$1" "$BODY"; then bad "$2 -- body contains '$1'"; else ok; fi
}
hdr_has() {
    if tr -d '\r' < "$HDR" | grep -qiF "$1"; then ok; else
        bad "$2 -- headers lack '$1'"
    fi
}

# ---------------------------------------------------------------- server

start() {
    rm -rf "$PREFIX"
    mkdir -p "$PREFIX/logs"
    $NGINX -p "$PREFIX" -c "$W/$CONF" 2> "$PREFIX/start.err"
    rc=$?
    if [ $rc -eq 0 ]; then sleep 1; fi
    return $rc
}

stop() {
    $NGINX -p "$PREFIX" -c "$W/$CONF" -s quit 2>/dev/null
    sleep 1
}

# ---------------------------------------------------------------- helpers

get() {  # get <path> [curl args...]
    p=$1; shift
    curl -s -o "$BODY" -D "$HDR" -w '%{http_code}' $BROWSER "$BASE$p" "$@"
}

post_verify() {  # post_verify <json> [curl args...]
    j=$1; shift
    curl -s -o "$BODY" -D "$HDR" -w '%{http_code}' \
         -X POST "$BASE/__pow/verify" \
         -H 'Content-Type: application/json' --data "$j" "$@"
}

challenge_hdr() {
    tr -d '\r' < "$HDR" | awk 'tolower($1) == "x-pow-challenge:" { print $2 }'
}

set_cookie() {
    tr -d '\r' < "$HDR" | sed -n 's/^[Ss]et-[Cc]ookie: \([^;]*\).*/\1/p'
}

solve() {
    $RESTY --http-conf "$LUACONF" "$W/t/solve.lua" "$1"
}

# Runs one full challenge/solve/verify cycle for a given forwarded address.
# Echoes the session cookie on success.
full_cycle() {
    xff=$1
    get / -H "X-Forwarded-For: $xff" > /dev/null
    ch=$(challenge_hdr)
    [ -n "$ch" ] || { echo ""; return 1; }
    nonce=$(solve "$ch")
    post_verify "{\"challenge\":\"$ch\",\"nonce\":\"$nonce\",\"ms\":10}" \
        -H "X-Forwarded-For: $xff" > /dev/null
    set_cookie
}

#############################################################################
section "group 1: behind a trusted proxy  [conf: ${POW_TEST_CONF:-t/nginx.conf}]"
#############################################################################

export POW_SECRET="test-secret-that-is-at-least-32-bytes-long!!"
export POW_DIFFICULTY_BITS=12
export POW_EXPIRE=3600
export POW_RATE_LIMIT=200
export POW_VERIFY_LIMIT=200
export POW_PROXY_MODE=proxy
export POW_TRUSTED_PROXIES=127.0.0.0/8
export POW_XFF_DEPTH=1
export POW_BIND_MODE=prefix
export POW_FAIL_MODE=closed
export POW_COOKIE_SECURE=off
unset POW_BYPASS_PATTERN POW_ADAPTIVE POW_ADAPTIVE_THRESHOLD 2>/dev/null

if ! start; then
    printf 'not ok - nginx failed to start\n'
    cat "$PREFIX/start.err"
    exit 1
fi

# -- unauthenticated request is challenged -------------------------------
code=$(get / -H 'X-Forwarded-For: 198.51.100.1')
is "$code" "503" "unauthenticated GET is challenged"
body_has "pow-challenge" "challenge page carries the challenge meta tag"
body_has "/__pow/pow.js" "challenge page loads the solver"
body_has "/__pow/pow-logo.svg" "challenge page shows the site mark"
hdr_has "x-pow-challenge:" "challenge is exposed as a header"
hdr_has "content-security-policy:" "CSP is set"
hdr_has "x-frame-options: DENY" "framing is refused"
hdr_has "cache-control: no-store" "challenge page is not cacheable"

size=$(wc -c < "$BODY")
if [ "$size" -lt 3000 ]; then ok; else
    bad "challenge page is ${size} bytes, expected under 3000"
fi

CH=$(challenge_hdr)
isnt "$CH" "" "challenge extracted"

# -- solving it grants a session -----------------------------------------
NONCE=$(solve "$CH")
is "${#NONCE}" "8" "nonce is eight hex characters"

code=$(post_verify "{\"challenge\":\"$CH\",\"nonce\":\"$NONCE\",\"ms\":10}" \
       -H 'X-Forwarded-For: 198.51.100.1')
is "$code" "204" "valid solution is accepted"
hdr_has "set-cookie:" "session cookie is issued"
hdr_has "httponly" "session cookie is HttpOnly"
hdr_has "samesite=lax" "session cookie is SameSite=Lax"

COOKIE=$(set_cookie)
isnt "$COOKIE" "" "cookie value extracted"

code=$(get / -H 'X-Forwarded-For: 198.51.100.1' -H "Cookie: $COOKIE")
is "$code" "200" "session cookie passes the guard"
body_has "ORIGIN GET /" "request reaches the origin"

code=$(get /deep/path -H 'X-Forwarded-For: 198.51.100.1' -H "Cookie: $COOKIE")
is "$code" "200" "session applies to other paths"

# -- replay --------------------------------------------------------------
code=$(post_verify "{\"challenge\":\"$CH\",\"nonce\":\"$NONCE\",\"ms\":10}" \
       -H 'X-Forwarded-For: 198.51.100.1')
is "$code" "403" "replaying a redeemed challenge is refused"
body_has "replay" "replay is named in the response"

# -- a wrong answer does not consume the challenge -----------------------
get / -H 'X-Forwarded-For: 198.51.100.2' > /dev/null
CH2=$(challenge_hdr)
code=$(post_verify "{\"challenge\":\"$CH2\",\"nonce\":\"ffffffff\",\"ms\":1}" \
       -H 'X-Forwarded-For: 198.51.100.2')
is "$code" "403" "wrong solution refused"
body_has "wrong_solution" "wrong solution is named"

NONCE2=$(solve "$CH2")
code=$(post_verify "{\"challenge\":\"$CH2\",\"nonce\":\"$NONCE2\",\"ms\":10}" \
       -H 'X-Forwarded-For: 198.51.100.2')
is "$code" "204" "the same challenge still works after a wrong answer"

# -- tampering -----------------------------------------------------------
get / -H 'X-Forwarded-For: 198.51.100.3' > /dev/null
CH3=$(challenge_hdr)

LOWERED=$(echo "$CH3" | awk -F. '{ print $1"."$2".8."$4"."$5 }')
code=$(post_verify "{\"challenge\":\"$LOWERED\",\"nonce\":\"00000000\",\"ms\":1}" \
       -H 'X-Forwarded-For: 198.51.100.3')
is "$code" "403" "lowering the difficulty is refused"
body_has "bad_signature" "tampered difficulty fails the signature check"

code=$(post_verify "{\"challenge\":\"c1.1.12.AAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA\",\"nonce\":\"00000000\"}" \
       -H 'X-Forwarded-For: 198.51.100.3')
is "$code" "403" "a wholly forged challenge is refused"

# -- a challenge is bound to its identity --------------------------------
NONCE3=$(solve "$CH3")
code=$(post_verify "{\"challenge\":\"$CH3\",\"nonce\":\"$NONCE3\",\"ms\":1}" \
       -H 'X-Forwarded-For: 203.0.113.200')
is "$code" "403" "a solution submitted from another network is refused"

code=$(post_verify "{\"challenge\":\"$CH3\",\"nonce\":\"$NONCE3\",\"ms\":1}" \
       -H 'X-Forwarded-For: 198.51.100.3')
is "$code" "204" "the same solution from the issued network is accepted"

# -- the leftmost X-Forwarded-For entry is client-supplied ---------------
get / -H 'X-Forwarded-For: 203.0.113.77' > /dev/null
CH4=$(challenge_hdr)
NONCE4=$(solve "$CH4")
code=$(post_verify "{\"challenge\":\"$CH4\",\"nonce\":\"$NONCE4\",\"ms\":1}" \
       -H 'X-Forwarded-For: 10.9.9.9, 203.0.113.77')
is "$code" "204" "a prepended entry does not change the identity"

get / -H 'X-Forwarded-For: 198.51.100.4' > /dev/null
CH5=$(challenge_hdr)
NONCE5=$(solve "$CH5")
code=$(post_verify "{\"challenge\":\"$CH5\",\"nonce\":\"$NONCE5\",\"ms\":1}" \
       -H 'X-Forwarded-For: 198.51.100.4, 203.0.113.1')
is "$code" "403" "the rightmost entry is the one that counts"

# -- malformed input -----------------------------------------------------
section "group 1: malformed input must not reach an error page"

code=$(post_verify '{"challenge":["a","b"],"nonce":"00000000"}' \
       -H 'X-Forwarded-For: 198.51.100.5')
is "$code" "403" "an array where a string belongs is rejected cleanly"

code=$(post_verify '{"challenge":12345,"nonce":"00000000"}' \
       -H 'X-Forwarded-For: 198.51.100.5')
is "$code" "403" "a number where a string belongs is rejected cleanly"

code=$(post_verify '{"nonce":"00000000"}' -H 'X-Forwarded-For: 198.51.100.5')
is "$code" "403" "a missing challenge is rejected cleanly"

code=$(post_verify 'not json at all' -H 'X-Forwarded-For: 198.51.100.5')
is "$code" "400" "unparsable JSON is rejected cleanly"

code=$(post_verify '' -H 'X-Forwarded-For: 198.51.100.5')
is "$code" "400" "an empty body is rejected cleanly"

BIG=$(awk 'BEGIN { printf "{\"challenge\":\""; for (i = 0; i < 5000; i++) printf "A"; printf "\"}" }')
code=$(post_verify "$BIG" -H 'X-Forwarded-For: 198.51.100.5')
is "$code" "400" "an oversized body is rejected cleanly"

get / -H 'X-Forwarded-For: 198.51.100.6' > /dev/null
CH6=$(challenge_hdr)
code=$(post_verify "{\"challenge\":\"$CH6\",\"nonce\":\"ZZZZ\"}" \
       -H 'X-Forwarded-For: 198.51.100.6')
is "$code" "400" "a malformed nonce is rejected cleanly"

code=$(get / -H 'X-Forwarded-For: 198.51.100.7' -H 'Cookie: pow_session=garbage')
is "$code" "503" "a corrupt session cookie yields a challenge, not an error"

code=$(get / -H 'X-Forwarded-For: 198.51.100.7' -H 'Cookie: pow_session=s1.abc.def')
is "$code" "503" "a malformed token yields a challenge, not an error"

code=$(get / -H 'X-Forwarded-For: 198.51.100.7' \
            -H 'Cookie: pow_session=s1.99999999999.AAAAAAAAAAAAAAAAAAAAAA')
is "$code" "503" "a token dated far in the future is refused"

code=$(curl -s -o "$BODY" -D "$HDR" -w '%{http_code}' "$BASE/__pow/verify")
is "$code" "405" "GET on the verify endpoint is refused"

# -- content negotiation -------------------------------------------------
section "group 1: content negotiation and routing"

code=$(curl -s -o "$BODY" -D "$HDR" -w '%{http_code}' \
       -H 'Accept: application/json' -H 'X-Forwarded-For: 198.51.100.8' "$BASE/api/x")
is "$code" "503" "an API client is challenged too"
body_has "pow_required" "the API client gets JSON"
body_has "verify_url" "the JSON says where to submit"
body_hasnt "<!DOCTYPE" "the API client is not sent markup"

code=$(curl -s -o "$BODY" -D "$HDR" -w '%{http_code}' \
       -X POST -H 'X-Forwarded-For: 198.51.100.9' --data 'a=1' "$BASE/form")
is "$code" "503" "an unauthenticated POST is challenged"
body_has "pow_required" "the POST is answered with data, not a page"
body_hasnt "<!DOCTYPE" "no markup replaces the POST response"

for p in /robots.txt /favicon.ico /.well-known/acme-challenge/tokenvalue /sitemap.xml; do
    code=$(get "$p" -H 'X-Forwarded-For: 198.51.100.10')
    is "$code" "200" "bypassed: $p"
done

for a in pow.js pow-core.js pow-worker.js pow.css legacy.js pow-logo.svg; do
    code=$(get "/__pow/$a")
    is "$code" "200" "asset served: $a"
done

get /__pow/pow.js > /dev/null
hdr_has "javascript" "the solver is typed as JavaScript"
ETAG=$(tr -d '\r' < "$HDR" | sed -n 's/^[Ee][Tt]ag: //p')
isnt "$ETAG" "" "assets carry an ETag"

# Assets are the one thing every new client fetches, so revalidation is worth
# having in both the alias and the embedded path.
code=$(get /__pow/pow.js -H "If-None-Match: $ETAG")
is "$code" "304" "a returning client revalidates instead of refetching"

get /__pow/pow.css > /dev/null
hdr_has "text/css" "the stylesheet is typed as CSS"

get /__pow/pow-logo.svg > /dev/null
hdr_has "image/svg+xml" "the site mark is typed as SVG"

code=$(get /__pow/no-such-asset.js)
is "$code" "404" "an unknown asset is a 404"

# The embedded handler matches a bare filename only; nothing may address a
# path outside the asset namespace.
code=$(curl -s -o "$BODY" -D "$HDR" -w '%{http_code}' \
       "$BASE/__pow/..%2f..%2flib%2fpow%2fconfig.lua")
isnt "$code" "200" "no traversal out of the asset namespace"
body_hasnt "POW_SECRET" "no source is disclosed by a traversal attempt"

code=$(get /__pow/status)
is "$code" "200" "status endpoint responds"
body_has "counters" "status reports counters"

# -- rate limiting -------------------------------------------------------
section "group 1: rate limiting"

stop
export POW_RATE_LIMIT=5
export POW_VERIFY_LIMIT=5
start || { bad "restart for rate-limit group"; exit 1; }

i=0
last=""
while [ $i -lt 12 ]; do
    last=$(get / -H 'X-Forwarded-For: 192.0.2.50')
    i=$((i + 1))
done
is "$last" "429" "the issue budget is enforced"
hdr_has "retry-after:" "429 carries Retry-After"
size=$(wc -c < "$BODY")
is "$size" "0" "429 has an empty body"

code=$(get / -H 'X-Forwarded-For: 203.0.113.51')
is "$code" "503" "a different network keeps its own budget"

# The verify budget is separate, so a client retrying a solution cannot lock
# itself out of ever being challenged again.
i=0
while [ $i -lt 8 ]; do
    post_verify '{"challenge":"c1.1.12.AAAAAAAAAAAA.AAAAAAAAAAAAAAAAAAAAAA","nonce":"00000000"}' \
        -H 'X-Forwarded-For: 198.18.7.7' > /dev/null
    i=$((i + 1))
done
code=$(get / -H 'X-Forwarded-For: 198.18.7.7')
is "$code" "503" "exhausting the verify budget still allows a new challenge"

stop

#############################################################################
section "group 2: direct mode ignores forwarded headers"
#############################################################################

export POW_PROXY_MODE=direct
export POW_TRUSTED_PROXIES=""
export POW_RATE_LIMIT=200
export POW_VERIFY_LIMIT=200
start || { bad "start for direct-mode group"; exit 1; }

get / -H 'X-Forwarded-For: 8.8.8.8' > /dev/null
CHD=$(challenge_hdr)
NONCED=$(solve "$CHD")

# Both requests really come from 127.0.0.1; the header is decoration, so a
# challenge issued under one claimed address must verify under another.
code=$(post_verify "{\"challenge\":\"$CHD\",\"nonce\":\"$NONCED\",\"ms\":1}" \
       -H 'X-Forwarded-For: 9.9.9.9')
is "$code" "204" "a claimed address does not affect identity in direct mode"

if grep -q "proxy_mode=direct" "$PREFIX/error.log"; then ok; else
    bad "the ignored forwarded header is logged"
fi

stop

#############################################################################
section "group 3: refusing to start on an unsafe configuration"
#############################################################################

export POW_PROXY_MODE=direct
export POW_SECRET="too-short"
if start; then bad "started with a short secret"; stop; else ok; fi
if grep -qF "POW_SECRET" "$PREFIX/start.err"; then ok; else
    bad "the secret failure is explained"; cat "$PREFIX/start.err"
fi
if grep -qF "env POW_SECRET" "$PREFIX/start.err"; then ok; else
    bad "the error points at the missing env directive"
fi

unset POW_SECRET
if start; then bad "started with no secret at all"; stop; else ok; fi

export POW_SECRET="test-secret-that-is-at-least-32-bytes-long!!"
export POW_PROXY_MODE=proxy
export POW_TRUSTED_PROXIES=""
if start; then bad "started in proxy mode with no trusted proxies"; stop; else ok; fi
if grep -qF "POW_TRUSTED_PROXIES" "$PREFIX/start.err"; then ok; else
    bad "the proxy failure is explained"
fi

export POW_TRUSTED_PROXIES="10.0.0.0/8,not-a-cidr"
if start; then bad "started with an unparsable trusted proxy entry"; stop; else ok; fi

export POW_TRUSTED_PROXIES="127.0.0.0/8"
export POW_BIND_MODE="sideways"
if start; then bad "started with an invalid bind mode"; stop; else ok; fi

#############################################################################
section "no unhandled errors anywhere in the run"
#############################################################################

export POW_BIND_MODE=prefix
start || { bad "final start"; exit 1; }
get / -H 'X-Forwarded-For: 198.51.100.200' > /dev/null
stop

for pattern in "lua entry thread aborted" "attempt to index" \
               "attempt to compare" "attempt to concatenate" \
               "attempt to perform arithmetic" "runtime error"; do
    if grep -qF "$pattern" "$PREFIX/error.log" 2>/dev/null; then
        bad "error log contains: $pattern"
        grep -F "$pattern" "$PREFIX/error.log" | head -3 | sed 's/^/    /'
    else
        ok
    fi
done

printf '\n1..%d\n# passed %d, failed %d\n' "$((PASS + FAIL))" "$PASS" "$FAIL"
[ "$FAIL" -eq 0 ] || exit 1
