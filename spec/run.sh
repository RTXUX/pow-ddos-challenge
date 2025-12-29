#!/bin/sh
# Runs the Lua unit specs. Invoked inside the OpenResty container:
#
#   podman run --rm -v "$PWD:/w:z" -w /w openresty/openresty:alpine-fat sh spec/run.sh
#
# Kept as a script rather than a Makefile recipe so the nginx configuration
# snippet, which is full of quotes and semicolons, never has to survive a
# round trip through make and sh quoting.

set -u

RESTY=/usr/local/openresty/bin/resty
LUACONF='lua_package_path "/w/lib/?.lua;/w/lib/?/init.lua;;";'

fail=0
total=0

for f in spec/0*.lua; do
    printf '\n=== %s ===\n' "$f"
    if ! $RESTY --http-conf "$LUACONF" -e "require(\"${f%.lua}\")"; then
        fail=1
    fi
    total=$((total + 1))
done

printf '\n%d spec files run\n' "$total"
exit $fail
