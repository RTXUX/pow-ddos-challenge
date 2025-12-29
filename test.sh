#!/usr/bin/env bash
# Runs the test suite through make.
#
#   ./test.sh                    everything, both install shapes
#   ./test.sh unit               Lua units only
#   ./test.sh js integration     several suites, in order
#
# Bare names map onto the test-* targets; anything else is passed to make
# verbatim, so RUNTIME=docker ./test.sh still works.

set -euo pipefail
cd "$(dirname "$0")"

targets=()
for a in "$@"; do
    case "$a" in
        unit|js|integration|bundle) targets+=("test-$a") ;;
        *)                          targets+=("$a") ;;
    esac
done

exec make "${targets[@]:-test}"
