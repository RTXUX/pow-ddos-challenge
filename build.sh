#!/usr/bin/env bash
# Regenerates the single-file build through make.
#
#   ./build.sh          rebuild pow_ddos_challenge.lua from lib/ and assets/
#   ./build.sh --check  fail instead if the file has fallen behind
#
# The bundle is byte-deterministic, so --check is a plain diff and is what
# belongs in CI.

set -euo pipefail
cd "$(dirname "$0")"

case "${1-}" in
    --check|-c) exec make check-bundle ;;
    "")         exec make bundle ;;
    *)          exec make "$@" ;;
esac
