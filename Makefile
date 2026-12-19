IMAGE_OR   ?= docker.io/openresty/openresty:alpine-fat
IMAGE_NODE ?= docker.io/library/node:22-alpine
RUNTIME    ?= podman
RUN        := $(RUNTIME) run --rm -v "$(CURDIR):/w:z" -w /w

.PHONY: test test-unit test-js test-integration test-bundle bundle check-bundle \
        bench shell clean help

## Run everything, including the single-file build.
test: test-unit test-js test-integration test-bundle

## Lua unit tests: crypto vectors, address parsing, formats, configuration.
test-unit:
	@$(RUN) $(IMAGE_OR) sh spec/run.sh

## The JavaScript solver, checked against Node's reference SHA-256.
test-js:
	@$(RUN) $(IMAGE_NODE) node spec/js/core.test.js

## Full request cycle against a real nginx, solving every challenge for real.
test-integration:
	@$(RUN) $(IMAGE_OR) sh t/run.sh

## Build the single-file distribution into pow_ddos_challenge.lua.
bundle:
	@$(RUN) $(IMAGE_OR) /usr/local/openresty/bin/resty tools/build.lua

## The same integration suite, run against the single file instead of the tree.
test-bundle: bundle
	@$(RUN) -e POW_TEST_CONF=t/nginx-bundle.conf $(IMAGE_OR) sh t/run.sh

## Solver throughput on this machine, for choosing POW_DIFFICULTY_BITS.
bench:
	@$(RUN) $(IMAGE_NODE) node tools/bench.js

shell:
	@$(RUNTIME) run --rm -it -v "$(CURDIR):/w:z" -w /w $(IMAGE_OR) sh

clean:
	@rm -rf /tmp/pow-test

help:
	@grep -B1 '^[a-z-]*:' $(MAKEFILE_LIST) | grep -A1 '^##' | \
	 sed 's/^## /  /; s/:.*//' | paste - - | expand -t 24

## Fail if pow_ddos_challenge.lua is out of date with respect to lib/ and assets/.
## The bundle is byte-deterministic, so this is a plain diff.
check-bundle:
	@$(RUN) $(IMAGE_OR) sh -c '\
	  /usr/local/openresty/bin/resty tools/build.lua /tmp/pow-check.lua >/dev/null && \
	  if diff -q /tmp/pow-check.lua pow_ddos_challenge.lua >/dev/null 2>&1; then \
	    echo "pow_ddos_challenge.lua is current"; \
	  else \
	    echo "pow_ddos_challenge.lua is stale -- run: make bundle" >&2; exit 1; \
	  fi'

## Stock nginx compatibility (Python 3 on the host, loopback port only).
.PHONY: test-stock
test-stock: check-bundle
	@RUNTIME=$(RUNTIME) python3 t/stock.py
