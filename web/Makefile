# SPDX-License-Identifier: AGPL-3.0-only

# Uses the repository's pnpm workspace without the daemon or Go toolchain.
DIST ?= dist

.PHONY: all clean deps dev test typecheck
all: deps
	@mkdir -p ../build
	@set -e; state=../build/web.state; tmp=$$(mktemp "$$state.XXXXXX"); \
		trap 'rm -f "$$tmp"' EXIT; \
		if test -f "$$state" && test -d "$(DIST)" && \
			node tooling/build-state.ts "$(DIST)" > "$$tmp" && cmp -s "$$tmp" "$$state"; then exit 0; fi; \
		pnpm run build "$(DIST)"; \
		node tooling/build-state.ts "$(DIST)" > "$$tmp"; mv "$$tmp" "$$state"

deps:
	pnpm install --frozen-lockfile --prod=false

clean:
	rm -rf "$(DIST)"

dev: deps
	pnpm run dev

test: deps
	pnpm run types:check
	pnpm run typecheck
	pnpm run test:dev
	pnpm test

typecheck: deps
	pnpm run typecheck
