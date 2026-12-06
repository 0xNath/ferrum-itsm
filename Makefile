.PHONY: help check fmt lint test csp-check js-check pkg-check release-check deny hooks sbom screenshots bench run-demo pkg-deb pkg-rpm container

help: ## Show available development targets
	@grep -E '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

check: fmt lint test csp-check js-check pkg-check ## Run full local quality gate

fmt: ## Check Rust formatting
	cargo fmt --all --check

lint: ## Run Clippy with -D warnings
	cargo clippy --all-targets --locked -- -D warnings

test: ## Run all unit and integration tests
	cargo test --locked

csp-check: ## Verify strict CSP (zero inline JS/CSS/handlers or innerHTML)
	@if grep -rnE '<script[^>]*>[^<]|<style|[[:space:]]on[a-z]+=|innerHTML' crates/ferrum-server/templates crates/ferrum-server/static/js; then \
		echo "CSP violation detected!"; exit 1; \
	fi
	@echo "CSP check passed (0 violations)"

js-check: ## Validate client JS syntax with node --check
	@if command -v node >/dev/null 2>&1; then \
		for f in crates/ferrum-server/static/js/*.js; do \
			node --check "$$f" || exit 1; \
		done; \
		echo "JS syntax check passed"; \
	else \
		echo "node not installed; skipping js-check"; \
	fi

pkg-check: ## Validate packaging shell scripts syntax
	bash -n deploy/build-deb.sh
	bash -n deploy/build-rpm.sh
	bash -n deploy/packaging/arch/PKGBUILD
	sh -n deploy/packaging/alpine/ferrum-itsm.initd
	bash -n .githooks/pre-commit
	bash -n scripts/release.sh

release-check: ## Validate version parity, pre-1.0 discipline, and release readiness
	bash scripts/release.sh --skip-check

hooks: ## Install repo-local git pre-commit hook
	git config core.hooksPath .githooks
	@echo "Enabled .githooks/pre-commit"

sbom: ## Generate CycloneDX 1.5 SBOM JSON in dist/
	python3 scripts/generate-sbom.py --output dist/ferrum-itsm.cdx.json

screenshots: ## Capture fresh live screenshots and run headless UI QA
	python3 scripts/capture-screenshots.py

bench: ## Run release CRUD/FTS/1000-WS load benchmark
	cargo run --release --locked --example ferrum_bench -- --ws-clients 1000 --assert-p99-ms 50

deny: ## Check dependencies, advisories, and licenses with cargo-deny
	@if command -v cargo-deny >/dev/null 2>&1; then \
		cargo deny check; \
	else \
		echo "cargo-deny not installed (install with: cargo install --locked cargo-deny)" >&2; \
		exit 1; \
	fi

run-demo: ## Run local SQLite server with demo seed data
	cargo run --bin ferrum-itsm -- --seed-demo

pkg-deb: ## Build Debian/Ubuntu .deb package
	bash deploy/build-deb.sh

pkg-rpm: ## Build Fedora/RHEL/openSUSE .rpm package
	bash deploy/build-rpm.sh

container: ## Build distroless container image (Podman or Docker)
	@if command -v podman >/dev/null 2>&1; then \
		podman build -f Containerfile -t ferrum-itsm:local .; \
	else \
		docker build -f Containerfile -t ferrum-itsm:local .; \
	fi
