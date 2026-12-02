# Host-native toolchain: uv + a uv-managed Python 3.11. No Docker.
# Note: Linux-only isolation work (namespaces, nftables) cannot run on a macOS host.

UV  ?= uv
PY  ?= 3.11
SAMPLES := $(notdir $(wildcard samples/*))

.PHONY: venv lock test lint samples-lock samples-test ui ui-test serve

venv:             ## Create .venv from uv.lock (Python 3.11)
	$(UV) sync --python $(PY) --frozen --group dev

lock:             ## Re-resolve uv.lock after changing pyproject.toml
	$(UV) lock --python $(PY)

test: venv        ## Run the harness test suite
	$(UV) run --frozen pytest -q

lint: venv
	$(UV) run --frozen ruff check src tests

samples-lock:     ## Regenerate hashed, cross-platform requirements.lock for every sample
	@for s in $(SAMPLES); do \
	  echo "== $$s"; \
	  ( cd "samples/$$s" && $(UV) pip compile --quiet --universal --generate-hashes \
	      --python-version $(PY) requirements.in -o requirements.lock ) || exit 1; \
	done

samples-test:     ## Install each sample from its lockfile (hash-checked) into its own venv and test it
	@for s in $(SAMPLES); do \
	  echo "== $$s"; \
	  ( cd "samples/$$s" && $(UV) venv --quiet --allow-existing --python $(PY) .venv \
	    && $(UV) pip install --quiet --python .venv --require-hashes --no-deps -r requirements.lock \
	    && .venv/bin/python -m pytest -q -p no:cacheprovider tests ) || exit 1; \
	done

ui:               ## Build the React UI into ui/dist (served by `redteam serve`)
	cd ui && npm ci --no-audit --no-fund && npm run build

ui-test:
	cd ui && npm ci --no-audit --no-fund && npm test

serve: venv       ## API + UI on http://127.0.0.1:8765
	$(UV) run --frozen redteam serve
