# Makefile for CodeAnalytics
# ==========================

.PHONY: help mise-install lock \
	up up-local up-lite up-full up-prod down down-local down-prod down-clean build logs logs-sonar logs-faraday status \
	scan-trivy scan-osv scan-dependency-check scan-gitleaks scan-all \
	scan scan-interactive scan-list \
	worker worker-enqueue \
	mcp-up mcp-logs mcp-stdio mcp-token-create mcp-token-list mcp-token-revoke mcp-audit \
	install install-dev format lint test test-cov e2e \
	clean-reports clean-cache clean

# Default target
.DEFAULT_GOAL := help

# Interpreter for the developer targets (format/lint/test).
# The linters live in the project venv and NOT in the mise toolchain, hence
# a dedicated interpreter here instead of "mise exec -- python".
# Can be overridden, e.g.:  make lint PYTHON=python3
ifeq ($(OS),Windows_NT)
PYTHON ?= .venv/Scripts/python.exe
else
PYTHON ?= .venv/bin/python
endif

help: ## Shows this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

# =============================================================================
# Toolchain (mise)
# =============================================================================

mise-install: ## Installs the tool versions pinned in .mise.toml (Python, Node)
	mise trust
	mise install

.PHONY: versions versions-check versions-import check
versions: ## Renders explicit image/action/tool pins from config/versions.yaml
	$(PYTHON) -m scripts.versions
	$(PYTHON) -m scripts.dependency_updates --update-lock
	$(PYTHON) -m scripts.dependency_updates

versions-check: ## Checks central versions and generated update-tool configuration
	$(PYTHON) -m scripts.versions --check
	$(PYTHON) -m scripts.dependency_updates --check

versions-import: ## Imports reviewed Dependabot FROM pins: make versions-import FILE=path/Dockerfile
	@test -n "$(FILE)" || { echo "FILE=path/Dockerfile is required"; exit 1; }
	$(PYTHON) -m scripts.versions --import-file "$(FILE)"
	$(PYTHON) -m scripts.dependency_updates --update-lock
	$(PYTHON) -m scripts.dependency_updates

check: versions-check lint test ## Runs version, lint and unit/integration checks

# =============================================================================
# Docker Commands - Environments (base + overlay, see docker-compose.*.yml)
# =============================================================================
# The core (Valkey, Trivy, OSV, Gitleaks, ARQ worker) always runs. Optional
# components are Compose profiles - see the header of docker-compose.yml.

ORCHESTRATOR ?= arq
ORCHESTRATOR_OVERLAY = $(if $(filter airflow,$(ORCHESTRATOR)),-f docker-compose.airflow.yml,)
COMPOSE_LOCAL = docker compose --env-file .env.local -f docker-compose.yml -f docker-compose.local.yml $(ORCHESTRATOR_OVERLAY)
COMPOSE_PROD = docker compose --env-file .env.prod -f docker-compose.yml -f docker-compose.prod.yml $(ORCHESTRATOR_OVERLAY)
LITE_PROFILES = faraday,mcp
FULL_PROFILES = faraday,sonarqube,dependency-check,zap,mcp,reports

up: up-local ## Alias for up-local

up-local: ## Starts the local environment (profiles from COMPOSE_PROFILES in .env.local)
	uv run python -m scripts.setup_env --check --output .env.local
	$(COMPOSE_LOCAL) up -d

up-lite: ## Local lite setup: core + Faraday + MCP server (runs on a laptop)
	uv run python -m scripts.setup_env --check --output .env.local
	COMPOSE_PROFILES=$(LITE_PROFILES) $(COMPOSE_LOCAL) up -d

up-full: ## Local full setup: + SonarQube, Dependency-Check, ZAP, reports server
	uv run python -m scripts.setup_env --check --output .env.local
	COMPOSE_PROFILES=$(FULL_PROFILES) $(COMPOSE_LOCAL) up -d

up-prod: ## Starts the production environment (profiles from COMPOSE_PROFILES in .env.prod)
	uv run python -m scripts.setup_env --check --output .env.prod
	$(COMPOSE_PROD) up -d

down: down-local ## Alias for down-local

down-local: ## Stops the local environment (all profiles)
	COMPOSE_PROFILES=$(FULL_PROFILES),registry $(COMPOSE_LOCAL) down

down-prod: ## Stops the production environment (all profiles)
	COMPOSE_PROFILES=$(FULL_PROFILES),registry $(COMPOSE_PROD) down

down-clean: ## Stops containers and deletes volumes (CAUTION! affects the local environment)
	COMPOSE_PROFILES=$(FULL_PROFILES),registry $(COMPOSE_LOCAL) down -v

build: ## Builds all Docker images (all profiles)
	COMPOSE_PROFILES=$(FULL_PROFILES),build-only $(COMPOSE_LOCAL) build

logs: ## Shows logs of all running services (local environment)
	$(COMPOSE_LOCAL) logs -f

logs-sonar: ## Shows SonarQube logs
	docker logs -f sonarqube

logs-faraday: ## Shows Faraday logs
	docker logs -f faraday_server

status: ## Shows the status of all containers
	COMPOSE_PROFILES=$(FULL_PROFILES),registry $(COMPOSE_LOCAL) ps -a

# =============================================================================
# Scanning Commands (directly against running scanner containers, ad hoc/debug)
# =============================================================================

scan-trivy: ## Runs a Trivy scan
	docker exec trivy_scanner trivy fs --severity CRITICAL,HIGH,MEDIUM --format json --output /reports/trivy_scan.json /scan
	docker exec trivy_scanner trivy fs --severity CRITICAL,HIGH,MEDIUM /scan

scan-osv: ## Runs an OSV dependency scan
	docker exec osv_scanner osv-scanner --recursive /scan

scan-dependency-check: ## Runs OWASP Dependency-Check: make scan-dependency-check REPO=<name>
	@if [ -z "$(REPO)" ]; then echo "Error: REPO=<repo-name> is required (directory name under repos/). Example: make scan-dependency-check REPO=my-app"; exit 1; fi
	docker exec dependency_check_scanner /scanner/run-scan.sh $(REPO)

scan-gitleaks: ## Runs a Gitleaks secret scan
	docker exec gitleaks_scanner gitleaks detect --source /scan --no-git

scan-all: ## Runs all ad hoc container scans
	@echo "=== Trivy Scan ==="
	-docker exec trivy_scanner trivy fs --severity CRITICAL,HIGH,MEDIUM /scan
	@echo "\n=== OSV Scan ==="
	-docker exec osv_scanner osv-scanner --recursive /scan
	@echo "\n=== OWASP Dependency-Check Scan ==="
	-docker exec -e DC_SCAN_PATH=/scan -e DC_OUT_DIR=/reports/dependency_check dependency_check_scanner /scanner/run-scan.sh all
	@echo "\n=== Gitleaks Scan ==="
	-docker exec gitleaks_scanner gitleaks detect --source /scan --no-git

# =============================================================================
# Scan orchestration (scripts/scan.py) - clone + scan + ticket tracker sync
# Single-line invocation:
#   make scan REPO=my-app SCANNERS="trivy gitleaks"
#   make scan REPO=my-app                      (uses the default scanners from the config)
#   make scan REPO=my-app ARGS="--skip-clone"  (pass through any additional flags)
# =============================================================================

scan: ## Scans a repo: make scan REPO=<key> [SCANNERS="trivy gitleaks"] [ARGS="--skip-clone --fail-on-gate"]
	@if [ -z "$(REPO)" ]; then echo "Error: REPO=<repo-key> is required (see config/repositories.yaml). Example: make scan REPO=my-app"; exit 1; fi
	mise exec -- python scripts/scan.py --project $(REPO) $(if $(SCANNERS),--scanner $(SCANNERS),) $(ARGS)

scan-interactive: ## Starts the interactive CLI menu for selecting repos/scanners
	mise exec -- python scripts/interactive_scan.py

scan-list: ## Lists all configured repositories
	mise exec -- python scripts/scan.py --list

# =============================================================================
# ARQ Worker - automatic, cron-driven scans (scripts/arq_worker.py)
# =============================================================================

worker: ## Starts the ARQ worker locally in the foreground (reads cron schedules from config/repositories.yaml)
	mise exec -- arq scripts.arq_worker.WorkerSettings

worker-enqueue: ## Triggers a scan immediately via the job queue: make worker-enqueue REPO=<key>
	@if [ -z "$(REPO)" ]; then echo "Error: REPO=<repo-key> is required"; exit 1; fi
	mise exec -- python scripts/arq_worker.py enqueue $(REPO)

# =============================================================================
# MCP server - AI interface (scripts/mcp_server, Docker profile "mcp")
# =============================================================================

mcp-up: ## Starts the MCP server container (local, requires MCP_AUTH_TOKEN in .env.local)
	$(COMPOSE_LOCAL) --profile mcp up -d --build mcp-server

mcp-logs: ## Shows the MCP server logs
	docker logs -f mcp_server

mcp-stdio: ## Starts the MCP server locally via stdio (without a container)
	mise exec -- python -m scripts.mcp_server --transport stdio

mcp-token-create: ## Personal MCP token into private data/token-exports/<name>.txt: NAME=<who> [ROLE=read|triage|admin] [DAYS=90]
	@if [ -z "$(NAME)" ]; then echo "Error: NAME=<first.last> is required"; exit 1; fi
	docker exec mcp_server python -m scripts.mcp_server.auth create --name "$(NAME)" --role "$(or $(ROLE),read)" --days "$(or $(DAYS),90)"

mcp-token-list: ## Lists all MCP tokens (without secrets)
	docker exec mcp_server python -m scripts.mcp_server.auth list

mcp-token-revoke: ## Revokes an MCP token immediately: make mcp-token-revoke ID=<id|name>
	@if [ -z "$(ID)" ]; then echo "Error: ID=<token-id or name> is required"; exit 1; fi
	docker exec mcp_server python -m scripts.mcp_server.auth revoke "$(ID)"

mcp-audit: ## Shows the latest MCP audit entries (who called which tool)
	tail -n 50 data/mcp_audit.log

# =============================================================================
# Development Commands
# =============================================================================

lock: ## Updates project and agent locks after dependency changes
	mise exec -- uv lock
	mise exec -- uv export --frozen --no-dev --no-emit-project --no-header --format requirements-txt --output-file agent/requirements.lock

install: ## Installs all Python dependencies exactly per uv.lock into .venv
	mise exec -- uv sync --frozen --all-extras --no-dev

install-dev: ## Like install, plus the developer tools (black, ruff, pylint, pytest)
	mise exec -- uv sync --frozen --all-extras

format: ## Formats code with Black
	$(PYTHON) -m black scripts utils scanners

lint: ## Runs linting (ruff + pylint)
	$(PYTHON) -m ruff check scripts/ utils/ tests/ scanners/
	PYTHONPATH=. $(PYTHON) -m pylint scripts/ utils/ tests/ scanners/zap/scripts/

deps-config: ## Generates renovate.json / .github/dependabot.yml from config/dependency-updates.yaml
	$(PYTHON) -m scripts.dependency_updates

test: ## Runs tests
	$(PYTHON) -m pytest tests/ -v

test-cov: ## Runs tests with coverage
	$(PYTHON) -m pytest tests/ -v --cov=scripts --cov=utils --cov-report=html

# End-to-end tests (real scanner containers, throwaway DefectDojo on 127.0.0.1).
# Needs a Docker daemon and network access for the images and scanner databases.
# The tests start and remove their own containers and volumes (the scanner
# cache volumes "scanner-e2e-*" stay on purpose); a run first removes the
# leftovers of an aborted one. The final "down" only repeats that for the
# compose project of the tests (no other container, volume or network is
# touched).
E2E_COMPOSE = docker compose -p codeanalytics-e2e-dd -f tests/e2e/docker-compose.defectdojo.yml
E2E_DUMMY_ENV = E2E_DD_DB_PASSWORD=- E2E_DD_SECRET_KEY=- E2E_DD_AES_KEY=- E2E_DD_ADMIN_PASSWORD=-

e2e: ## Runs the end-to-end tests (starts and removes a throwaway DefectDojo)
	@status=0; $(PYTHON) -m pytest -m e2e tests/e2e/ -v --no-cov || status=$$?; \
	$(E2E_DUMMY_ENV) $(E2E_COMPOSE) down --volumes --remove-orphans; \
	exit $$status

# =============================================================================
# Cleanup
# =============================================================================

clean-reports: ## Deletes all reports
	rm -rf reports/*/*.json reports/*/*.html reports/*/*.xml
	touch reports/.gitkeep

clean-cache: ## Deletes Python caches
	find . -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".pytest_cache" -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name ".mypy_cache" -exec rm -rf {} + 2>/dev/null || true

clean: clean-reports clean-cache ## Cleans up
	@echo "Cleanup complete"
