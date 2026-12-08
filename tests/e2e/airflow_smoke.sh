#!/usr/bin/env bash
# Disposable hosted runner only; no production endpoints or deployment credentials.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && -n ${GITHUB_RUN_ID:-} ]]
export SCANNER_UID="$(id -u)" SCANNER_GID="$(id -g)"
export MCP_UID="$SCANNER_UID" MCP_GID="$SCANNER_GID"
export DOCKER_GID="$(stat -c %g /var/run/docker.sock)"
export AIRFLOW_PORT=18080 COMPOSE_PROFILES=mcp
uv run python -m scripts.setup_env --output .env.airflow-smoke
project="codeanalytics-airflow-${GITHUB_RUN_ID}"
compose=(docker compose --project-name "$project" --env-file .env.airflow-smoke
    -f docker-compose.yml -f docker-compose.local.yml -f docker-compose.airflow.yml)
cleanup() {
    status=$?
    if [[ $status != 0 ]]; then
        "${compose[@]}" ps -a || true
        "${compose[@]}" logs --tail 80 mcp-server docker-broker airflow-init airflow-api airflow-scheduler airflow-dag-processor || true
    fi
    "${compose[@]}" down --volumes --remove-orphans || true
    exit "$status"
}
trap cleanup EXIT
mkdir -p data repos/airflow-smoke reports
printf 'print("synthetic safe source")\n' > repos/airflow-smoke/app.py
cat > config/repositories.yaml <<'YAML'
global:
  scanners: [gitleaks]
trackers:
  default: []
schedule:
  default: "0 0 1 1 *"
repositories:
  smoke:
    name: airflow-smoke
    url: https://example.invalid/smoke.git
    branch: main
    enabled: true
    scan_types: [gitleaks]
YAML
"${compose[@]}" --parallel 2 build
"${compose[@]}" up -d --wait --wait-timeout 360
[[ -z $("${compose[@]}" ps -q arq-worker) ]]
uv run python tests/e2e/airflow_smoke.py
