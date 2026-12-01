#!/usr/bin/env bash
# Disposable GitHub Actions runner only. Never operates a production installation.
set -euo pipefail
if [[ ${GITHUB_ACTIONS:-} != true || -z ${GITHUB_RUN_ID:-} ]]; then
    echo "This smoke test runs only on a disposable GitHub Actions runner." >&2
    exit 2
fi

export COMPOSE_PROFILES=faraday,sonarqube,dependency-check,zap,mcp,reports
export MCP_UID="$(id -u)" MCP_GID="$(id -g)"
export SCANNER_UID="$(id -u)" SCANNER_GID="$(id -g)"
export DOCKER_GID="$(stat -c %g /var/run/docker.sock)"
export REDIS_PASSWORD="$(openssl rand -hex 24)"
export FARADAY_PASSWORD="$(openssl rand -hex 24)"
export FARADAY_DB_PASSWORD="$(openssl rand -hex 24)"
export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
export MCP_AUTH_TOKEN="$(openssl rand -hex 32)"
export HOST_PROJECT_ROOT="$PWD"
project="codeanalytics-smoke-${GITHUB_RUN_ID}"
compose=(docker compose --project-name "$project" --env-file .env.example
    -f docker-compose.yml -f docker-compose.local.yml)

cleanup() {
    status=$?
    if [[ $status != 0 ]]; then
        "${compose[@]}" ps -a || true
        "${compose[@]}" logs --tail 100 faraday faraday-worker faraday-beat mcp-server sonarqube || true
    fi
    "${compose[@]}" down --volumes --remove-orphans || true
    exit "$status"
}
trap cleanup EXIT

mkdir -p data repos reports .runtime-source
git archive HEAD | tar -x -C .runtime-source
cat > .runtime-smoke.yaml <<'YAML'
global:
  scanners: [trivy, osv, gitleaks]
trackers:
  default: []
repositories: {}
YAML

"${compose[@]}" --parallel 2 build
"${compose[@]}" up -d --wait --wait-timeout 360
for service in faraday-worker faraday-beat arq-worker mcp-server; do
    container=$("${compose[@]}" ps -q "$service")
    test -n "$container"
    test "$(docker inspect --format '{{.State.Running}}' "$container")" = true
done

uv run python - <<'PY'
import os
import requests

base = "http://127.0.0.1:8765"
assert requests.get(base + "/healthz", timeout=10).status_code == 200
assert requests.post(base + "/mcp", json={}, timeout=10).status_code == 401
headers = {
    "Authorization": "Bearer " + os.environ["MCP_AUTH_TOKEN"],
    "Accept": "application/json, text/event-stream",
}
invalid = requests.post(base + "/mcp", headers=headers, json={
    "jsonrpc": "2.0", "id": 0, "method": "tools/call", "params": "invalid",
}, timeout=15)
assert invalid.status_code == 400
assert invalid.json()["error"]["code"] == -32602
reply = requests.post(base + "/mcp", headers=headers, json={
    "jsonrpc": "2.0", "id": 1, "method": "initialize",
    "params": {"protocolVersion": "2025-11-25", "capabilities": {},
               "clientInfo": {"name": "integration-smoke", "version": "1"}},
}, timeout=15)
reply.raise_for_status()
assert "result" in reply.json(), reply.status_code
reply = requests.post(base + "/mcp", headers=headers, json={
    "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {},
}, timeout=15)
reply.raise_for_status()
assert reply.json()["result"]["tools"]
print("Health, unauthenticated rejection, MCP initialize and tools/list passed")

# The optional report UI must not expose findings to arbitrary websites or
# execute HTML/scripts included in a generated scanner report.
from pathlib import Path
report_root = Path("reports")
(report_root / "header-check.json").write_text('{"synthetic": true}')
(report_root / "header-check.html").write_text("<script>window.synthetic = true</script>")
(report_root / "header-check.sarif").write_text('{"runs": []}')
(report_root / ".private-check").write_text("synthetic")
try:
    for path, status in (("/", 200), ("/header-check.json", 200),
                         ("/header-check.html", 200), ("/header-check.sarif", 200),
                         ("/health", 200), ("/missing-check", 404),
                         ("/.private-check", 403)):
        response = requests.get("http://127.0.0.1:8088" + path,
                                headers={"Origin": "https://untrusted.example"}, timeout=10)
        assert response.status_code == status, (path, response.status_code)
        assert "Access-Control-Allow-Origin" not in response.headers, path
        assert response.headers["X-Content-Type-Options"] == "nosniff", path
        assert response.headers["Cache-Control"] == "no-store", path
        policy = response.headers["Content-Security-Policy"]
        assert "sandbox;" in policy and "allow-scripts" not in policy, path
    print("Report UI: no cross-origin read access, sandboxed HTML and protected errors passed")
finally:
    for name in ("header-check.json", "header-check.html", "header-check.sarif", ".private-check"):
        (report_root / name).unlink(missing_ok=True)
PY

# Source scan with real container scanners; no tracker writes or image-scan scope
# is hidden inside the source gate. Image builds and runtime health are separate.
"${compose[@]}" exec -T -e TRIVY_IMAGE_SCAN=false arq-worker \
    python scripts/scan.py --ci --source /workspace/.runtime-source \
    --project self --branch main --config /workspace/.runtime-smoke.yaml \
    --fail-on-gate --max-critical 0 --max-high 0
test -s reports/self/merged.sarif
echo "Full stack started, MCP verified, three-scanner source gate passed."
