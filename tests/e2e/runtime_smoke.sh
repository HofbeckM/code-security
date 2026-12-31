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
export ZAP_API_KEY="$(openssl rand -hex 24)"
export REPORTS_PASSWORD="$(openssl rand -hex 24)"
mkdir -p secrets
printf '%s\n' "$REPORTS_PASSWORD" | openssl passwd -6 -stdin | sed 's/^/reports:/' > secrets/reports.htpasswd
chmod 600 secrets/reports.htpasswd
export MCP_AUTH_TOKEN="$(openssl rand -hex 32)"
export HOST_PROJECT_ROOT="$PWD"
project="codeanalytics-smoke-${GITHUB_RUN_ID}"
compose=(docker compose --project-name "$project" --env-file .env.example
    -f docker-compose.yml -f docker-compose.local.yml)

cleanup() {
    status=$?
    if [[ $status != 0 ]]; then
        "${compose[@]}" ps -a || true
        "${compose[@]}" logs --tail 100 faraday faraday-worker faraday-beat mcp-server sonarqube docker-broker arq-worker || true
    fi
    "${compose[@]}" down --volumes --remove-orphans || true
    exit "$status"
}
trap cleanup EXIT

mkdir -p data repos reports repos/.runtime-source
git archive HEAD | tar -x -C repos/.runtime-source
cat > config/runtime-smoke.yaml <<'YAML'
global:
  scanners: [trivy, osv, gitleaks]
trackers:
  default: []
repositories: {}
YAML

"${compose[@]}" --parallel 2 build
"${compose[@]}" up -d --wait --wait-timeout 360
test "$("${compose[@]}" exec -T reports-server id -u)" = "$SCANNER_UID"
test "$SCANNER_UID" != 0
"${compose[@]}" exec -T --user 65534:65534 reports-server \
    sh -c 'test ! -r /etc/nginx/auth/reports.htpasswd'
for service in faraday-worker faraday-beat arq-worker mcp-server docker-broker; do
    container=$("${compose[@]}" ps -q "$service")
    test -n "$container"
    test "$(docker inspect --format '{{.State.Running}}' "$container")" = true
done

"${compose[@]}" exec -T faraday python -c 'from importlib.metadata import version; print({p:version(p) for p in ("redis", "kombu", "celery")}); assert int(version("redis").split(".")[0]) < 6'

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
    unauth = requests.get("http://127.0.0.1:8088/", timeout=10)
    assert unauth.status_code == 401
    assert requests.get("http://127.0.0.1:8088/", auth=("reports", "wrong"), timeout=10).status_code == 401
    for path, status in (("/", 200), ("/header-check.json", 200),
                         ("/header-check.html", 200), ("/header-check.sarif", 200),
                         ("/health", 200), ("/missing-check", 404),
                         ("/.private-check", 403)):
        response = requests.get("http://127.0.0.1:8088" + path,
                                headers={"Origin": "https://untrusted.example"}, auth=("reports", os.environ["REPORTS_PASSWORD"]), timeout=10)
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
    python scripts/scan.py --ci --source /workspace/repos/.runtime-source \
    --project self --branch main --config /workspace/config/runtime-smoke.yaml \
    --fail-on-gate --max-critical 0 --max-high 0
test -s reports/self/merged.sarif
echo "Full stack started, MCP verified, three-scanner source gate passed."

"${compose[@]}" exec -T arq-worker python - < tests/e2e/depcheck_smoke.py

# A local-only image proves the archive path without sharing the daemon.
docker build -t codeanalytics/broker-smoke:integration - <<'DOCKERFILE'
FROM scratch
COPY <<'MARKER' /broker-marker.txt
synthetic
MARKER
LABEL purpose=broker-isolation-smoke
DOCKERFILE

# Short-lived token only in this throwaway SonarQube. Never print it, write it
# into source or include it in Docker command arguments.
SONAR_TOKEN="$(uv run python - <<'PY'
import secrets
import time
import requests
base = "http://127.0.0.1:9001"
for _ in range(120):
    if requests.get(base + "/api/system/status", timeout=10).json().get("status") == "UP":
        break
    time.sleep(2)
else:
    raise RuntimeError("SonarQube did not become ready")
# Guarantee every required character class; random URL-safe text alone can
# occasionally omit punctuation or digits and fail the vendor password policy.
password = "Aa1!" + secrets.token_urlsafe(32)
reply = requests.post(base + "/api/users/change_password", auth=("admin", "admin"),
                      data={"login": "admin", "previousPassword": "admin", "password": password}, timeout=15)
reply.raise_for_status()
reply = requests.post(base + "/api/user_tokens/generate", auth=("admin", password),
                      data={"name": "disposable-broker-smoke"}, timeout=15)
reply.raise_for_status()
print(reply.json()["token"])
PY
)"
export SONAR_TOKEN
"${compose[@]}" exec -T -e SONAR_TOKEN arq-worker python - < tests/e2e/broker_smoke.py
unset SONAR_TOKEN
