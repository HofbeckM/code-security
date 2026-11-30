#!/usr/bin/env bash
# =============================================================================
# .NET smoke test of the build profile (manual, needs Docker and internet for
# the NuGet targeting pack and the SonarQube image).
#
# Builds the CI agent image, starts a throwaway SonarQube Community container
# (127.0.0.1 only, own network), analyzes tests/fixtures/dotnet_net9 (a
# synthetic net9.0 project) with the build profile "dotnet" inside the agent
# image, then checks through the SonarQube API that the analysis arrived and
# that the token never appeared in a process argument list (it is handed over
# as a file). Everything it creates is removed at the end.
#
#   tests/dotnet_smoke.sh            (run from the repository root)
# =============================================================================
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SONAR_IMAGE="${SMOKE_SONAR_IMAGE:-sonarqube:26.7.0.124771-community@sha256:d4899d380ad9d7b63ebaa751e047f5a4f064f8902cdf7c1a3c3c96f7d71600ed}"
AGENT_IMAGE="${SMOKE_AGENT_IMAGE:-codeanalytics/ci-agent:smoke}"
PORT="${SMOKE_SONAR_PORT:-19000}"
NET="codeanalytics-smoke-net"
SERVER="codeanalytics-smoke-sonar"
PROJECT="smoke-dotnet"
# Pull request runs upload under their own project key.
SONAR_KEY="${PROJECT}-pr-head"
WORK="$(mktemp -d)"
SAMPLER_LOG="${WORK}/args.log"
PASSWORD="Smoke-A1-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')!"
SAMPLER=""

cleanup() {
    [ -n "$SAMPLER" ] && kill "$SAMPLER" 2>/dev/null || true
    docker rm -f -v "$SERVER" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
    rm -rf "$WORK"
}
trap cleanup EXIT

api() { curl -fsS --max-time 30 "$@"; }

docker build -q -f "$ROOT/agent/Dockerfile" -t "$AGENT_IMAGE" "$ROOT" >/dev/null
docker network create "$NET" >/dev/null
docker run -d --name "$SERVER" --network "$NET" -p "127.0.0.1:${PORT}:9000" \
    --memory 3g -e SONAR_ES_BOOTSTRAP_CHECKS_DISABLE=true "$SONAR_IMAGE" >/dev/null

for _ in $(seq 1 90); do
    [ "$(api "http://127.0.0.1:${PORT}/api/system/status" 2>/dev/null | grep -o '"status":"[A-Z_]*"')" = '"status":"UP"' ] && break
    sleep 5
done
api "http://127.0.0.1:${PORT}/api/system/status" | grep -q '"status":"UP"'

# Throwaway credentials of the throwaway server.
api -u admin:admin -X POST "http://127.0.0.1:${PORT}/api/users/change_password" \
    --data-urlencode "login=admin" --data-urlencode "previousPassword=admin" \
    --data-urlencode "password=${PASSWORD}" >/dev/null
SONAR_TOKEN="$(api -u "admin:${PASSWORD}" -X POST "http://127.0.0.1:${PORT}/api/user_tokens/generate" \
    --data-urlencode "name=smoke" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
[ -n "$SONAR_TOKEN" ]

# The checkout is copied: the build writes bin/ and obj/ next to the sources.
mkdir "${WORK}/checkout"
cp -a "$ROOT/tests/fixtures/dotnet_net9/." "${WORK}/checkout/"
chmod -R a+rwX "${WORK}/checkout"
# Central configuration of the run: SonarQube only.
printf 'global:\n  scanners: [sonarqube]\n' > "${WORK}/repositories.yaml"
chmod a+r "${WORK}/repositories.yaml"

# Sample the argument lists of all processes while the analysis runs.
( while :; do ps -eo args >> "$SAMPLER_LOG"; sleep 0.2; done ) &
SAMPLER=$!

# The token reaches the scan only as a file (read and deleted by scan.py), never
# as an environment variable of the container.
mkdir -m 700 "${WORK}/secrets"
( umask 077; printf '%s' "$SONAR_TOKEN" > "${WORK}/secrets/sonar-token" )
# The container user (1000) must own the file, so the host user is expected to be 1000.
docker run --rm --network "$NET" --user 1000:1000 \
    -v "${WORK}/secrets:/run/secrets-in" -e SONAR_TOKEN_FILE=/run/secrets-in/sonar-token \
    -e "SONAR_HOST_URL=http://${SERVER}:9000" \
    -e SCAN_EXECUTOR=native -e HOME=/tmp/home -e DOTNET_CLI_HOME=/tmp/home \
    -e NUGET_PACKAGES=/tmp/nuget \
    -v "${WORK}/checkout:/work/checkout" \
    -v "${WORK}/repositories.yaml:/work/repositories.yaml:ro" -w /opt/testcenter \
    --entrypoint python "$AGENT_IMAGE" \
    scripts/scan.py --ci-pr --config /work/repositories.yaml \
    --source /work/checkout -p "$PROJECT" \
    --scanner sonarqube --allow-missing-baseline --max-critical 999 --max-high 999 \
    --max-medium 999 --max-low 999

kill "$SAMPLER"; SAMPLER=""

if grep -qF -- "$SONAR_TOKEN" "$SAMPLER_LOG"; then
    echo "SMOKE FAILED: the token appeared in a process argument list" >&2
    exit 1
fi
echo "token not in any process argument list ($(wc -l < "$SAMPLER_LOG") sampled lines)"

BASE="http://127.0.0.1:${PORT}/api"
api -H "Authorization: Bearer ${SONAR_TOKEN}" \
    "${BASE}/components/search?qualifiers=TRK&q=${SONAR_KEY}" | tee "${WORK}/search.json"
echo
grep -q "\"key\":\"${SONAR_KEY}\"" "${WORK}/search.json"
api -H "Authorization: Bearer ${SONAR_TOKEN}" \
    "${BASE}/measures/component?component=${SONAR_KEY}&metricKeys=ncloc,code_smells" \
    | tee "${WORK}/measures.json"
echo
grep -q '"metric":"ncloc"' "${WORK}/measures.json"
echo "SMOKE OK: the analysis is in the local SonarQube"
