#!/usr/bin/env bash
# =============================================================================
# CI agent entrypoint: checks the configuration, then registers the Azure
# Pipelines agent and runs it.
#
# Required environment:
#   AZP_URL      organization URL, https://dev.azure.com/<organization>
#   AZP_POOL     agent pool to register in
#   AZP_TOKEN    personal access token with the scope "Agent Pools (read &
#                manage)" and nothing else. Only read from the environment;
#                it is not passed on to the agent or to pipeline steps.
# Optional:
#   AZP_AGENT_NAME          name of the agent (default: host name)
#   AZP_ONCE=true           run one job, then deregister and exit
#   AZP_DRY_RUN=true        run all checks and preparations, then stop before
#                           anything is sent to Azure DevOps
#   NVD_API_KEY             required while Dependency-Check is active
#   AGENT_DEPENDENCY_CHECK  true | false | auto (default: look at
#                           global.scanners of the central configuration)
#   AGENT_CONFIG            central configuration file for "auto"
# =============================================================================
set -euo pipefail

AGENT_DIR="${AZP_AGENT_DIR:-/opt/azp-agent}"
WORK_DIR="${AZP_WORK:-/work}"
CACHE_DIR="${AGENT_CACHE_DIR:-/cache}"
CACHE_SUBDIRS=(trivy dependency-check nuget npm xdg dotnet)

fail() {
    echo "agent: $*" >&2
    exit 1
}

require_env() {
    local name
    for name in "$@"; do
        [ -n "${!name:-}" ] || fail "${name} is not set"
    done
}

is_true() {
    case "${1:-}" in
        true | TRUE | yes | 1) return 0 ;;
        *) return 1 ;;
    esac
}

dependency_check_active() {
    case "${AGENT_DEPENDENCY_CHECK:-auto}" in
        true | TRUE | yes | 1) return 0 ;;
        false | FALSE | no | 0) return 1 ;;
        auto) ;;
        *) fail "AGENT_DEPENDENCY_CHECK must be true, false or auto" ;;
    esac
    # Exit status of the helper: 0 = not listed, 3 = listed, anything else = error.
    local status=0
    python - "${AGENT_CONFIG:-}" <<'PY' || status=$?
import sys
from pathlib import Path

from scripts.config_manager import ConfigManager

config = ConfigManager(Path(sys.argv[1]) if sys.argv[1] else None)
sys.exit(3 if "dependency_check" in config.global_config.scanners else 0)
PY
    case "$status" in
        0) return 1 ;;
        3) return 0 ;;
        *) fail "cannot read the scanner list of the configuration (set AGENT_DEPENDENCY_CHECK)" ;;
    esac
}

check_configuration() {
    require_env AZP_URL AZP_POOL AZP_TOKEN
    case "$AZP_URL" in
        https://*) ;;
        *) fail "AZP_URL must start with https://" ;;
    esac
    if dependency_check_active; then
        [ -n "${NVD_API_KEY:-}" ] ||
            fail "Dependency-Check is active but NVD_API_KEY is not set"
    fi
}

prepare_directories() {
    local name
    for name in "${CACHE_SUBDIRS[@]}"; do
        mkdir -p "${CACHE_DIR}/${name}" 2>/dev/null &&
            [ -w "${CACHE_DIR}/${name}" ] ||
            fail "cache directory ${CACHE_DIR}/${name} is not writable for uid $(id -u) (chown the host directory)"
    done
    mkdir -p "$WORK_DIR"
    # Every start begins with an empty workspace.
    find "$WORK_DIR" -mindepth 1 -delete
}

registered=false
agent_token=""

deregister() {
    if [ "$registered" = true ]; then
        VSTS_AGENT_INPUT_TOKEN="$agent_token" "${AGENT_DIR}/config.sh" remove \
            --unattended --auth pat || echo "agent: deregistration failed" >&2
        registered=false
    fi
    find "$WORK_DIR" -mindepth 1 -delete 2>/dev/null || true
}

register() {
    local name="${AZP_AGENT_NAME:-$(hostname)}"
    # The token goes to the agent through its environment, not its arguments.
    VSTS_AGENT_INPUT_TOKEN="$agent_token" "${AGENT_DIR}/config.sh" \
        --unattended --acceptTeeEula --replace --disableupdate \
        --url "$AZP_URL" --auth pat --pool "$AZP_POOL" \
        --agent "$name" --work "$WORK_DIR"
    registered=true
}

run_agent() {
    local args=()
    is_true "${AZP_ONCE:-false}" && args+=(--once)
    local child status=0
    "${AGENT_DIR}/run.sh" "${args[@]}" &
    child=$!
    trap 'kill -TERM "$child" 2>/dev/null || true' TERM INT
    # A signal interrupts wait while the agent is still shutting down; wait
    # again until it is gone to get its real exit status.
    while true; do
        wait "$child" && status=0 || status=$?
        kill -0 "$child" 2>/dev/null || break
    done
    return "$status"
}

main() {
    check_configuration
    # Neither the agent nor pipeline steps may inherit the token.
    agent_token="$AZP_TOKEN"
    unset AZP_TOKEN
    prepare_directories
    if is_true "${AZP_DRY_RUN:-false}"; then
        echo "agent: dry run, configuration is valid; nothing was registered"
        return 0
    fi
    trap deregister EXIT
    register
    run_agent
}

main "$@"
