#!/usr/bin/env bash
# =============================================================================
# CI agent entrypoint: checks the configuration, empties the workspace, then
# hands over to a supervisor that registers the Azure Pipelines agent, runs it
# and deregisters it.
#
# Required environment:
#   AZP_URL      organization URL, https://dev.azure.com/<organization>
#   AZP_POOL     agent pool to register in
#   AZP_TOKEN    personal access token with the scope "Agent Pools (read &
#                manage)" and nothing else. Only read from the environment.
#                Pipeline steps cannot read it: this script replaces itself
#                by the supervisor with an environment without the token (the
#                value travels through a pipe), the supervisor is not
#                dumpable (its /proc entries are root-owned) and starts the
#                agent without the token. The container must run without
#                "init: true", otherwise PID 1 would keep the original
#                environment.
# Optional:
#   AZP_AGENT_NAME          name of the agent (default: host name)
#   AZP_ONCE=true           run one job, then deregister and exit
#   AZP_DRY_RUN=true        run all checks and preparations, then stop before
#                           anything is sent to Azure DevOps
#   AZP_AGENT_TEMPLATE      read-only directory with the unpacked agent
#                           (default /opt/azp-agent)
#   AZP_AGENT_DIR           where the agent runs and keeps its registration and
#                           logs (default /run/azp-agent, a tmpfs in
#                           docker-compose.yml). It is rebuilt from the template
#                           at every start, so a job cannot leave a changed
#                           agent program behind for a later job.
#
# NVD_API_KEY must NOT be set here: it would be readable for every job. Main
# jobs hand it over in the secrets file of their scan step (docs/pipelines.md).
#   AGENT_CACHE_READONLY=true
#                           the cache directory is mounted read-only (pull
#                           request agent): nothing is created in it, the
#                           scanner databases must already be there (filled
#                           by the main agent), otherwise the start fails.
#                           Writable package caches move to the home directory
#                           (tmpfs), the Dependency-Check data is copied there.
#   AGENT_CLEAN_DIRS        colon-separated directories that are emptied at
#                           every start and after the run, besides the work
#                           directory (default: reports and staged checkouts)
# =============================================================================
set -euo pipefail

AGENT_TEMPLATE="${AZP_AGENT_TEMPLATE:-/opt/azp-agent}"
AGENT_DIR="${AZP_AGENT_DIR:-/run/azp-agent}"
WORK_DIR="${AZP_WORK:-/work}"
CACHE_DIR="${AGENT_CACHE_DIR:-/cache}"
CACHE_SUBDIRS=(trivy dependency-check nuget npm xdg dotnet)
CACHE_READONLY="${AGENT_CACHE_READONLY:-false}"
# Databases a pull request job needs; checked when the cache is read-only.
REQUIRED_DATABASES=(
    "trivy/db/trivy.db"
    "xdg/osv-scanner"
    "dependency-check/odc.mv.db"
)
CLEAN_DIRS="${AGENT_CLEAN_DIRS:-/opt/testcenter/reports:/opt/testcenter/repos}"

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

check_configuration() {
    require_env AZP_URL AZP_POOL AZP_TOKEN
    case "$AZP_URL" in
        https://*) ;;
        *) fail "AZP_URL must start with https://" ;;
    esac
    [ -z "${NVD_API_KEY:-}" ] ||
        fail "NVD_API_KEY must not be set in the agent environment (every job could read it); hand it over in the secrets file of a main job"
}

empty_directories() {
    local dir
    for dir in "$WORK_DIR" ${CLEAN_DIRS//:/ }; do
        [ -d "$dir" ] || continue
        chmod -R u+rwX "$dir" 2>/dev/null || true
        find "$dir" -mindepth 1 -delete
    done
}

# The agent runs from a copy of the read-only template. Everything a job
# changes in the copy (or left in it from an earlier start) is discarded here.
rebuild_agent_directory() {
    [ -x "$AGENT_TEMPLATE/run.sh" ] ||
        fail "no agent in the template directory $AGENT_TEMPLATE"
    [ "$AGENT_DIR" != "$AGENT_TEMPLATE" ] ||
        fail "AZP_AGENT_DIR must not be the template directory"
    mkdir -p "$AGENT_DIR" 2>/dev/null &&
        [ -w "$AGENT_DIR" ] ||
        fail "agent directory $AGENT_DIR is not writable for uid $(id -u)"
    chmod -R u+rwX "$AGENT_DIR" 2>/dev/null || true
    find "$AGENT_DIR" -mindepth 1 -delete
    cp -a --no-preserve=ownership "$AGENT_TEMPLATE/." "$AGENT_DIR/" ||
        fail "cannot copy the agent from $AGENT_TEMPLATE"
}

# Pull request agent: the cache belongs to the main agent and is mounted
# read-only, so a pull request job cannot poison the databases later jobs
# trust. A missing database is an error here, never a download (fail closed).
prepare_readonly_cache() {
    local name home_cache="${HOME:-/home/agent}/cache"
    for name in "${REQUIRED_DATABASES[@]}"; do
        [ -e "${CACHE_DIR}/${name}" ] ||
            fail "scanner database ${CACHE_DIR}/${name} is missing in the read-only cache; run a scan on the main agent first (pull request jobs never download databases)"
    done
    # Package caches are written by builds: private and gone at the next start.
    mkdir -p "${home_cache}/nuget" "${home_cache}/npm" "${home_cache}/dotnet" "${home_cache}/dependency-check" ||
        fail "cannot create the package caches in ${home_cache}"
    export NUGET_PACKAGES="${home_cache}/nuget" npm_config_cache="${home_cache}/npm" DOTNET_CLI_HOME="${home_cache}/dotnet"
    # The Dependency-Check database is opened for writing, even without update.
    cp -a "${CACHE_DIR}/dependency-check/." "${home_cache}/dependency-check/" ||
        fail "cannot copy the Dependency-Check data"
    export DC_EXTRA_ARGS="${DC_EXTRA_ARGS:-} --data ${home_cache}/dependency-check"
}

prepare_directories() {
    local name
    if is_true "$CACHE_READONLY"; then
        prepare_readonly_cache
    else
        for name in "${CACHE_SUBDIRS[@]}"; do
            mkdir -p "${CACHE_DIR}/${name}" 2>/dev/null &&
                [ -w "${CACHE_DIR}/${name}" ] ||
                fail "cache directory ${CACHE_DIR}/${name} is not writable for uid $(id -u) (chown the host directory)"
        done
    fi
    rebuild_agent_directory
    mkdir -p "$WORK_DIR"
    # Every start begins with an empty workspace: no checkout or report of an
    # earlier job (the container layer survives a restart).
    empty_directories
}

# The supervisor (Python, runs as PID 1). It holds the token only in memory,
# for the deregistration, and never passes it on to the agent.
read -r -d '' SUPERVISOR <<'PY' || true
import ctypes
import os
import signal
import socket
import subprocess
import sys

agent_dir, work_dir, clean_dirs = sys.argv[1:4]
PR_SET_DUMPABLE = 4
child = None
stop_requested = False


def fail(message):
    sys.exit(f"agent: {message}")


def protect_process():
    # Not dumpable: /proc/<pid>/{environ,mem} become unreadable for the jobs
    # (same uid, no CAP_SYS_PTRACE). Programs started later are dumpable again.
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
        fail("cannot protect the supervisor process")


def read_token():
    with os.fdopen(3) as pipe:
        token = pipe.read().removesuffix("\n")  # a here-string adds one
    if not token:
        fail("AZP_TOKEN is not set")
    return token


def on_signal(signum, _frame):
    global stop_requested
    stop_requested = True
    if child is not None:
        try:
            os.kill(child, signum)
        except ProcessLookupError:
            pass


def configure(*args, token):
    env = {**os.environ, "VSTS_AGENT_INPUT_TOKEN": token}
    return subprocess.run(
        [os.path.join(agent_dir, "config.sh"), *args], env=env, check=False
    ).returncode


def register(token):
    name = os.environ.get("AZP_AGENT_NAME") or socket.gethostname()
    # The token goes to the agent through its environment, not its arguments.
    return configure(
        "--unattended", "--acceptTeeEula", "--replace", "--disableupdate",
        "--url", os.environ["AZP_URL"], "--auth", "pat",
        "--pool", os.environ["AZP_POOL"], "--agent", name, "--work", work_dir,
        token=token,
    )


def run_agent():
    global child
    args = [os.path.join(agent_dir, "run.sh")]
    if os.environ.get("AZP_ONCE", "false") in ("true", "TRUE", "yes", "1"):
        args.append("--once")
    child = subprocess.Popen(args).pid  # pylint: disable=consider-using-with
    # As PID 1 this process also adopts orphaned processes of the jobs; reap
    # all of them and wait for the agent itself.
    while True:
        try:
            pid, status = os.waitpid(-1, 0)
        except ChildProcessError:
            return 0
        if pid == child:
            return os.waitstatus_to_exitcode(status)


def empty_directories():
    for directory in [work_dir, *filter(None, clean_dirs.split(":"))]:
        if os.path.isdir(directory):
            subprocess.run(["chmod", "-R", "u+rwX", directory],
                           check=False, stderr=subprocess.DEVNULL)
            subprocess.run(["find", directory, "-mindepth", "1", "-delete"],
                           check=False, stderr=subprocess.DEVNULL)


def main():
    protect_process()
    token = read_token()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, on_signal)
    status = register(token)
    if status == 0:
        try:
            status = 0 if stop_requested else run_agent()
        finally:
            if configure("remove", "--unattended", "--auth", "pat", token=token):
                print("agent: deregistration failed", file=sys.stderr)
    empty_directories()
    sys.exit(status)


main()
PY

main() {
    check_configuration
    prepare_directories
    if is_true "${AZP_DRY_RUN:-false}"; then
        echo "agent: dry run, configuration is valid; nothing was registered"
        return 0
    fi
    # The token leaves the environment here: it is handed over through a pipe
    # (here-string) and the supervisor starts with a clean environment.
    exec 3<<<"$AZP_TOKEN"
    unset AZP_TOKEN
    exec python -c "$SUPERVISOR" "$AGENT_DIR" "$WORK_DIR" "$CLEAN_DIRS"
}

main "$@"
