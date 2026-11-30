#!/bin/sh
# =============================================================================
# OWASP Dependency-Check - scan wrapper inside the container
# =============================================================================
# Called by scripts/scan.py via "docker exec". The logic lives here instead
# of in a long "sh -c" string so that the NVD API key does not end up in the
# docker exec command line (and thus in the host's process list).
#
#   run-scan.sh <project> [report-filename]
#
# Env (comes from docker-compose.yml):
#   NVD_API_KEY    Optional. With a key the fast NVD REST API is used.
#                  Without a key it automatically switches to the datafeed
#                  mirror (see DC_NVD_DATAFEED).
#   DC_NVD_DATAFEED  URL template of the NVD mirror ({0} = year or "modified").
#                  If set -> always used (e.g. internal mirror).
#                  Empty + no API key -> official Dependency-Check mirror.
#   DC_NO_UPDATE   "true" -> --noupdate (only uses the existing NVD cache)
#   DC_OFFLINE     "true" -> additionally switches off the analyzers that ask
#                  a remote service (Central, OSS Index, Node/Yarn/Pnpm audit,
#                  known-exploited feed); set for frozen (pull request) runs
#   DC_EXTRA_ARGS  Additional arguments for dependency-check.sh
#   DC_SCAN_PATH   Overrides the scan path (default /scan/<project>)
#   DC_OUT_DIR     Overrides the report directory
#                  (default /reports/<project>/dependency_check)
# =============================================================================

# Official, free mirror of the Dependency-Check project. Generated every 24h
# from the NVD API and requires no API key.
# https://dependency-check.github.io/DependencyCheck/data/mirrornvd.html
DEFAULT_NVD_DATAFEED='https://dependency-check.github.io/DependencyCheck_Builder/nvd_cache/nvdcve-{0}.json.gz'
set -u

PROJECT="${1:-}"
if [ -z "$PROJECT" ]; then
    echo "Usage: run-scan.sh <project> [report-filename]" >&2
    exit 2
fi

SCAN_PATH="${DC_SCAN_PATH:-/scan/$PROJECT}"
OUT_DIR="${DC_OUT_DIR:-/reports/$PROJECT/dependency_check}"
REPORT_NAME="${2:-dependency_check-$(date +%Y%m%d-%H%M%S).json}"

if [ ! -d "$SCAN_PATH" ]; then
    echo "[dependency-check] ERROR: scan path $SCAN_PATH does not exist." >&2
    exit 2
fi

mkdir -p "$OUT_DIR"

# --disableAssembly: .NET assembly analysis needs a Mono/dotnet runtime,
# which is not included in the image.
set -- \
    --scan "$SCAN_PATH" \
    --project "$PROJECT" \
    --format JSON \
    --prettyPrint \
    --out "$OUT_DIR" \
    --disableAssembly

if [ -f /config/suppressions.xml ]; then
    set -- "$@" --suppression /config/suppressions.xml
fi

# Choose the NVD data source. Important: the NVD REST API now rejects
# anonymous requests (Dependency-Check then misleadingly reports "Invalid API
# Key, length of 0"). Without a key we therefore switch to the datafeed mirror
# so that the scanner works without further configuration.
if [ -n "${DC_NVD_DATAFEED:-}" ]; then
    set -- "$@" --nvdDatafeed "$DC_NVD_DATAFEED"
    echo "[dependency-check] NVD source: datafeed $DC_NVD_DATAFEED"
elif [ -n "${NVD_API_KEY:-}" ]; then
    # The key goes into a property file (mode 0600), not into the argument
    # list: arguments are visible in the process list and the command line is
    # logged below.
    # The template ends in XXXXXX because the BusyBox mktemp of this image
    # rejects anything else. Without a property file the scan must not start.
    PROPERTY_FILE="$(umask 077 && mktemp /tmp/dc-props.XXXXXX)" || PROPERTY_FILE=""
    if [ -z "$PROPERTY_FILE" ] || [ ! -f "$PROPERTY_FILE" ]; then
        echo "[dependency-check] ERROR: cannot create the property file" \
             "for the NVD API key (mktemp failed); not starting the scan." >&2
        exit 1
    fi
    trap 'rm -f "$PROPERTY_FILE"' EXIT
    if ! printf 'nvd.api.key=%s\n' "$NVD_API_KEY" > "$PROPERTY_FILE"; then
        echo "[dependency-check] ERROR: cannot write the property file" \
             "for the NVD API key; not starting the scan." >&2
        exit 1
    fi
    set -- "$@" --propertyfile "$PROPERTY_FILE"
    echo "[dependency-check] NVD source: REST API (NVD_API_KEY set)"
else
    set -- "$@" --nvdDatafeed "$DEFAULT_NVD_DATAFEED"
    echo "[dependency-check] INFO: NVD_API_KEY not set - using the" \
         "datafeed mirror. The first run therefore takes longer and the data" \
         "can be up to 24h old. A free key enables the faster" \
         "NVD API: https://nvd.nist.gov/developers/request-an-api-key" >&2
fi

NO_UPDATE=false
case "${DC_NO_UPDATE:-false}" in
    true | TRUE | 1 | yes) NO_UPDATE=true ;;
esac
OFFLINE=false
case "${DC_OFFLINE:-false}" in
    true | TRUE | 1 | yes) OFFLINE=true NO_UPDATE=true ;;
esac
if [ "$NO_UPDATE" = true ]; then
    set -- "$@" --noupdate
fi

if [ "$OFFLINE" = true ]; then
    set -- "$@" --disableCentral --disableOssIndex --disableNodeAudit \
        --disableYarnAudit --disablePnpmAudit --disableKnownExploited
fi

# shellcheck disable=SC2086 # DC_EXTRA_ARGS is meant to be word-split
set -- "$@" ${DC_EXTRA_ARGS:-}

echo "[dependency-check] dependency-check.sh $*"
/usr/share/dependency-check/bin/dependency-check.sh "$@"
RC=$?

RAW_REPORT="$OUT_DIR/dependency-check-report.json"
if [ ! -f "$RAW_REPORT" ]; then
    echo "[dependency-check] ERROR: no report at $RAW_REPORT (exit $RC)." \
         "Usually the NVD download fails - with DC_NO_UPDATE=true the scan" \
         "runs against the existing cache in the volume" \
         "dependency_check_data." >&2
    exit 1
fi

# Pipeline naming convention: <scanner>-YYYYmmdd-HHMMSS.json
mv "$RAW_REPORT" "$OUT_DIR/$REPORT_NAME"
echo "[dependency-check] Report: $OUT_DIR/$REPORT_NAME"
exit 0
