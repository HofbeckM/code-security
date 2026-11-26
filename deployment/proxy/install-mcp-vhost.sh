#!/bin/sh
# =============================================================================
# Installs the MCP vHost into a running nginx reverse proxy container
# =============================================================================
# Usage (as a user with write access to the proxy's conf directory):
#   MCP_DOMAIN=mcp.example.com ADMIN_CIDR=10.0.0.0/8 \
#   PROXY_CONTAINER=reverse-proxy PROXY_CONF_DIR=/srv/proxy/conf.d \
#   sh deployment/proxy/install-mcp-vhost.sh
#
# Optional: TLS_CERT / TLS_KEY (paths INSIDE the proxy container,
# default /etc/nginx/tls/<MCP_DOMAIN>.pem / .key).
#
# PROXY_CONF_DIR is the host directory mounted as /etc/nginx/conf.d in the
# proxy container. Flow (without interrupting other domains):
#   1. render the template with envsubst into PROXY_CONF_DIR
#   2. check the configuration with "nginx -t" inside the container
#   3. only on success "nginx -s reload" (graceful) - otherwise roll back
# =============================================================================
set -eu

: "${MCP_DOMAIN:?set MCP_DOMAIN, e.g. mcp.example.com}"
: "${ADMIN_CIDR:?set ADMIN_CIDR, e.g. 10.0.0.0/8 (0.0.0.0/0 = tokens only)}"
: "${PROXY_CONTAINER:?set PROXY_CONTAINER (name of the nginx container)}"
: "${PROXY_CONF_DIR:?set PROXY_CONF_DIR (host dir mounted as /etc/nginx/conf.d)}"
TLS_CERT="${TLS_CERT:-/etc/nginx/tls/${MCP_DOMAIN}.pem}"
TLS_KEY="${TLS_KEY:-/etc/nginx/tls/${MCP_DOMAIN}.key}"
export MCP_DOMAIN ADMIN_CIDR TLS_CERT TLS_KEY

SRC="$(cd "$(dirname "$0")" && pwd)/mcp-vhost.conf.template"
DEST="${PROXY_CONF_DIR}/70-codeanalytics-mcp.conf"

command -v envsubst >/dev/null || { echo "envsubst missing (package gettext)" >&2; exit 1; }
[ -f "$SRC" ] || { echo "Template missing: $SRC" >&2; exit 1; }
[ -w "$PROXY_CONF_DIR" ] || { echo "No write access to $PROXY_CONF_DIR" >&2; exit 1; }
docker inspect -f '{{.State.Running}}' "$PROXY_CONTAINER" | grep -q true || {
    echo "Container $PROXY_CONTAINER is not running" >&2
    exit 1
}

BACKUP=""
if [ -f "$DEST" ]; then
    BACKUP="${DEST}.bak.$(date +%Y%m%d%H%M%S)"
    cp -p "$DEST" "$BACKUP"
fi
# Replace only our placeholders so nginx variables ($host, ...) stay intact.
# shellcheck disable=SC2016
envsubst '${MCP_DOMAIN} ${ADMIN_CIDR} ${TLS_CERT} ${TLS_KEY}' < "$SRC" > "$DEST"
chmod 0644 "$DEST"

if ! docker exec "$PROXY_CONTAINER" nginx -t; then
    echo "nginx -t failed - rolling back" >&2
    if [ -n "$BACKUP" ]; then mv "$BACKUP" "$DEST"; else rm -f "$DEST"; fi
    exit 1
fi
docker exec "$PROXY_CONTAINER" nginx -s reload
[ -n "$BACKUP" ] && rm -f "$BACKUP"

echo "vHost active. Check (401 without token expected):"
curl -s -o /dev/null -w "  https://${MCP_DOMAIN}/mcp -> HTTP %{http_code}\n" \
    -X POST "https://${MCP_DOMAIN}/mcp" || true
