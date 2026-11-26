#!/usr/bin/env bash
# Writes REDIS_URL into server.ini and then starts the server.
#
# Faraday reads broker/backend exclusively from server.ini and has no option
# for a Redis password - it must be part of the URL. The upstream entrypoint
# writes the file only on the very first start; afterwards it stays unchanged
# in the faraday_data volume. Without this update a password set or rotated
# later would never arrive, and Celery/debouncer would fail with
# "NOAUTH Authentication required".
set -e

CONFIG="${FARADAY_HOME:-/home/faraday}/.faraday/config/server.ini"

if [ -n "${REDIS_URL:-}" ] && [ -f "$CONFIG" ]; then
    sed -i \
        -e "s|^#\?celery_broker_url = .*|celery_broker_url = ${REDIS_URL}|" \
        -e "s|^#\?celery_backend_url = .*|celery_backend_url = ${REDIS_URL}|" \
        -e "s|^#\?redis_session_storage = .*|redis_session_storage = ${REDIS_URL}|" \
        "$CONFIG"
fi

exec "$@"
