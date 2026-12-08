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
    # A Redis password may contain '&' or a delimiter meaningful to sed.
    # A replacement callback keeps the URL literal and out of the argv list.
    python - "$CONFIG" <<'PY'
import os
import re
import sys
from pathlib import Path

path = Path(sys.argv[1])
pattern = re.compile(
    r"^[ \t]*#?(celery_broker_url|celery_backend_url|redis_session_storage)[ \t]*=.*$",
    re.MULTILINE,
)
text = pattern.sub(
    lambda match: f"{match.group(1)} = {os.environ['REDIS_URL']}",
    path.read_text(encoding="utf-8"),
)
path.write_text(text, encoding="utf-8")
PY
fi

exec "$@"
