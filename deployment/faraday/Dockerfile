# =============================================================================
# Faraday Server - patched upstream image
# =============================================================================
# faradaysec/faraday:5.22.0 does not serve the web UI: the index view is both
# the 404 error handler and the catch-all route, but its parameter is named
# "ex" while the routes pass "text". Every GET on / therefore ends in
#   TypeError: create_app.<locals>.index() got an unexpected keyword argument 'text'
# The sed below adds both parameters with a default so that Flask can call the
# function from both sides. Drop it once upstream fixes this - the "grep -q"
# then makes the build fail instead of silently doing nothing.
# =============================================================================
FROM faradaysec/faraday:5.22.0@sha256:25e8f4e3ace1e550398db90109a50eaffcede30d9ef17003fe1247a4f80b3938

# CVE-2026-111497 (Brotli decoder): the upstream image contains libbrotli1
# 1.0.9-2+b6, Debian 12 ships the fix as 1.0.9-2+deb12u1.
#
# Celery avalanche: cleanup_stuck_pipelines reschedules itself after every run
# with a 30-120 min delay. Redis redelivers unacknowledged messages after the
# visibility_timeout (1 h) - ETA tasks beyond 1 h therefore run twice and each
# schedules another successor. The chain keeps doubling until the Celery
# worker (512 MB) and Redis (256 MB) fill up and end up in a crash loop
# (66,000 tasks / 550,000 result keys measured). With at most 30 min every ETA
# stays below the visibility_timeout. The "grep -q" makes the build fail
# if upstream changes the line.
RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libbrotli1 \
    && rm -rf /var/lib/apt/lists/* \
    && SRV=/src/.venv/lib/python3.11/site-packages/faraday/server \
    && DELAY='delta_minutes = random.randint' \
    && grep -q "$DELAY(30, 120)" "$SRV/tasks.py" \
    && sed -i "s/$DELAY(30, 120)/$DELAY(5, 30)/" "$SRV/tasks.py" \
    && grep -q "$DELAY(5, 180)" "$SRV/utils/command.py" \
    && sed -i "s/$DELAY(5, 180)/$DELAY(5, 30)/" "$SRV/utils/command.py" \
    && find "$SRV" -name '__pycache__' -type d -prune -exec rm -rf {} +

COPY redis-auth-entrypoint.sh /redis-auth-entrypoint.sh
# Watchdog for the Celery worker (see the header comment in the script).
COPY worker-watchdog.sh /worker-watchdog.sh

# All patches live in a single RUN instruction (one layer).
#
# Redis pin: Faraday only declares "redis>=4.3.4", so redis-py 7.x ends up in
# the image. Celery 5.4.0 / kombu 5.4.2 are however only released for
# redis-py <6; the combination is untested and a suspect for the socket
# leak in faraday-worker (CLOSE_WAIT connections to Redis).
#
# Redis runs with requirepass (see REDIS_PASSWORD in .env). The upstream
# entrypoint only creates server.ini on first start, so we hook into its
# last line and update the Redis URL on every start.
#
# The same line also fixes the entrypoint discarding its command: it always
# starts "faraday-server" and ignores "$@". The faraday-worker service
# (command: faraday-worker) therefore ran as a second Faraday server instead
# of a Celery worker, and the Celery queue was never processed.
#
# The "grep -q" makes the build fail if upstream renames the line, instead
# of silently swallowing the patch.
#
# Upstream runs as root, which is not necessary: the server binds port 5985
# (>1024) and only writes below $FARADAY_HOME - .faraday/ (volume
# faraday_data) and openapi/ (faraday-manage openapi-swagger in the entrypoint).
# Both directories are created and chowned here so that Docker initializes a
# freshly created faraday_data volume with this ownership instead of
# root:root. With an EXISTING volume the old root-owned content remains
# and must be fixed once:
#   docker run --rm -v codeanalytics_faraday_data:/d alpine chown -R 1000:1000 /d
RUN APP=/src/.venv/lib/python3.11/site-packages/faraday/server/app.py \
    && grep -q 'def index(ex):' "$APP" \
    && sed -i 's/def index(ex):/def index(ex=None, text=None):/' "$APP" \
    && find /src/.venv/lib/python3.11/site-packages/faraday/server \
        -name '__pycache__' -type d -prune -exec rm -rf {} + \
    && uv pip install --python /src/.venv/bin/python "redis==5.2.1" \
    && chmod 0755 /redis-auth-entrypoint.sh \
    && grep -q '^faraday-server --bind 0.0.0.0$' /entrypoint.sh \
    && sed -i 's|^faraday-server --bind 0.0.0.0$|'\
'if [ "$#" -gt 0 ]; then exec /redis-auth-entrypoint.sh "$@"; else '\
'exec /redis-auth-entrypoint.sh faraday-server --bind 0.0.0.0; fi|' /entrypoint.sh \
    && sed -i 's/\r$//' /worker-watchdog.sh \
    && chmod 0755 /worker-watchdog.sh \
    && groupadd --system --gid 1000 faraday \
    && useradd --system --uid 1000 --gid faraday --home-dir "$FARADAY_HOME" faraday \
    && mkdir -p "$FARADAY_HOME/.faraday" "$FARADAY_HOME/openapi" \
    && chown -R faraday:faraday "$FARADAY_HOME"

USER faraday
