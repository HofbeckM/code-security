# Faraday 5.26 already fixes the index route, command dispatch and recursive
# Celery scheduling patched in the old 5.22 image. Keep the Redis credential
# hook and non-root runtime; periodic maintenance now needs faraday-beat.
FROM faradaysec/faraday:5.26.0@sha256:1908fae8881332baaf888359db5e0f790829476ecf44e8999a6d1646a668659a

USER root

# The pinned upstream image contains Celery 5.4.0 / Kombu 5.4.2 but redis-py
# 7.1.0; Celery's redis extra requires redis<6. Restore that compatibility
# explicitly rather than attributing the old CLOSE_WAIT symptom to an unproven cause.
ARG REDIS_VERSION=5.3.1
RUN /usr/local/bin/python -m pip --python /src/.venv install --no-cache-dir "redis==${REDIS_VERSION}" \
    && python -c "from importlib.metadata import version; print({p: version(p) for p in ('redis', 'kombu', 'celery')}); assert int(version('redis').split('.')[0]) < 6"

RUN apt-get update \
    && apt-get install -y --no-install-recommends --only-upgrade libbrotli1 \
    && rm -rf /var/lib/apt/lists/*

COPY redis-auth-entrypoint.sh /redis-auth-entrypoint.sh
COPY worker-watchdog.sh /worker-watchdog.sh
COPY patch_entrypoint.py /patch-faraday-entrypoint.py

# Both the default server startup and explicitly requested workers/beat must
# refresh Redis credentials before executing their command. Refuse an unknown
# upstream entrypoint instead of silently omitting this hook.
RUN python /patch-faraday-entrypoint.py /entrypoint.sh \
    && rm /patch-faraday-entrypoint.py \
    && chmod 0755 /redis-auth-entrypoint.sh /worker-watchdog.sh \
    && groupadd --system --gid 1000 faraday \
    && useradd --system --uid 1000 --gid faraday --home-dir "$FARADAY_HOME" faraday \
    && mkdir -p "$FARADAY_HOME/.faraday" "$FARADAY_HOME/openapi" \
    && chown -R faraday:faraday "$FARADAY_HOME"

USER faraday
