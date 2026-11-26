#!/usr/bin/env bash
# Starts the Celery worker and stops it gracefully as soon as the main
# process holds too many file descriptors. The container's restart policy
# then starts it fresh - this catches a creeping socket leak before
# "Too many open files" breaks Redis access.
set -u

MAX_FDS="${WORKER_MAX_FDS:-4096}"
INTERVAL="${WORKER_WATCHDOG_INTERVAL:-60}"

faraday-worker "$@" &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null; wait "$pid"; exit $?' TERM INT

leaked=0
while kill -0 "$pid" 2>/dev/null; do
    sleep "$INTERVAL" &
    wait $! 2>/dev/null
    fds=$(find "/proc/$pid/fd" -mindepth 1 -maxdepth 1 2>/dev/null | wc -l)
    if [ "$fds" -gt "$MAX_FDS" ]; then
        echo "worker-watchdog: $fds open FDs (limit $MAX_FDS) - restarting worker" >&2
        leaked=1
        kill -TERM "$pid" 2>/dev/null
        break
    fi
done

wait "$pid"
status=$?
[ "$leaked" -eq 1 ] && exit 1
exit "$status"
