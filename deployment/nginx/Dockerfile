# =============================================================================
# Reports server (nginx) - upstream image with upgraded brotli-libs
# =============================================================================
# CVE-2026-111497 (Brotli decoder): even the current nginx:alpine still ships
# brotli-libs 1.2.0-r1, the fix is available in Alpine as 1.2.1-r0. Pulling
# the latest tag is therefore not enough; only this one package is upgraded.
# http:// instead of https:// in the repo entry because of TLS interception in
# the corporate network; apk ensures package integrity via the signatures in
# /etc/apk/keys (for details see scanners/dependency-check/Dockerfile).
# Can be dropped once nginx:alpine ships brotli-libs >= 1.2.1-r0.
#
# The server only serves the reports mounted read-only and therefore runs
# entirely as user nginx instead of with a root master: PID file in /tmp, the
# temp directories belong to nginx. Port 80 remains usable because Docker
# sets net.ipv4.ip_unprivileged_port_start to 0 in the container.
FROM nginx:1.31.10-alpine@sha256:7fc0fb4af7bf006aeb31aea88069976060f8f0a0a86b667126742cc17f4e31ae

RUN sed -i 's|https://|http://|g' /etc/apk/repositories \
    && apk upgrade --no-cache brotli-libs \
    && sed -i 's|http://|https://|g' /etc/apk/repositories \
    && sed -i -e '/^user /d' -e 's|^pid .*|pid /tmp/nginx.pid;|' /etc/nginx/nginx.conf \
    && chown -R nginx:nginx /var/cache/nginx

USER nginx
