# Trivy: credentials for private registries

In addition to the repo filesystem, the pipeline scans all container images a
repository references (`FROM` in Dockerfiles, `image:` in Compose files and
Kubernetes manifests, see `scripts/image_refs.py`). Public images
(Docker Hub etc.) work without login. For private registries Trivy needs
credentials:

| Registry | Purpose |
|---|---|
| `dhi.io` | Docker Hardened Images (Docker Hub account with DHI access) |
| `registry.example.com` | your own images (e.g. `my-app-backend`) |

Without credentials these images are skipped. The Trivy report lists the
reason under `CodeAnalyticsImages`, the run log shows it as a warning. Existing
tickets of an image stay open because the last known state is carried over.

## Setup

Preferably use a read-only account or a token with pull permissions only:

```sh
# in the project folder on the server
docker run --rm -it -v "$PWD/deployment/trivy/docker:/root/.docker" \
  docker:cli docker login dhi.io
docker run --rm -it -v "$PWD/deployment/trivy/docker:/root/.docker" \
  docker:cli docker login registry.example.com
chmod 600 deployment/trivy/docker/config.json
```

This creates `deployment/trivy/docker/config.json`. The file is gitignored and
mounted read-only to `/root/.docker` in the `trivy_scanner` container.
Trivy re-reads it on every scan, no restart is needed. After the initial
setup the container must be recreated once so that the mount exists:

```sh
docker compose --env-file .env.prod -f docker-compose.yml -f docker-compose.prod.yml up -d --force-recreate trivy
```

## Settings (worker environment variables)

| Variable | Default | Meaning |
|---|---|---|
| `TRIVY_IMAGE_SCAN` | `true` | enable/disable image scanning |
| `TRIVY_IMAGE_MAX` | `40` | maximum number of images per repo |
| `TRIVY_IMAGE_TIMEOUT` | `900` | timeout per image in seconds |
