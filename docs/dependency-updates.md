# Dependency update automation

One control file decides which tool opens pull requests for outdated
dependencies: `config/dependency-updates.yaml`. The tool configurations are
**generated** from it; do not edit them by hand.

| `tool` | Generated | Who updates what |
|---|---|---|
| `both` (default) | `renovate.json` and `.github/dependabot.yml` | Dependabot: uv, `FROM` lines in `deployment/*`, `scanners/*` and `agent/`, GitHub Actions. Renovate: Compose image tags and digests (including `tests/e2e/`), agent binary downloads |
| `renovate` | `renovate.json` | Renovate updates everything |
| `dependabot` | `.github/dependabot.yml` | Dependabot updates what it supports; the generator lists the rest as **not updated automatically** |
| `none` | neither (existing files are removed) | no automation |

```bash
make deps-config                                  # generate
.venv/bin/python -m scripts.dependency_updates --check   # CI: exit 1 when out of sync
```

The `lint-test` job of `.github/workflows/ci.yml` runs `--check`, so a hand
edit of a generated file or a change of the control file without regeneration
fails the build. A repository that does not want the check removes that one step.

## No duplicate pull requests

Every area in the control file has exactly one owner. With `both`, Renovate
enables only the managers of its own areas and disables the shared `dockerfile`
manager for the paths Dependabot owns (`deployment/*`, `scanners/*`, `agent/`). Third-party
images referenced directly in the Compose files and the binary downloads in `agent/Dockerfile`
are covered by Renovate alone; with `dependabot` they are reported as
not updated automatically.

## Tool downloads of the agent image and their checksums

`agent/Dockerfile` pins every downloaded binary with `ARG <NAME>_VERSION` and a
checksum (`<NAME>_SHA256` or `_SHA512`). One Renovate regex manager exists per
`*_VERSION` argument (the JDK also rewrites `JDK_RELEASE`, which repeats the
version in another notation). The generator fails when a version argument has
no manager, when a manager names an argument that does not exist, or when a
checksum argument belongs to no version.

Renovate raises the **version only**. The checksum is deliberately left alone:
the pull request carries the label `checksum-update-required` and a note, never
merges automatically, and the image build fails on the mismatch
(`agent/fetch-verified.sh`) until a person has copied the new checksum from the
vendor's release page. A new version is therefore never built with an old
checksum.

## Running Renovate

Renovate is never run by a workflow in this repository (no Actions minutes).

- **GitHub:** install the free Mend Renovate app on the repository. It reads
  `renovate.json`; nothing else is needed. The app is free for public and
  private repositories ("Renovate Community Cloud", price $0 in the
  [GitHub Marketplace listing](https://github.com/marketplace/renovate)).
- **Azure DevOps:** use `templates/azure/renovate.yml` on the self-hosted **main** pool
  (`platform=azure`; never the pull request pool, see [pipelines.md](pipelines.md)). It needs a variable group `renovate-secrets` with the secret
  variables `RENOVATE_TOKEN` (service-account token) and, optionally,
  `GITHUB_COM_TOKEN` (a token without scopes; without it Renovate skips tool
  versions that are looked up on github.com). The template writes the tokens to
  files with mode 0600 and removes them afterwards. No token is stored in the
  repository.

Dependabot is configured by `.github/dependabot.yml` and needs no extra setup on
GitHub. GitHub security alerts for dependencies are a repository setting and
work independently of `tool`.

## Pins in code and templates

References that no built-in manager reads are listed in the control file and updated by
Renovate only (Dependabot cannot see them, `tool: dependabot` reports them as not updated):

- `embedded-image-pins`: image name, tag and digest in Python and shell code (the end-to-end
  test images, the runtime scanner image, the smoke test). Each pin has a regex with the
  groups `depName`, `currentValue` and `currentDigest`; a test fails when a new digest pin
  appears in code without an entry.
- `template-actions`: the actions of the workflow template `templates/github/`, which
  projects copy. With `both`, Renovate leaves `.github/workflows` to Dependabot.

`agent/versions.lock` records each verified agent tool version with its checksum. A pull
request that only raises a `*_VERSION` fails the lint job until a person adds the vendor
checksum (`python -m scripts.dependency_updates --update-lock`), so a stale checksum is
caught without building the large image in CI.

## Cost

- Dependabot update jobs run on GitHub-hosted runners that GitHub does not bill:
  the page "About billing for GitHub Actions" lists "For Dependabot" under
  "The use of standard GitHub-hosted runners is free"
  (<https://docs.github.com/en/billing/managing-billing-for-your-products/managing-billing-for-github-actions/about-billing-for-github-actions>).
- Every update pull request (Dependabot or Renovate) starts `ci.yml`; in a private
  repository that uses Actions minutes.
- The Mend Renovate app is free (see the Marketplace listing above).
- The Azure template runs on your own pool and costs agent time only.

## Verifying the configuration

```bash
.venv/bin/python -m pytest tests/test_dependency_updates.py
# Renovate's own validator (pin the image by digest):
docker run --rm -v "$PWD:/repo:ro" -w /repo --entrypoint renovate-config-validator \
  ghcr.io/renovatebot/renovate@sha256:<digest> --strict
# Dry run without a token (extraction and registry lookups, no pull requests):
docker run --rm -v "$PWD:/repo:ro" -w /repo --entrypoint renovate \
  ghcr.io/renovatebot/renovate@sha256:<digest> --platform=local --dry-run=lookup
```

Without a GitHub token a dry run extracts the GitHub-sourced tool versions but
skips their lookup (`github-token-required`).

## Central pin inventory

`config/versions.yaml` is the reviewed inventory of concrete image pins, tool
checksums, action commits and local toolchain versions. See
[config/README.md](../config/README.md) for rendering and importing a reviewed
Dependabot Dockerfile change. Dockerfiles keep explicit tag-and-digest FROM
lines; the agent base is now covered by Dependabot too. A stale central
inventory deliberately fails CI until the maintainer imports the reviewed pin.
