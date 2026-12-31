# Third-party components and licenses

CodeAnalytics itself is licensed under the [Apache License 2.0](LICENSE).

This repository ships **no third-party code, binaries or images**. The tools
below are pulled from their official registries at build/run time and are only
orchestrated by CodeAnalytics - through their CLIs (`docker exec`), REST APIs
or files. Each component keeps its own license. If you **redistribute built
images** (e.g. push them to a public registry), the obligations of the
respective license apply to those images.

## Container images

| Component | Image (base) | License | Notes |
|---|---|---|---|
| Faraday (community) | `faradaysec/faraday` | GPL-3.0 | Used via its REST API only. `deployment/faraday/Dockerfile` patches Faraday at build time; a distributed image built from it is a modified GPL-3.0 work - the patches are documented in that Dockerfile. The release workflow publishes it only on explicit request. |
| SonarQube Community Build | `sonarqube:*-community` | LGPL-3.0 (core) + **Sonar Source-Available License v1 (SSALv1)** for the bundled analyzers | See [SonarQube and AI](#sonarqube-analyzers-and-ai-clients) below. |
| SonarScanner CLI | `sonarsource/sonar-scanner-cli` | LGPL-3.0 | |
| Trivy | `aquasec/trivy` | Apache-2.0 | Vulnerability data from the Trivy DB (various upstream sources/licenses). |
| OSV-Scanner | built from source (`golang` + `alpine`) | Apache-2.0 | Data from osv.dev. |
| OWASP Dependency-Check | `owasp/dependency-check` | Apache-2.0 | Uses the NVD API - see NOTICE. |
| Gitleaks | `zricethezav/gitleaks` | MIT | |
| ZAP | `zaproxy/zap-stable` | Apache-2.0 | |
| Valkey | `valkey/valkey` | BSD-3-Clause | |
| PostgreSQL | `postgres` | PostgreSQL License | |
| nginx | `nginx:alpine` | BSD-2-Clause | |
| Docker Registry (Distribution) | `registry:2` | Apache-2.0 | |
| Docker CLI | `docker:*-cli` | Apache-2.0 | Binary copied into the pipeline image. |
| Python | `python:3.12-slim` | PSF-2.0 | |
| Azure Pipelines agent | `vsts-agent` release archive (CI agent image) | MIT | Downloaded at image build time, verified by SHA-256. |
| .NET SDK | `dotnet-sdk` release archive (CI agent image) | MIT | Verified by SHA-512. |
| Eclipse Temurin JDK | OpenJDK archive (CI agent image) | GPL-2.0 with Classpath Exception | Verified by SHA-256. A redistributed agent image includes it. |
| Node.js | `node` release archive (CI agent image) | MIT | Verified by SHA-256; bundles further components under their own licenses. |
| depcheck / minimatch | locked pipeline Node runtime | MIT / ISC | Runtime package licenses are retained in node_modules. The project-owned CLI adapter preserves depcheck's callable minimatch interface. |
| sonar-scanner (CLI) | release archive (CI agent image) | LGPL-3.0 | |
| SonarScanner for .NET (`dotnet-sonarscanner`) | release archive (CI agent image) | LGPL-3.0 | |
| Base OS packages | Alpine / Debian / Ubuntu / Amazon Linux | various (incl. GPL) | Part of the upstream base images. |

The CI agent image (`agent/Dockerfile`) additionally downloads the release archives of Trivy,
Gitleaks, OSV-Scanner and Dependency-Check listed above (license as listed) and the
components named after the Python row; the Python packages come from `agent/requirements.lock`.

## External services

CodeAnalytics can talk to these services through their public APIs; they are
not part of this repository or its images:

| Service | Usage | Terms |
|---|---|---|
| DefectDojo | ticket tracker (REST API v2) | BSD-3-Clause (open source edition) |
| GitHub | cloning, GitHub Issues tracker (REST API) | GitHub Terms of Service |
| GitLab, Azure DevOps, other Git servers | cloning | terms of the respective provider |
| NVD, osv.dev, Trivy DB | vulnerability data used by the scanners | see NOTICE and the scanners' documentation |

## Python dependencies

Declared in `pyproject.toml`, pinned in `uv.lock`, installed at build time.
All are under permissive licenses (MIT, BSD-2/3-Clause, Apache-2.0, PSF-2.0,
MIT-0); `certifi` and `pathspec` are under MPL-2.0 (file-level copyleft, used
unmodified). Main direct dependencies:

| Package | License |
|---|---|
| requests | Apache-2.0 |
| PyYAML | MIT |
| rich | MIT |
| python-dotenv | BSD-3-Clause |
| croniter | MIT |
| arq | MIT |
| mcp (Model Context Protocol SDK) | MIT |
| pip-check-reqs | MIT |
| vulture | MIT |

Development-only dependencies (dependency group `dev`, used for tests and linting;
never installed in an image or shipped):

| Package | License | Notes |
|---|---|---|
| jsonschema (with attrs, referencing, rpds-py, jsonschema-specifications) | MIT | Validates generated SARIF and Dependabot files against the schemas in `tests/schemas/`. Licenses read from the installed package metadata. |
| pylint | GPL-2.0-or-later | Linter, run as a separate tool; not linked into or distributed with CodeAnalytics. |
| astroid (dependency of pylint) | LGPL-2.1-or-later | Same as pylint. |

The licenses above were read from the installed package metadata. Besides
`certifi` and `pathspec` (MPL-2.0) no runtime package in `agent/requirements.lock`
or `uv.lock` carries a copyleft or unclear license.

## SonarQube analyzers and AI clients

Since 29 November 2024 the language analyzers bundled with SonarQube Community
Build are licensed under the **Sonar Source-Available License v1**. It permits
use only for a "Non-competitive Purpose", which explicitly excludes *"employing,
using, or engaging artificial intelligence technology that is not part of the
Program to ingest, interpret, analyze, train on, or interact with the data
provided by the Program"* (SSALv1, section 1).

The MCP server of CodeAnalytics gives AI clients access to imported findings.
Therefore SonarQube findings are **hidden from AI clients by default**
(`MCP_EXCLUDED_TOOLS=sonarqube`: no tickets, reports, counts or comments of
SonarQube findings are returned). Only change this if your SonarQube edition
and license permit it. CodeAnalytics' own code is not affected by this
license; it only concerns the use of SonarQube's analysis results.

License texts: <https://www.sonarsource.com/license/> and
<https://www.sonarsource.com/license/ssal/>.

## Test assets

| Component | Use | License | Notes |
|---|---|---|---|
| SARIF 2.1.0 JSON schema (`tests/schemas/sarif-schema-2.1.0.json`) | Validates generated SARIF files in tests | OASIS IPR policy (copyright OASIS Open) | Unmodified copy of the Errata 01 schema from docs.oasis-open.org; not shipped in images or packages. See `tests/schemas/README.md`. |
| Dependabot configuration schema (`tests/schemas/dependabot-2.0.json`) | Validates the generated `.github/dependabot.yml` in tests | Apache-2.0 (SchemaStore) | Unmodified copy from <https://www.schemastore.org/dependabot-2.0.json>; test fixture only, not shipped in images or packages. See `tests/schemas/README.md`. |
| Renovate (`renovate-config-validator`) | Validates the generated `renovate.json`; run manually from its official image, pinned by digest | AGPL-3.0 | Test and maintenance tool only; not part of any image or package of this project. |
| actionlint | Lints the pipeline templates (`tests/e2e/test_templates_lint.py`), run from its official image | MIT | Test tool only; not shipped. |

## Optional Apache Airflow runtime

Apache Airflow and the FAB, standard and PostgreSQL providers are Apache-2.0
projects. The opt-in Airflow image and independently hash-locked environment
retain their upstream licenses and notices, including transitive dependencies.
See `deployment/airflow/requirements.in` and `requirements.txt`; the scanner
environment and the normal ARQ installation remain separate.
