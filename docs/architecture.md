# Repository architecture

The repository is a flat Python application, managed by `uv`, with container
packaging around the same tested modules. Its entry points remain stable.

| Directory / file | Responsibility |
|---|---|
| `config/` | Central configuration guide, version inventory, update policy, scan configuration |
| `scripts/scan.py` | CLI orchestration: checkout, scanners, parsing, sync and gate |
| `scripts/executors/` | Native and Docker execution; shared command policy |
| `scripts/trackers/` | Tracker clients and ticket lifecycle rules |
| `scripts/mcp_server/` | MCP protocol, authorization, tools and audit log |
| `scripts/arq_worker.py`, `scan_runs.py` | Queue, schedules and run history |
| `utils/` | Small shared utilities |
| `scanners/<tool>/` | Scanner Dockerfile, central scanner rules and wrappers |
| `deployment/<service>/` | Runtime image packaging, proxy and trust setup |
| `agent/` | Isolated Azure Pipelines agent; verified tool downloads and version/checksum ledger |
| `templates/` | Copyable CI integrations for external projects; not automatically executed here |
| `tests/` | Unit and process integration tests; synthetic fixtures, schemas and command-line golden files |
| `tests/e2e/` | Real scanner containers and a disposable DefectDojo lifecycle |
| `.github/` | CI, manual release workflow, ownership and contribution templates |
| `docs/` | Operational and design guides |
| `repos/`, `reports/`, `data/` | Ignored runtime state; never source code or committed secrets |

Scan flow: an entry point loads `ConfigManager`, prepares an isolated source
copy, delegates to an executor and parses only completed scanner reports. The
quality gate and SARIF export use normalized findings. Ticket synchronization
is optional; pull-request mode never creates a tracker write client.

MCP requests are authorized before dispatch. Scan execution is delegated to the
ARQ worker; the MCP container has no Docker socket. The worker's Docker socket
is a documented host-privilege boundary: use a dedicated host or VM.

Changes to shared behavior belong in the Python modules, with Dockerfiles
responsible for packaging only. Put configuration in the locations listed in
[`config/README.md`](../config/README.md). Generate repeated pins rather than
copying versions by hand. Keep fixtures synthetic and security exceptions
explicit. `make check` runs the local checks; CI additionally validates Compose,
builds images and exercises disposable integration environments.
