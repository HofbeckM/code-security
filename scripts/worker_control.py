"""
Control channel between the MCP server and the ARQ worker (via Redis).

The MCP server deliberately runs without the Docker socket and without root.
The worker also has no Docker socket; it requests scoped status from the broker:
  - STATUS_KEY:  the worker publishes the container state every minute
  - RESTART_KEY: MCP requests a worker restart (e.g. new cron schedules)
  - job "delete_repository_data": delete clone/report directories
"""

import re

STATUS_KEY = "codeanalytics:worker:status"
RESTART_KEY = "codeanalytics:worker:restart"
STATUS_TTL_SECONDS = 300

# Optional containers (Compose profiles) show up as "not found" when disabled.
MONITORED_CONTAINERS = (
    "docker_broker",
    "arq_worker",
    "valkey",
    "trivy_scanner",
    "osv_scanner",
    "gitleaks_scanner",
    "dependency_check_scanner",
    "zap_scanner",
    "sonarqube",
    "faraday_server",
    "faraday_worker",
    "faraday_beat",
    "mcp_server",
)

# Same as mcp_server.common.NAME_RE - directory name under repos/ or reports/.
REPO_DIR_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
