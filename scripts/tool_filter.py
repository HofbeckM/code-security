"""Shared parsing of tool exclusion lists taken from environment variables.

Used by the MCP server (``MCP_EXCLUDED_TOOLS``) and the SARIF export
(``SARIF_EXCLUDED_TOOLS``) so both interpret the value the same way.
"""

import os

# Tools hidden by default: the licence of the Sonar analyzers forbids
# processing their findings by external AI services.
DEFAULT_EXCLUDED_TOOLS = "sonarqube"

_NONE_VALUES = ("", "none", "-")


def parse_tool_list(raw: str) -> set[str]:
    """Parses a comma-separated tool list; ``""``, ``none`` and ``-`` mean empty."""
    value = raw.strip().lower()
    if value in _NONE_VALUES:
        return set()
    return {t.strip() for t in value.split(",") if t.strip()}


def excluded_tools_from_env(
    var: str, default: str = DEFAULT_EXCLUDED_TOOLS
) -> set[str]:
    """Reads the exclusion list from the environment variable ``var``."""
    return parse_tool_list(os.getenv(var, default))
