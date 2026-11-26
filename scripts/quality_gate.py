"""
Quality gate: maximum number of open findings per severity.

Gates are defined under quality_gates in config/repositories.yaml; each
repository selects one via "quality_gate" (default: "default"). The scan
evaluates the current findings (without accepted risks), the MCP server the
active tickets.
"""

from scripts.config_manager import QualityGateConfig


def evaluate(gate: QualityGateConfig, counts: dict[str, int]) -> dict:
    """Result of a gate for severity counts ({"critical": 1, ...})."""
    limits = {
        "critical": gate.critical_max,
        "high": gate.high_max,
        "medium": gate.medium_max,
        "low": gate.low_max,
    }
    active = {sev: int(counts.get(sev, 0)) for sev in limits}
    violations = {
        sev: {"open": active[sev], "max": limit}
        for sev, limit in limits.items()
        if active[sev] > limit
    }
    return {
        "gate": gate.name,
        "passed": not violations,
        "limits": limits,
        "active": active,
        "violations": violations,
    }


def summary(result: dict) -> str:
    """One-line text, e.g. 'Quality gate default FAILED: high 7 > 5'."""
    if result["passed"]:
        return f"Quality gate {result['gate']} passed"
    details = ", ".join(
        f"{sev} {v['open']} > {v['max']}" for sev, v in result["violations"].items()
    )
    return f"Quality gate {result['gate']} FAILED: {details}"
