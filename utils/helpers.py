"""
Shared Python helper functions for the DevSecOps scanners and pipeline.
"""

import json
import logging
import os
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import requests

# Timeout for outgoing HTTP requests (seconds)
HTTP_TIMEOUT = 15

# SonarQube in the devsecops-net Docker network: container-to-container traffic
# without TLS, externally reachable only via the reverse proxy over HTTPS.
DEFAULT_SONAR_HOST_URL = "http://sonarqube:9000"  # NOSONAR - internal Docker network


def local_now() -> datetime:
    """Current local time as a timezone-aware datetime."""
    return datetime.now(UTC).astimezone()


def osv_severity(vuln: dict) -> str:
    """
    Determines the severity of an OSV vulnerability.

    OSV provides the rating in `database_specific.severity` using the
    GitHub Advisory notation (CRITICAL/HIGH/MODERATE/LOW); MODERATE
    corresponds to MEDIUM. If the field is missing, medium is assumed.
    """
    raw = (vuln.get("database_specific") or {}).get("severity") or "MEDIUM"
    severity = str(raw).upper()
    if severity == "CRITICAL":
        return "critical"
    if severity == "HIGH":
        return "high"
    if severity == "LOW":
        return "low"
    return "medium"


def setup_logging(
    name: str, level: int = logging.INFO, log_file: str | None = None
) -> logging.Logger:
    """
    Configures a logger with a consistent format.

    Args:
        name: Name of the logger
        level: Logging level (default: INFO)
        log_file: Optional - path to the log file

    Returns:
        Configured logger
    """
    logger = logging.getLogger(name)
    logger.setLevel(level)

    # Format for all handlers
    formatter = logging.Formatter(
        "%(asctime)s - %(name)s - %(levelname)s - %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # Console Handler
    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setLevel(level)
    console_handler.setFormatter(formatter)
    logger.addHandler(console_handler)

    # File Handler (optional)
    if log_file:
        file_handler = logging.FileHandler(log_file)
        file_handler.setLevel(level)
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)

    return logger


def send_notification(
    message: str,
    webhook_url: str | None = None,
    notification_type: str = "teams",
) -> bool:
    """
    Sends a notification to Teams or Slack.

    Args:
        message: Message text
        webhook_url: Webhook URL (from ENV if not given)
        notification_type: "teams" or "slack"

    Returns:
        True on success, False on error
    """
    logger = logging.getLogger(__name__)

    if webhook_url is None:
        if notification_type == "teams":
            webhook_url = os.getenv("TEAMS_WEBHOOK_URL")
        else:
            webhook_url = os.getenv("SLACK_WEBHOOK_URL")

    if not webhook_url or "placeholder" in webhook_url:
        logger.warning("No valid %s webhook configured", notification_type)
        return False

    try:
        if notification_type == "teams":
            payload = {
                "@type": "MessageCard",
                "@context": "http://schema.org/extensions",
                "themeColor": "0076D7",
                "summary": "DevSecOps Pipeline Notification",
                "sections": [
                    {
                        "activityTitle": "DevSecOps Pipeline",
                        "facts": [
                            {"name": "Status", "value": message},
                            {
                                "name": "Timestamp",
                                "value": local_now().isoformat(),
                            },
                        ],
                        "markdown": True,
                    }
                ],
            }
        else:  # Slack
            payload = {
                "text": f"*DevSecOps Pipeline*\n{message}",
                "mrkdwn": True,
            }

        response = requests.post(
            webhook_url,
            json=payload,
            headers={"Content-Type": "application/json"},
            timeout=HTTP_TIMEOUT,
        )
        response.raise_for_status()
        logger.info("Notification sent: %s", notification_type)
        return True

    except requests.RequestException:
        logger.exception("Error sending notification")
        return False


def save_report(
    data: dict[str, Any],
    output_path: str,
    scanner_name: str,
) -> str:
    """
    Saves a scan report in the standardized format.

    Args:
        data: Report data
        output_path: Output directory
        scanner_name: Name of the scanner

    Returns:
        Path to the saved file
    """
    output_dir = Path(output_path)
    output_dir.mkdir(parents=True, exist_ok=True)

    timestamp = local_now().strftime("%Y%m%d_%H%M%S")
    filename = f"{scanner_name}_{timestamp}.json"
    filepath = output_dir / filename

    report = {
        "scanner": scanner_name,
        "timestamp": local_now().isoformat(),
        "data": data,
    }

    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    return str(filepath)
