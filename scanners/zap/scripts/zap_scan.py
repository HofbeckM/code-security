#!/usr/bin/env python3
"""
OWASP ZAP automation script for DAST scans.
"""

import argparse
import fcntl
import json
import os
import sys
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

import requests

# ZAP API configuration
ZAP_HOST = os.getenv("ZAP_HOST", "127.0.0.1")
ZAP_PORT = os.getenv("ZAP_PORT", "8090")
# The ZAP daemon only runs in the internal Docker network, hence http by default.
# Switch to https when connecting over an untrusted network.
ZAP_SCHEME = os.getenv("ZAP_SCHEME", "http")
ZAP_API_KEY = os.getenv("ZAP_API_KEY", "zap-api-key-placeholder")

# Azure AD (Entra ID) authentication - optional. Used to obtain an access token
# via the Resource Owner Password Credentials (ROPC) grant before the scan and
# inject it as an "Authorization: Bearer <token>" header into EVERY request
# sent by ZAP (via the ZAP Replacer). Only active if at least
# tenant/client/username/password are set - otherwise the scan runs
# unauthenticated.
AUTH_TENANT_ID = os.getenv("ZAP_AUTH_TENANT_ID")
AUTH_CLIENT_ID = os.getenv("ZAP_AUTH_CLIENT_ID")
AUTH_SCOPE = os.getenv("ZAP_AUTH_SCOPE", "openid profile offline_access")
AUTH_USERNAME = os.getenv("ZAP_AUTH_USERNAME")
AUTH_PASSWORD = os.getenv("ZAP_AUTH_PASSWORD")


def zap_request(endpoint: str, params: dict | None = None) -> dict:
    """
    Performs a ZAP API request.

    Args:
        endpoint: API endpoint
        params: Query parameters

    Returns:
        API response as dict
    """
    if params is None:
        params = {}

    url = f"{ZAP_SCHEME}://{ZAP_HOST}:{ZAP_PORT}/{endpoint}"

    try:
        response = requests.get(
            url, params=params, headers={"X-ZAP-API-Key": ZAP_API_KEY}, timeout=30
        )
        response.raise_for_status()
        return response.json()
    except requests.RequestException:
        # Exception messages may contain a request URL or reflected credentials.
        print("ZAP API request failed")
        return {"error": "ZAP API request failed"}


def wait_for_zap() -> bool:
    """Waits until ZAP is ready."""
    max_retries = 30

    for i in range(max_retries):
        try:
            result = zap_request("JSON/core/view/version/")
            if "version" in result:
                print(f"ZAP Version: {result['version']}")
                return True
        # ZAP is not reachable yet while starting - retry
        # pylint: disable-next=broad-exception-caught
        except Exception as e:
            print(f"ZAP not ready yet: {e}")

        print(f"Waiting for ZAP... ({i + 1}/{max_retries})")
        time.sleep(2)

    return False


def get_azuread_token() -> str | None:
    """
    Obtains an access token via the Azure AD Resource Owner Password Credentials
    (ROPC) grant. Requires the app registration to allow "Public client flows"
    and no Conditional Access rule (e.g. legacy auth block) to block the
    grant.

    Returns:
        Access token, or None if auth is not configured or failed.
    """
    if not all([AUTH_TENANT_ID, AUTH_CLIENT_ID, AUTH_USERNAME, AUTH_PASSWORD]):
        return None

    token_url = f"https://login.microsoftonline.com/{AUTH_TENANT_ID}/oauth2/v2.0/token"
    data = {
        "grant_type": "password",
        "client_id": AUTH_CLIENT_ID,
        "scope": AUTH_SCOPE,
        "username": AUTH_USERNAME,
        "password": AUTH_PASSWORD,
    }

    try:
        response = requests.post(token_url, data=data, timeout=30)
        response.raise_for_status()
        token = response.json().get("access_token")
        if not token:
            print("WARNING: Azure AD response contained no access_token")
        return token
    except requests.RequestException as e:
        # Intentionally do not log response details/credentials.
        print(f"WARNING: Azure AD token request failed ({e.__class__.__name__})")
        return None


def configure_bearer_auth(token: str) -> None:
    """Configures ZAP so that every outgoing request gets the bearer token
    as Authorization header (via a ZAP Replacer rule)."""
    zap_request(
        "JSON/replacer/action/addRule/",
        {
            "description": "azuread-bearer-token",
            "enabled": "true",
            "matchType": "REQ_HEADER",
            "matchRegex": "false",
            "matchString": "Authorization",
            "replacement": f"Bearer {token}",
        },
    )


def spider_scan(target_url: str, max_depth: int = 5) -> str:
    """
    Starts a spider scan.

    Args:
        target_url: Target URL
        max_depth: Maximum depth

    Returns:
        Scan ID
    """
    print(f"Starting spider for: {target_url}")

    result = zap_request(
        "JSON/spider/action/scan/", {"url": target_url, "maxChildren": max_depth}
    )

    scan_id = _scan_id(result)

    # Wait for completion
    deadline = time.monotonic() + 1800
    while time.monotonic() < deadline:
        status = zap_request("JSON/spider/view/status/", {"scanId": scan_id})
        progress = _scan_number(status, "status")
        print(f"Spider Progress: {progress}%")

        if progress >= 100:
            break

        time.sleep(2)
    else:
        raise RuntimeError("ZAP spider timed out")

    return scan_id


def active_scan(target_url: str) -> str:
    """
    Starts an active security scan.

    Args:
        target_url: Target URL

    Returns:
        Scan ID
    """
    print(f"Starting active scan for: {target_url}")

    result = zap_request(
        "JSON/ascan/action/scan/", {"url": target_url, "recurse": "true"}
    )

    scan_id = _scan_id(result)

    # Wait for completion
    deadline = time.monotonic() + 1800
    while time.monotonic() < deadline:
        status = zap_request("JSON/ascan/view/status/", {"scanId": scan_id})
        progress = _scan_number(status, "status")
        print(f"Active Scan Progress: {progress}%")

        if progress >= 100:
            break

        time.sleep(5)
    else:
        raise RuntimeError("ZAP active scan timed out")

    return scan_id


def _scan_id(result: dict) -> str:
    value = str(result.get("scan", ""))
    if not value.isdecimal():
        raise RuntimeError("ZAP did not start the requested scan")
    return value


def _scan_number(result: dict, key: str) -> int:
    value = str(result.get(key, ""))
    if not value.isdecimal():
        raise RuntimeError("ZAP returned an invalid scan status")
    return int(value)


def wait_for_passive_scan(timeout: int = 300) -> None:
    """Spider completion does not mean passive alert processing is finished."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        result = zap_request("JSON/pscan/view/recordsToScan/")
        if _scan_number(result, "recordsToScan") == 0:
            return
        time.sleep(2)
    raise RuntimeError("ZAP passive scan timed out; no complete report is available")


@contextmanager
def scan_session():
    """Serialize use of the automation daemon and retain separate scan sessions."""
    home = Path.home()
    descriptor = os.open(
        home / ".codeanalytics-scan.lock", os.O_CREAT | os.O_RDWR, 0o600
    )
    with os.fdopen(descriptor, "a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        try:
            name = str(home / f"codeanalytics-{uuid.uuid4().hex}.session")
            result = zap_request(
                "JSON/core/action/newSession/", {"name": name, "overwrite": "false"}
            )
            if result.get("Result") != "OK":
                raise RuntimeError("ZAP could not create an isolated scan session")
            yield
        finally:
            fcntl.flock(lock, fcntl.LOCK_UN)


def get_alerts(base_url: str | None = None) -> list:
    """
    Fetches all alerts.

    Args:
        base_url: Optional - filter by URL

    Returns:
        List of alerts
    """
    params = {}
    if base_url:
        params["baseurl"] = base_url

    result = zap_request("JSON/alert/view/alerts/", params)
    if not isinstance(result.get("alerts"), list):
        raise TypeError("ZAP alerts could not be retrieved")
    return result["alerts"]


def generate_report(target_url: str, output_file: str | None = None) -> dict:
    """
    Generates the scan report.

    Args:
        target_url: Scanned URL
        output_file: Output file

    Returns:
        Report data
    """
    wait_for_passive_scan()
    alerts = get_alerts(target_url)

    # Categorize by risk
    summary = {"high": 0, "medium": 0, "low": 0, "informational": 0}

    for alert in alerts:
        risk = alert.get("risk", "Informational").lower()
        if risk in summary:
            summary[risk] += 1

    report = {
        "target": target_url,
        "alerts": alerts,
        "summary": summary,
        "total": len(alerts),
    }

    if output_file:
        with open(output_file, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"Report saved: {output_file}")

    return report


def _run_scan(args):
    """Run one target while owning the daemon's session lock."""
    # Azure AD authentication (optional)
    token = get_azuread_token()
    if token:
        print("Azure AD token received, configuring Authorization header in ZAP...")
        configure_bearer_auth(token)
    elif any([AUTH_TENANT_ID, AUTH_CLIENT_ID, AUTH_USERNAME, AUTH_PASSWORD]):
        raise RuntimeError(
            "Azure AD authentication failed; refusing an unauthenticated scan"
        )
    else:
        print("No Azure AD auth configured - scan runs unauthenticated.")

    if args.type in ["spider", "full"]:
        spider_scan(args.target, args.depth)
    if args.type in ["active", "full"]:
        active_scan(args.target)
    return generate_report(args.target, output_file=args.output)


def main():
    parser = argparse.ArgumentParser(description="OWASP ZAP Automation Script")
    parser.add_argument("target", help="Target URL to scan")
    parser.add_argument(
        "--type",
        "-t",
        choices=["spider", "active", "full"],
        default="full",
        help="Scan type (default: full)",
    )
    parser.add_argument(
        "--output",
        "-o",
        default="/zap/reports/zap_scan_latest.json",
        help="Output file",
    )
    parser.add_argument("--depth", "-d", type=int, default=5, help="Spider depth")

    args = parser.parse_args()

    # Wait for ZAP
    if not wait_for_zap():
        print("ERROR: ZAP not reachable")
        sys.exit(1)

    with scan_session():
        report = _run_scan(args)

    print("\n=== Scan results ===")
    print(f"Target: {args.target}")
    print(f"Alerts found: {report['total']}")
    print(f"  High: {report['summary']['high']}")
    print(f"  Medium: {report['summary']['medium']}")
    print(f"  Low: {report['summary']['low']}")
    print(f"  Informational: {report['summary']['informational']}")

    # Exit code based on high-risk findings
    if report["summary"]["high"] > 0:
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
