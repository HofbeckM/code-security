#!/usr/bin/env python3
"""
OWASP ZAP automation script for DAST scans.
"""

import argparse
import json
import os
import sys
import time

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

    scan_id = result.get("scan", "0")

    # Wait for completion
    while True:
        status = zap_request("JSON/spider/view/status/", {"scanId": scan_id})
        progress = int(status.get("status", "100"))
        print(f"Spider Progress: {progress}%")

        if progress >= 100:
            break

        time.sleep(2)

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

    scan_id = result.get("scan", "0")

    # Wait for completion
    while True:
        status = zap_request("JSON/ascan/view/status/", {"scanId": scan_id})
        progress = int(status.get("status", "100"))
        print(f"Active Scan Progress: {progress}%")

        if progress >= 100:
            break

        time.sleep(5)

    return scan_id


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
    return result.get("alerts", [])


def generate_report(target_url: str, output_file: str | None = None) -> dict:
    """
    Generates the scan report.

    Args:
        target_url: Scanned URL
        output_file: Output file

    Returns:
        Report data
    """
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

    # Azure AD authentication (optional)
    token = get_azuread_token()
    if token:
        print("Azure AD token received, configuring Authorization header in ZAP...")
        configure_bearer_auth(token)
    elif any([AUTH_TENANT_ID, AUTH_CLIENT_ID, AUTH_USERNAME, AUTH_PASSWORD]):
        print(
            "WARNING: Azure AD auth partially configured, but token request "
            "failed - scan runs unauthenticated."
        )
    else:
        print("No Azure AD auth configured - scan runs unauthenticated.")

    # Run scans
    if args.type in ["spider", "full"]:
        spider_scan(args.target, args.depth)

    if args.type in ["active", "full"]:
        active_scan(args.target)

    # Generate report
    report = generate_report(args.target, output_file=args.output)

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
