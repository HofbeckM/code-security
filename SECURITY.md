# Security policy

## Reporting a vulnerability

Please **do not open a public issue** for security problems. Use GitHub's
private vulnerability reporting instead ("Security" tab -> "Report a
vulnerability") and include:

- the affected version or commit,
- a description of the problem and its impact,
- steps to reproduce or a proof of concept.

You will get an acknowledgement within a few working days. Fixes are released
as soon as possible; the advisory is published together with the fix.

## Supported versions

Only the latest release receives security fixes.

## Scope notes

CodeAnalytics orchestrates third-party tools (see THIRD_PARTY_NOTICES.md).
Vulnerabilities in those tools or in their upstream images should be reported
to the respective projects; issues in how CodeAnalytics builds, configures or
uses them belong here.

Operational hardening guidance (MCP tokens, reverse proxy, Docker socket
access of the worker) is described in the README.
