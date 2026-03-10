"""Report formatting for MCP Security Scanner."""

from .scanner import Finding, ScanResult, Severity


SEVERITY_ICONS = {
    Severity.CRITICAL: "!!",
    Severity.HIGH: "!",
    Severity.MEDIUM: "*",
    Severity.LOW: "-",
    Severity.INFO: ".",
}

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}


def format_report(results: dict[str, ScanResult]) -> str:
    """Format scan results as a human-readable report."""
    lines = []
    lines.append("=" * 60)
    lines.append("  MCP Security Scan Report")
    lines.append("  OWASP MCP Top 10 Audit")
    lines.append("=" * 60)
    lines.append("")

    total_findings = 0
    severity_counts = {s: 0 for s in Severity}

    for server_name, result in results.items():
        lines.append(f"Server: {server_name}")
        lines.append(f"  Name:     {result.server_name}")
        if result.server_version:
            lines.append(f"  Version:  {result.server_version}")
        if result.protocol_version:
            lines.append(f"  Protocol: {result.protocol_version}")
        lines.append(f"  Tools:    {len(result.tools)}")

        if result.error:
            lines.append(f"  ERROR:    {result.error}")
            lines.append("")
            continue

        if result.tools:
            lines.append(f"  Tool list:")
            for tool in result.tools:
                desc = tool.get("description", "")[:60]
                lines.append(f"    - {tool['name']}: {desc}")

        lines.append("")

        if not result.findings:
            lines.append("  No findings.")
        else:
            sorted_findings = sorted(result.findings, key=lambda f: SEVERITY_ORDER[f.severity])
            lines.append(f"  Findings ({len(sorted_findings)}):")
            lines.append("")

            for finding in sorted_findings:
                icon = SEVERITY_ICONS[finding.severity]
                sev = finding.severity.value.upper()
                lines.append(f"  [{sev}] {finding.title}")
                lines.append(f"    Category: {finding.category.value}")
                if finding.tool_name:
                    lines.append(f"    Tool:     {finding.tool_name}")
                lines.append(f"    Detail:   {finding.detail}")
                if finding.remediation:
                    lines.append(f"    Fix:      {finding.remediation}")
                lines.append("")

                severity_counts[finding.severity] += 1
                total_findings += 1

        lines.append("-" * 60)
        lines.append("")

    # Summary
    lines.append("SUMMARY")
    lines.append(f"  Servers scanned: {len(results)}")
    lines.append(f"  Total findings:  {total_findings}")
    for sev in Severity:
        count = severity_counts[sev]
        if count > 0:
            lines.append(f"    {sev.value.upper():>8}: {count}")
    lines.append("")

    if severity_counts[Severity.CRITICAL] > 0:
        lines.append("  RESULT: CRITICAL issues found. Immediate action required.")
    elif severity_counts[Severity.HIGH] > 0:
        lines.append("  RESULT: HIGH severity issues found. Review and remediate.")
    elif severity_counts[Severity.MEDIUM] > 0:
        lines.append("  RESULT: MEDIUM issues found. Consider remediation.")
    elif total_findings > 0:
        lines.append("  RESULT: Low-severity issues only. Good security posture.")
    else:
        lines.append("  RESULT: No issues found. Clean scan.")

    lines.append("")

    return "\n".join(lines)


def format_json(results: dict[str, ScanResult]) -> str:
    """Format scan results as JSON."""
    import json

    output = {}
    for server_name, result in results.items():
        output[server_name] = {
            "server": {
                "name": result.server_name,
                "version": result.server_version,
                "protocol": result.protocol_version,
            },
            "tools": len(result.tools),
            "error": result.error,
            "findings": [
                {
                    "severity": f.severity.value,
                    "category": f.category.value,
                    "title": f.title,
                    "detail": f.detail,
                    "tool": f.tool_name,
                    "remediation": f.remediation,
                }
                for f in sorted(result.findings, key=lambda f: SEVERITY_ORDER[f.severity])
            ],
        }

    return json.dumps(output, indent=2)
