"""CLI entry point for MCP Security Scanner."""

import argparse
import asyncio
import json
import sys
from pathlib import Path

from mcp import StdioServerParameters

from .scanner import scan_config, scan_server, check_config_security, ScanResult
from .report import format_report, format_json


def find_mcp_configs() -> list[Path]:
    """Auto-discover MCP config files in common locations."""
    home = Path.home()
    candidates = [
        home / ".claude" / "mcp.json",
        home / ".cursor" / "mcp.json",
        home / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        Path.cwd() / ".claude" / "mcp.json",
        Path.cwd() / ".mcp.json",
    ]
    return [p for p in candidates if p.exists()]


async def run_scan(args: argparse.Namespace) -> int:
    results: dict[str, ScanResult] = {}

    if args.config:
        # Scan a config file
        config_path = Path(args.config)
        if not config_path.exists():
            print(f"Error: Config file not found: {args.config}", file=sys.stderr)
            return 1
        results = await scan_config(str(config_path))

    elif args.command:
        # Scan a single server command
        parts = args.command
        command = parts[0]
        cmd_args = parts[1:] if len(parts) > 1 else []

        params = StdioServerParameters(command=command, args=cmd_args)
        server_config = {"command": command, "args": cmd_args, "env": {}}
        config_findings = check_config_security(server_config)

        result = await scan_server(params)
        result.findings = config_findings + result.findings
        results[command] = result

    elif args.auto:
        # Auto-discover configs
        configs = find_mcp_configs()
        if not configs:
            print("No MCP config files found in common locations.", file=sys.stderr)
            print("Try: mcp-scan --config path/to/mcp.json", file=sys.stderr)
            return 1

        for config_path in configs:
            print(f"Found: {config_path}", file=sys.stderr)
            try:
                partial = await scan_config(str(config_path))
                results.update(partial)
            except Exception as e:
                print(f"Error scanning {config_path}: {e}", file=sys.stderr)

    elif args.static:
        # Static-only scan (don't connect to servers)
        config_path = Path(args.static)
        if not config_path.exists():
            print(f"Error: Config file not found: {args.static}", file=sys.stderr)
            return 1

        config = json.loads(config_path.read_text())
        servers = config.get("mcpServers", {})

        for name, server_config in servers.items():
            result = ScanResult(server_name=name, server_version=None, protocol_version=None)
            result.findings = check_config_security(server_config)
            results[name] = result

    else:
        # Default: auto-discover
        configs = find_mcp_configs()
        if configs:
            for config_path in configs:
                print(f"Found: {config_path}", file=sys.stderr)
                try:
                    partial = await scan_config(str(config_path))
                    results.update(partial)
                except Exception as e:
                    print(f"Error scanning {config_path}: {e}", file=sys.stderr)
        else:
            print("No MCP config files found. Use --config or --command.", file=sys.stderr)
            return 1

    # Output
    if args.format == "json":
        print(format_json(results))
    else:
        print(format_report(results))

    # Exit code based on findings
    has_critical = any(
        any(f.severity.value == "critical" for f in r.findings)
        for r in results.values()
    )
    has_high = any(
        any(f.severity.value == "high" for f in r.findings)
        for r in results.values()
    )

    if has_critical:
        return 2
    elif has_high:
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="mcp-scan",
        description="MCP Security Scanner — audit MCP servers against OWASP MCP Top 10",
    )

    group = parser.add_mutually_exclusive_group()
    group.add_argument(
        "--config", "-c",
        help="Path to MCP config file (mcp.json or claude_desktop_config.json)",
    )
    group.add_argument(
        "--command",
        nargs="+",
        help="MCP server command to scan (e.g., npx @modelcontextprotocol/server-filesystem /tmp)",
    )
    group.add_argument(
        "--auto", "-a",
        action="store_true",
        help="Auto-discover and scan all MCP configs",
    )
    group.add_argument(
        "--static", "-s",
        help="Static-only scan (don't connect to servers, just check config)",
    )

    parser.add_argument(
        "--format", "-f",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )

    args = parser.parse_args()
    exit_code = asyncio.run(run_scan(args))
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
