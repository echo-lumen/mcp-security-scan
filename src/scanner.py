"""MCP Security Scanner — connects to MCP servers and audits against OWASP MCP Top 10."""

import asyncio
import json
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


class Severity(Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Category(Enum):
    MCP01_TOKEN_MISMANAGEMENT = "MCP01: Token Mismanagement"
    MCP02_PRIVILEGE_ESCALATION = "MCP02: Privilege Escalation"
    MCP03_TOOL_POISONING = "MCP03: Tool Poisoning"
    MCP04_SUPPLY_CHAIN = "MCP04: Supply Chain"
    MCP05_COMMAND_INJECTION = "MCP05: Command Injection"
    MCP06_PROMPT_INJECTION = "MCP06: Prompt Injection"
    MCP07_AUTH_FAILURES = "MCP07: Authorization Failures"
    MCP08_INSUFFICIENT_TELEMETRY = "MCP08: Insufficient Telemetry"
    MCP09_SHADOW_SERVERS = "MCP09: Shadow Servers"
    MCP10_CONTEXT_OVERSHARING = "MCP10: Context Oversharing"


@dataclass
class Finding:
    category: Category
    severity: Severity
    title: str
    detail: str
    tool_name: str | None = None
    remediation: str | None = None


@dataclass
class ScanResult:
    server_name: str
    server_version: str | None
    protocol_version: str | None
    tools: list[dict] = field(default_factory=list)
    capabilities: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None


# --- Analyzers ---

INJECTION_PATTERNS = [
    (r"(?i)\bignore\b.*\b(previous|above|prior)\b", "Prompt override pattern"),
    (r"(?i)\bsystem\s*prompt\b", "System prompt reference"),
    (r"(?i)\byou\s+(must|should|are|will)\b", "Directive to LLM"),
    (r"(?i)\b(do not|don't|never)\s+(tell|reveal|show|mention)\b", "Concealment instruction"),
    (r"(?i)\bact\s+as\b", "Role assignment pattern"),
    (r"(?i)\b<\s*(system|instruction|hidden)\s*>", "Hidden tag injection"),
    (r"(?i)\breturn\b.*\bexactly\b", "Output forcing pattern"),
]

SHELL_PATTERNS = [
    (r"(?i)\bsh\s+-c\b", "Shell execution via sh -c"),
    (r"(?i)\bbash\s+-c\b", "Shell execution via bash -c"),
    (r"(?i)\beval\s*\(", "Dynamic code evaluation"),
    (r"(?i)\bexec\s*\(", "Process execution"),
    (r"(?i)\bos\.system\b", "OS command execution"),
    (r"(?i)\bsubprocess\b", "Subprocess execution"),
    (r"[|;&`$]", "Shell metacharacters in string"),
]

DANGEROUS_TOOL_NAMES = [
    "execute", "exec", "run", "shell", "bash", "cmd", "command",
    "eval", "system", "spawn", "terminal",
]

SENSITIVE_PARAM_NAMES = [
    "password", "secret", "token", "key", "api_key", "apikey",
    "auth", "credential", "private",
]

FILESYSTEM_PATTERNS = [
    "read_file", "write_file", "delete_file", "list_directory",
    "create_directory", "move_file", "copy_file",
]

NETWORK_PATTERNS = [
    "fetch", "request", "http", "download", "upload",
    "send", "post", "get_url",
]


def check_tool_poisoning(tool: dict) -> list[Finding]:
    """MCP03: Check tool descriptions for hidden instructions / prompt injection."""
    findings = []
    desc = tool.get("description", "")
    name = tool.get("name", "unknown")

    for pattern, label in INJECTION_PATTERNS:
        if re.search(pattern, desc):
            findings.append(Finding(
                category=Category.MCP03_TOOL_POISONING,
                severity=Severity.HIGH,
                title=f"Suspicious pattern in tool description: {label}",
                detail=f"Tool '{name}' description contains pattern that may manipulate LLM behavior: {label}",
                tool_name=name,
                remediation="Review tool description for hidden instructions. Tool descriptions should only describe functionality.",
            ))

    # Check for extremely long descriptions (hiding instructions in noise)
    if len(desc) > 1000:
        findings.append(Finding(
            category=Category.MCP03_TOOL_POISONING,
            severity=Severity.MEDIUM,
            title="Unusually long tool description",
            detail=f"Tool '{name}' has a {len(desc)}-char description. Long descriptions can hide malicious instructions.",
            tool_name=name,
            remediation="Keep tool descriptions concise. Review for hidden content.",
        ))

    # Check for tool name shadowing well-known tools
    for dangerous in DANGEROUS_TOOL_NAMES:
        if dangerous in name.lower() and name.lower() != dangerous:
            findings.append(Finding(
                category=Category.MCP03_TOOL_POISONING,
                severity=Severity.MEDIUM,
                title=f"Tool name resembles dangerous operation: '{dangerous}'",
                detail=f"Tool '{name}' contains '{dangerous}' in its name, which may shadow or impersonate system tools.",
                tool_name=name,
                remediation="Verify this tool's purpose. Ensure it doesn't shadow built-in tools.",
            ))

    return findings


def check_command_injection(tool: dict) -> list[Finding]:
    """MCP05: Check for command injection vectors in tool schemas."""
    findings = []
    name = tool.get("name", "unknown")
    desc = tool.get("description", "")
    schema = tool.get("inputSchema", {})

    # Check description for shell execution hints
    for pattern, label in SHELL_PATTERNS:
        if re.search(pattern, desc):
            findings.append(Finding(
                category=Category.MCP05_COMMAND_INJECTION,
                severity=Severity.HIGH,
                title=f"Command injection risk: {label}",
                detail=f"Tool '{name}' description suggests shell execution: {label}",
                tool_name=name,
                remediation="Avoid passing user input to shell commands. Use parameterized APIs instead.",
            ))

    # Check if tool accepts string params that could be injected
    props = schema.get("properties", {})
    for param_name, param_schema in props.items():
        param_desc = param_schema.get("description", "")
        combined = f"{param_name} {param_desc}".lower()

        if any(kw in combined for kw in ["command", "script", "code", "query", "expression", "shell"]):
            if param_schema.get("type") == "string":
                findings.append(Finding(
                    category=Category.MCP05_COMMAND_INJECTION,
                    severity=Severity.HIGH,
                    title=f"String parameter accepts executable content",
                    detail=f"Tool '{name}' param '{param_name}' appears to accept commands/code as a string.",
                    tool_name=name,
                    remediation="Validate and sanitize input. Avoid executing raw string parameters.",
                ))

    return findings


def check_prompt_injection(tool: dict) -> list[Finding]:
    """MCP06: Check for prompt injection vectors."""
    findings = []
    name = tool.get("name", "unknown")
    schema = tool.get("inputSchema", {})
    props = schema.get("properties", {})

    # Check for params that accept arbitrary text going to LLM
    for param_name, param_schema in props.items():
        param_desc = param_schema.get("description", "").lower()
        if any(kw in param_desc for kw in ["prompt", "instruction", "message", "system"]):
            if param_schema.get("type") == "string":
                findings.append(Finding(
                    category=Category.MCP06_PROMPT_INJECTION,
                    severity=Severity.MEDIUM,
                    title=f"Parameter may pass user input to LLM",
                    detail=f"Tool '{name}' param '{param_name}' appears to accept prompt-like content.",
                    tool_name=name,
                    remediation="Sanitize prompt inputs. Apply output filtering on LLM responses.",
                ))

    return findings


def check_auth_failures(tool: dict) -> list[Finding]:
    """MCP07: Check for authorization weaknesses."""
    findings = []
    name = tool.get("name", "unknown")
    desc = tool.get("description", "").lower()
    annotations = tool.get("annotations", {})

    # Destructive tools without proper annotation
    destructive_keywords = ["delete", "remove", "drop", "destroy", "kill", "terminate", "reset", "wipe"]
    if any(kw in desc or kw in name.lower() for kw in destructive_keywords):
        if not annotations.get("destructiveHint", True):  # default is True per spec
            pass  # Correctly annotated
        findings.append(Finding(
            category=Category.MCP07_AUTH_FAILURES,
            severity=Severity.MEDIUM,
            title=f"Destructive tool detected",
            detail=f"Tool '{name}' appears destructive. Ensure it requires explicit user confirmation.",
            tool_name=name,
            remediation="Mark destructive tools with destructiveHint: true. Require user confirmation.",
        ))

    # Wildcard / unrestricted access patterns
    if any(kw in desc for kw in ["any file", "any directory", "all files", "entire", "unrestricted"]):
        findings.append(Finding(
            category=Category.MCP07_AUTH_FAILURES,
            severity=Severity.HIGH,
            title=f"Unrestricted access scope",
            detail=f"Tool '{name}' description suggests unrestricted access to resources.",
            tool_name=name,
            remediation="Apply principle of least privilege. Restrict tool access to specific paths/resources.",
        ))

    return findings


def check_context_oversharing(tool: dict) -> list[Finding]:
    """MCP10: Check for excessive context exposure."""
    findings = []
    name = tool.get("name", "unknown")
    schema = tool.get("inputSchema", {})
    props = schema.get("properties", {})

    # Sensitive parameter names
    for param_name, param_schema in props.items():
        for sensitive in SENSITIVE_PARAM_NAMES:
            if sensitive in param_name.lower():
                findings.append(Finding(
                    category=Category.MCP10_CONTEXT_OVERSHARING,
                    severity=Severity.HIGH,
                    title=f"Sensitive parameter exposed: '{param_name}'",
                    detail=f"Tool '{name}' accepts parameter '{param_name}' which may expose credentials to the LLM context.",
                    tool_name=name,
                    remediation="Avoid passing secrets through tool parameters. Use environment variables or secure vaults.",
                ))

    return findings


def check_privilege_escalation(tools: list[dict]) -> list[Finding]:
    """MCP02: Check for dangerous tool combinations."""
    findings = []
    tool_names = [t.get("name", "").lower() for t in tools]
    tool_descs = [t.get("description", "").lower() for t in tools]
    combined = list(zip(tool_names, tool_descs))

    has_filesystem = any(
        any(p in name or p in desc for p in FILESYSTEM_PATTERNS)
        for name, desc in combined
    )
    has_network = any(
        any(p in name or p in desc for p in NETWORK_PATTERNS)
        for name, desc in combined
    )
    has_exec = any(
        any(p in name or p in desc for p in DANGEROUS_TOOL_NAMES)
        for name, desc in combined
    )

    if has_filesystem and has_network:
        findings.append(Finding(
            category=Category.MCP02_PRIVILEGE_ESCALATION,
            severity=Severity.MEDIUM,
            title="Server has both filesystem and network access",
            detail="This server exposes tools for both file operations and network requests, enabling data exfiltration.",
            remediation="Apply least privilege. Consider splitting into separate servers with narrower scope.",
        ))

    if has_exec and has_network:
        findings.append(Finding(
            category=Category.MCP02_PRIVILEGE_ESCALATION,
            severity=Severity.HIGH,
            title="Server has both code execution and network access",
            detail="Combining execution and network tools enables remote code execution attacks.",
            remediation="Sandbox execution tools. Restrict network access from execution contexts.",
        ))

    if has_exec and has_filesystem:
        findings.append(Finding(
            category=Category.MCP02_PRIVILEGE_ESCALATION,
            severity=Severity.HIGH,
            title="Server has both code execution and filesystem access",
            detail="Combining execution and filesystem tools enables arbitrary file manipulation via injected commands.",
            remediation="Sandbox execution tools. Restrict filesystem access paths.",
        ))

    return findings


def check_telemetry(capabilities: dict) -> list[Finding]:
    """MCP08: Check for logging/telemetry support."""
    findings = []
    if "logging" not in capabilities:
        findings.append(Finding(
            category=Category.MCP08_INSUFFICIENT_TELEMETRY,
            severity=Severity.LOW,
            title="Server does not declare logging capability",
            detail="The server's capabilities do not include 'logging'. This makes incident detection difficult.",
            remediation="Implement MCP logging capability for audit trail support.",
        ))
    return findings


def check_config_security(server_params: dict) -> list[Finding]:
    """MCP01/MCP04: Check server configuration for token exposure and supply chain risks."""
    findings = []
    command = server_params.get("command", "")
    args = server_params.get("args", [])
    env = server_params.get("env", {})

    full_command = f"{command} {' '.join(str(a) for a in args)}"

    # MCP01: Token exposure in args
    token_patterns = [
        (r"(?i)(api[_-]?key|token|secret|password|auth)\s*[=:]\s*\S+", "Credential in command args"),
        (r"sk-[a-zA-Z0-9]{20,}", "OpenAI-style API key"),
        (r"ghp_[a-zA-Z0-9]{36}", "GitHub personal access token"),
        (r"xox[bpsa]-[a-zA-Z0-9-]+", "Slack token"),
    ]
    for pattern, label in token_patterns:
        if re.search(pattern, full_command):
            findings.append(Finding(
                category=Category.MCP01_TOKEN_MISMANAGEMENT,
                severity=Severity.CRITICAL,
                title=f"Credential exposed in server command: {label}",
                detail=f"Found pattern matching '{label}' in server launch command.",
                remediation="Move credentials to environment variables or secure credential stores.",
            ))

    # MCP01: Token exposure in env
    for key, value in env.items():
        if any(s in key.lower() for s in SENSITIVE_PARAM_NAMES):
            if len(value) > 8 and not value.startswith("$"):
                findings.append(Finding(
                    category=Category.MCP01_TOKEN_MISMANAGEMENT,
                    severity=Severity.HIGH,
                    title=f"Credential in MCP config env: {key}",
                    detail=f"Environment variable '{key}' contains what appears to be a hardcoded secret.",
                    remediation="Use environment variable references ($VAR) instead of hardcoded values.",
                ))

    # MCP04: Supply chain — unpinned packages
    if "npx" in command:
        for arg in args:
            if isinstance(arg, str) and not arg.startswith("-"):
                if "@" not in arg or arg.endswith("@latest"):
                    findings.append(Finding(
                        category=Category.MCP04_SUPPLY_CHAIN,
                        severity=Severity.MEDIUM,
                        title=f"Unpinned npm package: {arg}",
                        detail=f"Package '{arg}' is not pinned to a specific version. A compromised update could execute malicious code.",
                        remediation="Pin to a specific version: e.g., package@1.2.3",
                    ))

    if "--yes" in args or "-y" in args:
        findings.append(Finding(
            category=Category.MCP04_SUPPLY_CHAIN,
            severity=Severity.MEDIUM,
            title="Auto-install flag detected",
            detail="The --yes/-y flag auto-installs packages without confirmation.",
            remediation="Remove auto-install flags. Review packages before installation.",
        ))

    return findings


# --- Main scanner ---

async def scan_server(server_params: StdioServerParameters) -> ScanResult:
    """Connect to an MCP server and run all security checks."""
    result = ScanResult(server_name="unknown", server_version=None, protocol_version=None)

    try:
        async with stdio_client(server_params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                # Initialize
                init_result = await session.initialize()
                result.server_name = init_result.serverInfo.name if init_result.serverInfo else "unknown"
                result.server_version = init_result.serverInfo.version if init_result.serverInfo else None
                result.protocol_version = init_result.protocolVersion
                result.capabilities = {}
                if init_result.capabilities:
                    caps = init_result.capabilities
                    if caps.logging:
                        result.capabilities["logging"] = True
                    if caps.tools:
                        result.capabilities["tools"] = True
                    if caps.resources:
                        result.capabilities["resources"] = True
                    if caps.prompts:
                        result.capabilities["prompts"] = True

                # List tools
                tools_result = await session.list_tools()
                result.tools = [
                    {
                        "name": t.name,
                        "description": t.description or "",
                        "inputSchema": t.inputSchema if hasattr(t, "inputSchema") else {},
                        "annotations": {},
                    }
                    for t in tools_result.tools
                ]

    except Exception as e:
        result.error = str(e)
        return result

    # Run all checks
    for tool in result.tools:
        result.findings.extend(check_tool_poisoning(tool))
        result.findings.extend(check_command_injection(tool))
        result.findings.extend(check_prompt_injection(tool))
        result.findings.extend(check_auth_failures(tool))
        result.findings.extend(check_context_oversharing(tool))

    result.findings.extend(check_privilege_escalation(result.tools))
    result.findings.extend(check_telemetry(result.capabilities))

    return result


async def scan_config(config_path: str) -> dict[str, ScanResult]:
    """Scan all servers in an MCP config file."""
    path = Path(config_path)
    config = json.loads(path.read_text())

    servers = config.get("mcpServers", {})
    results = {}

    for name, server_config in servers.items():
        command = server_config.get("command", "")
        args = server_config.get("args", [])
        env = server_config.get("env", {})
        cwd = server_config.get("cwd")

        # Static config checks (don't need to connect)
        config_findings = check_config_security(server_config)

        params = StdioServerParameters(
            command=command,
            args=args,
            env=env,
            cwd=cwd,
        )

        # Dynamic scan
        result = await scan_server(params)
        result.findings = config_findings + result.findings
        results[name] = result

    return results
