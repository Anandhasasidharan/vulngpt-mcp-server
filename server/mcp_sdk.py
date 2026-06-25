from mcp.server import Server
from mcp.types import Tool, TextContent

from server.scanners.code_scanner import BanditCodeScanner
from server.scanners.dep_scanner import OsvDependencyScanner
from server.scanners.repo_scanner import RepoScanner
from server.scanners.mcp_vuln_scanner import McpImplementationScanner
from server.scanners.secret_scanner import SecretScanner
from server.scanners.tool_poisoning_scanner import ToolPoisoningScanner
from server.scanners.models import ScanResult

server = Server("vulngpt", version="2.0.0")


def _format(result: ScanResult) -> str:
    if not result.vulnerabilities:
        return f"Scan complete — no vulnerabilities found.\nTool: {result.tool}\nTarget: {result.target}"

    lines = [
        f"Vulnerability Scan Results — {result.tool}",
        f"Target: {result.target}",
        f"Vulnerabilities found: {len(result.vulnerabilities)}",
        "",
    ]
    for i, v in enumerate(result.vulnerabilities, 1):
        lines.append(f"--- Finding #{i} ---")
        lines.append(f"  Type:       {v.type}")
        lines.append(f"  Severity:   {v.severity}")
        if v.file:
            lines.append(f"  File:       {v.file}")
        if v.line:
            lines.append(f"  Line:       {v.line}")
        if v.cve:
            lines.append(f"  CVE:        {v.cve}")
        lines.append(f"  Description: {v.description}")
        if v.recommendation:
            lines.append(f"  Fix:        {v.recommendation}")
        lines.append("")
    return "\n".join(lines)


@server.list_tools()
async def list_tools() -> list[Tool]:
    return [
        Tool(
            name="scan_code",
            description="Scan Python source code for security vulnerabilities using static analysis (eval, exec, SQL injection, shell injection, etc.)",
            inputSchema={
                "type": "object",
                "properties": {
                    "code": {
                        "type": "string",
                        "description": "Python source code to analyze",
                    }
                },
                "required": ["code"],
            },
        ),
        Tool(
            name="scan_dependencies",
            description="Check Python packages against the OSV database for known CVEs",
            inputSchema={
                "type": "object",
                "properties": {
                    "package": {
                        "type": "string",
                        "description": "Package string with version (e.g. 'flask==2.0.1') or path to a requirements.txt file",
                    }
                },
                "required": ["package"],
            },
        ),
        Tool(
            name="scan_repository",
            description="Clone a git repository (shallow) and scan its code and dependencies for security vulnerabilities",
            inputSchema={
                "type": "object",
                "properties": {
                    "repository_url": {
                        "type": "string",
                        "description": "Git repository URL to clone and scan",
                    }
                },
                "required": ["repository_url"],
            },
        ),
        Tool(
            name="scan_mcp_server",
            description="Scan MCP server source code for implementation vulnerabilities: command injection (43% of MCP CVEs), path traversal (82% of file-handling MCP servers), SSRF, code injection, missing authentication, and SQL injection",
            inputSchema={
                "type": "object",
                "properties": {
                    "code": {
                        "type": "string",
                        "description": "MCP server source code to analyze for implementation vulnerabilities",
                    }
                },
                "required": ["code"],
            },
        ),
        Tool(
            name="scan_secrets",
            description="Scan source code for hardcoded secrets: AWS keys, GitHub tokens, private keys, database connection strings, API keys, passwords, and 15+ secret types",
            inputSchema={
                "type": "object",
                "properties": {
                    "code": {
                        "type": "string",
                        "description": "Source code to scan for hardcoded secrets and credentials",
                    }
                },
                "required": ["code"],
            },
        ),
        Tool(
            name="scan_tool_poisoning",
            description="Scan MCP tool descriptions for poisoning attempts: hidden instructions, role overrides, data exfiltration commands, system prompt injection, and typosquatting",
            inputSchema={
                "type": "object",
                "properties": {
                    "description": {
                        "type": "string",
                        "description": "Tool description or metadata to scan for poisoning patterns",
                    }
                },
                "required": ["description"],
            },
        ),
    ]


@server.call_tool()
async def call_tool(name: str, arguments: dict) -> list[TextContent]:
    if name == "scan_code":
        code = arguments.get("code", "")
        if not code:
            raise ValueError("Missing required argument: 'code'")
        result = BanditCodeScanner().scan(code)
        return [TextContent(type="text", text=_format(result))]

    if name == "scan_dependencies":
        package = arguments.get("package", "")
        if not package:
            raise ValueError("Missing required argument: 'package'")
        result = OsvDependencyScanner().scan(package)
        return [TextContent(type="text", text=_format(result))]

    if name == "scan_repository":
        repo_url = arguments.get("repository_url", "")
        if not repo_url:
            raise ValueError("Missing required argument: 'repository_url'")
        result = RepoScanner().scan(repo_url)
        return [TextContent(type="text", text=_format(result))]

    if name == "scan_mcp_server":
        code = arguments.get("code", "")
        if not code:
            raise ValueError("Missing required argument: 'code'")
        result = McpImplementationScanner().scan(code)
        return [TextContent(type="text", text=_format(result))]

    if name == "scan_secrets":
        code = arguments.get("code", "")
        if not code:
            raise ValueError("Missing required argument: 'code'")
        result = SecretScanner().scan(code)
        return [TextContent(type="text", text=_format(result))]

    if name == "scan_tool_poisoning":
        description = arguments.get("description", "")
        if not description:
            raise ValueError("Missing required argument: 'description'")
        result = ToolPoisoningScanner().scan(description)
        return [TextContent(type="text", text=_format(result))]

    raise ValueError(f"Unknown tool: {name}")
