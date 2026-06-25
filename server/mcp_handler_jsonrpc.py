import json
import logging

from server.scanners.code_scanner import BanditCodeScanner
from server.scanners.dep_scanner import OsvDependencyScanner
from server.scanners.repo_scanner import RepoScanner
from server.scanners.mcp_vuln_scanner import McpImplementationScanner
from server.scanners.secret_scanner import SecretScanner
from server.scanners.tool_poisoning_scanner import ToolPoisoningScanner
from server.scanners.models import ScanResult

logger = logging.getLogger(__name__)

server_initialized = False


TOOL_DEFS = [
    {
        "name": "scan_code",
        "description": "Scan Python source code for security vulnerabilities",
        "inputSchema": {
            "type": "object",
            "properties": {"code": {"type": "string", "description": "Python code to scan"}},
            "required": ["code"],
        },
    },
    {
        "name": "scan_dependencies",
        "description": "Check Python packages against OSV database for known CVEs",
        "inputSchema": {
            "type": "object",
            "properties": {
                "package": {"type": "string", "description": "Package string like 'flask==2.0.1' or a requirements.txt path"}
            },
            "required": ["package"],
        },
    },
    {
        "name": "scan_repository",
        "description": "Clone a git repo and scan code + dependencies for vulnerabilities",
        "inputSchema": {
            "type": "object",
            "properties": {
                "repository_url": {"type": "string", "description": "Git repository URL"}
            },
            "required": ["repository_url"],
        },
    },
    {
        "name": "scan_mcp_server",
        "description": "Scan MCP server code for implementation vulnerabilities: command injection, path traversal, SSRF, missing auth",
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "MCP server source code to scan"}
            },
            "required": ["code"],
        },
    },
    {
        "name": "scan_secrets",
        "description": "Scan for hardcoded secrets: AWS keys, GitHub tokens, private keys, DB credentials, API keys",
        "inputSchema": {
            "type": "object",
            "properties": {
                "code": {"type": "string", "description": "Source code to scan for secrets"}
            },
            "required": ["code"],
        },
    },
    {
        "name": "scan_tool_poisoning",
        "description": "Scan tool descriptions for poisoning: hidden instructions, role overrides, exfiltration commands",
        "inputSchema": {
            "type": "object",
            "properties": {
                "description": {"type": "string", "description": "Tool description to scan for poisoning"}
            },
            "required": ["description"],
        },
    },
]


def handle_mcp_request(body: bytes, headers: dict) -> dict | None:
    global server_initialized

    try:
        rpc = json.loads(body)
    except json.JSONDecodeError:
        return _error(None, -32700, "Parse error")

    method = rpc.get("method")
    params = rpc.get("params", {})
    req_id = rpc.get("id")

    if method == "initialize":
        return _handle_initialize(req_id, params)

    if req_id is None:
        return None

    if not server_initialized:
        return _error(req_id, -32002, "Server not initialized")

    if method == "tools/list":
        return _handle_tools_list(req_id)

    if method == "tools/call":
        return _handle_tools_call(req_id, params)

    return _error(req_id, -32601, f"Method not found: {method}")


def _handle_initialize(req_id, params):
    global server_initialized
    server_initialized = True
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "protocolVersion": "2024-11-05",
            "capabilities": {
                "tools": {"listChanged": False},
                "resources": {},
                "prompts": {},
                "logging": {},
            },
            "serverInfo": {"name": "vulngpt-mcp-server", "version": "2.0.0"},
        },
    }


def _handle_tools_list(req_id):
    return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOL_DEFS}}


SCAN_DISPATCH = {
    "scan_code": lambda a: BanditCodeScanner().scan(a.get("code", "")),
    "scan_dependencies": lambda a: OsvDependencyScanner().scan(a.get("package", "")),
    "scan_repository": lambda a: RepoScanner().scan(a.get("repository_url", "")),
    "scan_mcp_server": lambda a: McpImplementationScanner().scan(a.get("code", "")),
    "scan_secrets": lambda a: SecretScanner().scan(a.get("code", "")),
    "scan_tool_poisoning": lambda a: ToolPoisoningScanner().scan(a.get("description", "")),
}


def _handle_tools_call(req_id, params):
    tool_name = params.get("name")
    arguments = params.get("arguments", {})

    scanner_fn = SCAN_DISPATCH.get(tool_name)
    if not scanner_fn:
        return _error(req_id, -32601, f"Unknown tool: {tool_name}")

    result = scanner_fn(arguments)
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {"content": [{"type": "text", "text": _fmt(result)}]},
    }


def _fmt(result: ScanResult) -> str:
    if not result.vulnerabilities:
        return f"Scan complete - no vulnerabilities found.\nTool: {result.tool}\nTarget: {result.target}"
    lines = [
        f"Vulnerability Scan Results - {result.tool}",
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


def _error(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": message}}
