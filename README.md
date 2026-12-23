# VulnGPT MCP Server

MCP server for security vulnerability scanning — detects code vulnerabilities, dependency CVEs, hardcoded secrets, MCP implementation flaws, and tool poisoning.

## OWASP Top 10 for Agentic Applications (2026)

This project addresses selected risks from the [OWASP Top 10 for Agentic Applications 2026](https://genai.owasp.org/top-10-for-agentic-applications-2026/). The mapping describes scoped controls and assessment capabilities, not OWASP certification or complete prevention.

| OWASP risk | Coverage type | Project capability and evidence |
| --- | --- | --- |
| [ASI02: Tool Misuse and Exploitation](https://genai.owasp.org/agentic-applications-2026/asi02-tool-misuse-and-exploitation/) | Assessment | `scan_tool_poisoning` checks MCP tool descriptions for suspicious embedded instructions and `scan_mcp_server` flags implementation flaws. [Registered MCP tools](server/mcp_sdk.py). |
| [ASI04: Agentic Supply Chain Vulnerabilities](https://genai.owasp.org/agentic-applications-2026/asi04-agentic-supply-chain-vulnerabilities/) | Assessment | `scan_dependencies` queries OSV for dependency vulnerabilities and `scan_repository` supports broader repository inspection. [Registered MCP tools](server/mcp_sdk.py). |
| [ASI05: Unexpected Code Execution (RCE)](https://genai.owasp.org/agentic-applications-2026/asi05-unexpected-code-execution-rce/) | Assessment | `scan_code` and `scan_mcp_server` flag risky execution patterns, including unsafe dynamic execution and command injection. [Registered MCP tools](server/mcp_sdk.py). |

**Scope and limitations:** The server reports potential weaknesses for review; it is not a runtime policy gate, sandbox, or artifact-integrity verifier. Scan findings can include false positives and do not prove that a vulnerability is exploitable.

## Quick Start

```bash
# Install
pip install -e .

# STDIO mode (Claude Desktop, Cline, Continue.dev)
vulngpt

# HTTP/SSE mode (remote clients)
vulngpt --http
```

## Docker

```bash
docker compose up -d
```

## Tools

| Tool | What it does |
|---|---|
| `scan_code` | Static analysis of Python code (eval, exec, SQLi, shell injection) |
| `scan_dependencies` | Real-time CVE lookup via OSV API |
| `scan_repository` | Clone a git repo and run all scanners |
| `scan_mcp_server` | MCP-specific vulns: command injection, path traversal, SSRF, missing auth, SQL injection, unsafe deserialize |
| `scan_secrets` | 15 secret patterns: AWS keys, GitHub tokens, private keys, DB strings, API keys |
| `scan_tool_poisoning` | Hidden instructions, role overrides, data exfiltration in tool metadata |

## Claude Desktop

```json
{
  "mcpServers": {
    "vulngpt": {
      "command": "vulngpt",
      "args": []
    }
  }
}
```

## HTTP Endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/sse` | GET | MCP SSE transport |
| `/messages/` | POST | Client-to-server messages |
| `/mcp` | POST | JSON-RPC over HTTP fallback |
| `/health` | GET | Health check |

## Configuration

| Env var | Default | Description |
|---|---|---|
| `PORT` | 8000 | HTTP server port |
| `HOST` | 0.0.0.0 | HTTP server host |
| `VULNGPT_API_KEY` | — | Require Bearer auth on HTTP mode |
| `GITHUB_TOKEN` | — | GitHub token for private repo cloning |

## Tests

```bash
python -m pytest tests/ -v
```
