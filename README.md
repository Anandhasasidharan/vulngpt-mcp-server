# VulnGPT MCP Server

MCP server for security vulnerability scanning — detects code vulnerabilities, dependency CVEs, hardcoded secrets, MCP implementation flaws, and tool poisoning.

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
