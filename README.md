# VulnGPT MCP Server

MCP server for security vulnerability scanning — detects code vulnerabilities, dependency CVEs, hardcoded secrets, MCP implementation flaws, and tool poisoning.

## Tools

| Tool | What it does |
|---|---|
| `scan_code` | Static analysis of Python code (eval, exec, SQLi, shell injection) |
| `scan_dependencies` | Real-time CVE lookup via OSV API (e.g. `flask==2.0.1`) |
| `scan_repository` | Clone a git repo and run all scanners |
| `scan_mcp_server` | **MCP-specific vulns**: command injection (43% of MCP CVEs), path traversal (82% of file-handling servers), SSRF, missing auth, SQL injection, unsafe deserialize |
| `scan_secrets` | 15 secret patterns: AWS keys, GitHub tokens, private keys, DB strings, API keys, passwords |
| `scan_tool_poisoning` | Detect hidden instructions, role overrides, data exfiltration in tool metadata |

## Usage

```bash
# STDIO mode (Claude Desktop, Cline, Continue.dev)
python main.py

# HTTP/SSE mode (remote clients)
python main.py --http
```

### Claude Desktop config

```json
{
  "mcpServers": {
    "vulngpt": {
      "command": "python",
      "args": ["/path/to/main.py"]
    }
  }
}
```

### HTTP endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/sse` | GET | MCP SSE transport |
| `/messages/` | POST | Client-to-server messages |
| `/mcp` | POST | JSON-RPC over HTTP fallback |
| `/health` | GET | Health check |

### Configuration

| Env var | Default | Description |
|---|---|---|
| `PORT` | 8000 | HTTP server port |
| `HOST` | 0.0.0.0 | HTTP server host |
| `VULNGPT_API_KEY` | — | Require Bearer auth on HTTP mode |
| `GITHUB_TOKEN` | — | GitHub token for private repo cloning |

## Install

```bash
pip install -r requirements.txt
python main.py
```

## Docker

```bash
docker build -t vulngpt .
docker run -p 8000:8000 vulngpt
```

## Tests

```bash
python -m pytest tests/ -v
```
