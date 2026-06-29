"""
VulnGPT MCP Server — vulnerability scanning via the Model Context Protocol.

Usage:
  vulngpt                    STDIO mode (Claude Desktop, Cline, Continue.dev)
  vulngpt --http             HTTP/SSE mode (remote clients)
  python -m server           Same as above

Environment:
  PORT, HOST                  HTTP mode (default: 8000, 0.0.0.0)
  VULNGPT_API_KEY             Optional API key for HTTP mode (Bearer auth)
  GITHUB_TOKEN                Optional GitHub token for private repos
  MCP_TRANSPORT=http          Alternative to --http flag
"""

import os
import sys
import asyncio


def run_stdio():
    from mcp.server.stdio import stdio_server
    from server.mcp_sdk import server as mcp_server

    async def main():
        async with stdio_server() as (read_stream, write_stream):
            await mcp_server.run(
                read_stream,
                write_stream,
                mcp_server.create_initialization_options(),
            )

    asyncio.run(main())


def run_http():
    from server.config import PORT, HOST
    from server.http_server import create_app
    import uvicorn

    app = create_app()
    uvicorn.run(app, host=HOST, port=PORT, log_level="info")


def entry():
    using_http = "--http" in sys.argv or os.getenv("MCP_TRANSPORT", "").lower() == "http"
    if using_http:
        run_http()
    else:
        run_stdio()


if __name__ == "__main__":
    entry()
