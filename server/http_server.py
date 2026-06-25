import logging

from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.cors import CORSMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route, Mount
from starlette.exceptions import HTTPException

from server.mcp_sdk import server as mcp_server
from server.auth import require_api_key

logger = logging.getLogger(__name__)


def create_app() -> Starlette:
    from mcp.server.sse import SseServerTransport

    sse = SseServerTransport("/messages/")

    async def handle_sse(request: Request):
        async with sse.connect_sse(
            request.scope, request.receive, request._send
        ) as streams:
            await mcp_server.run(
                streams[0],
                streams[1],
                mcp_server.create_initialization_options(),
            )
        return Response()

    async def handle_mcp_jsonrpc(request: Request):
        body = await request.body()
        if not body:
            return JSONResponse(
                {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error"}},
                status_code=400,
            )
        from server.mcp_handler_jsonrpc import handle_mcp_request

        result = handle_mcp_request(body, dict(request.headers))
        if result is None:
            return Response(status_code=204)
        status_code = 200 if "result" in result else 400
        return JSONResponse(result, status_code=status_code)

    async def root(request: Request):
        return JSONResponse({
            "server": "VulnGPT MCP Server",
            "version": "2.0.0",
            "status": "active",
            "endpoints": {
                "health": "GET /health",
                "mcp_sse": "GET /sse",
                "mcp_jsonrpc": "POST /mcp",
            },
        })

    async def health(request: Request):
        return JSONResponse({
            "status": "healthy",
            "version": "2.0.0",
            "server": "VulnGPT MCP Server",
        })

    async def http_error_handler(request: Request, exc: HTTPException):
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": exc.detail},
        )

    async def generic_error_handler(request: Request, exc: Exception):
        logger.error(f"Unhandled: {exc}", exc_info=True)
        return JSONResponse(
            status_code=500,
            content={"error": "Internal server error"},
        )

    routes = [
        Route("/", endpoint=root),
        Route("/health", endpoint=health, methods=["GET"]),
        Route("/mcp", endpoint=handle_mcp_jsonrpc, methods=["POST"]),
        Route("/sse", endpoint=handle_sse, methods=["GET"]),
        Mount("/messages/", app=sse.handle_post_message),
    ]

    app = Starlette(
        routes=routes,
        middleware=[
            Middleware(
                CORSMiddleware,
                allow_origins=["*"],
                allow_credentials=True,
                allow_methods=["*"],
                allow_headers=["*"],
            ),
            Middleware(BaseHTTPMiddleware, dispatch=require_api_key),
        ],
        exception_handlers={
            HTTPException: http_error_handler,
            Exception: generic_error_handler,
        },
    )

    return app
