import logging

from starlette.requests import Request
from starlette.responses import JSONResponse

from server.config import API_KEY

logger = logging.getLogger(__name__)


async def require_api_key(request: Request, call_next):
    if not API_KEY:
        return await call_next(request)

    auth = request.headers.get("authorization", "")
    if auth != f"Bearer {API_KEY}":
        return JSONResponse(status_code=401, content={"error": "Invalid or missing API key"})

    return await call_next(request)
