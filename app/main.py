"""Application entry point: security headers, fail-safe error handling, router wiring."""
import logging
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.api import admin, auth, users
from app.core import security
from app.core.config import get_settings
from app.core.logging_utils import setup_logging
from app.db.database import init_db

log = logging.getLogger("app")
DOC_PATHS = {"/docs", "/openapi.json"}
_DOCS_ON = get_settings().enable_api_docs  # F-01 remediation: schema and Swagger UI are off unless explicitly enabled


@asynccontextmanager
async def lifespan(_app: FastAPI):
    setup_logging()
    security.validate_key_material()  # fail closed on missing or malformed key material
    init_db()
    yield


app = FastAPI(
    title="SecureFin Auth Module",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs" if _DOCS_ON else None,
    openapi_url="/openapi.json" if _DOCS_ON else None,
    redoc_url=None,
)
app.include_router(auth.router)
app.include_router(users.router)
app.include_router(admin.router)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    if request.url.path not in DOC_PATHS:
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    if request.url.path.startswith("/api/"):
        response.headers["Cache-Control"] = "no-store"
    return response


@app.exception_handler(RequestValidationError)
async def validation_error_handler(_request: Request, _exc: RequestValidationError):
    # Input values are never echoed back, since they may contain passwords.
    return JSONResponse(status_code=422, content={"detail": "Invalid request"})


@app.exception_handler(StarletteHTTPException)
async def http_error_handler(_request: Request, exc: StarletteHTTPException):
    return JSONResponse(status_code=exc.status_code, content={"detail": exc.detail}, headers=exc.headers)


@app.exception_handler(Exception)
async def unhandled_error_handler(request: Request, exc: Exception):
    # Client gets an opaque reference ID. Details stay in server logs only.
    ref = uuid.uuid4().hex[:12]
    log.error("unhandled_exception ref=%s type=%s path=%s", ref, type(exc).__name__, request.url.path)
    return JSONResponse(status_code=500, content={"detail": "Internal server error", "ref": ref})


@app.get("/healthz", include_in_schema=False)
def healthz():
    return {"status": "ok"}
