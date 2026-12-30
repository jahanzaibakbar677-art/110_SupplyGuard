import json
import logging
import threading
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import text
from starlette.exceptions import HTTPException

from .api import assurance, auth, projects, scans
from .config import get_settings
from .db import engine
from .services.scans import worker_loop

log = logging.getLogger("supplyguard")


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        entry = {
            "time": self.formatTime(record),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            **getattr(record, "fields", {}),
        }
        return json.dumps(entry)


def configure_logging() -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger("supplyguard")
    root.handlers, root.propagate = [handler], False
    root.setLevel(logging.INFO)


def error(status: int, message: str, headers=None, details=None) -> JSONResponse:
    body = {"error": {"code": status, "message": message}}
    if details:
        body["error"]["details"] = details
    return JSONResponse(body, status, headers=headers)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    if len(settings.jwt_secret) < 32:
        raise RuntimeError("SUPPLYGUARD_JWT_SECRET must be set to at least 32 characters")
    configure_logging()
    stop = threading.Event()
    worker = threading.Thread(target=worker_loop, args=(stop,), daemon=True)
    if settings.run_worker:
        worker.start()
    yield
    stop.set()


def create_app() -> FastAPI:
    app = FastAPI(title="SupplyGuard", version="0.1.0", lifespan=lifespan)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=get_settings().cors_origins.split(","),
        allow_methods=["*"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @app.middleware("http")
    async def observe(request: Request, call_next):
        length = request.headers.get("content-length", "0")
        if request.method in ("POST", "PUT", "PATCH") and (
            "content-length" not in request.headers or int(length) > get_settings().max_report_bytes
        ):
            return error(413, "a bounded request body is required")
        request_id, started = uuid.uuid4().hex, time.perf_counter()
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Cache-Control"] = "no-store"
        log.info(
            "request",
            extra={
                "fields": {
                    "request_id": request_id,
                    "method": request.method,
                    "path": request.url.path,
                    "status": response.status_code,
                    "ms": round((time.perf_counter() - started) * 1000, 1),
                }
            },
        )
        return response

    @app.exception_handler(HTTPException)
    async def http_error(_, exc: HTTPException):
        return error(exc.status_code, str(exc.detail), exc.headers)

    @app.exception_handler(RequestValidationError)
    async def invalid(_, exc: RequestValidationError):
        # Submitted values are left out: they may contain secrets.
        details = [{"field": ".".join(map(str, e["loc"][1:])), "message": e["msg"]} for e in exc.errors()]
        return error(422, "request validation failed", details=details)

    @app.get("/health")
    def health():
        with engine.connect() as connection:
            connection.execute(text("select 1"))
        return {"status": "ok"}

    for module in (auth, projects, scans, assurance):
        app.include_router(module.router, prefix="/api")
    return app


app = create_app()
