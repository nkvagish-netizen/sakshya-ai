"""FastAPI application entry point for SAKSHYA."""

from __future__ import annotations

import asyncio
import logging
import threading
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator, Optional

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from app.config import (
    BACKUPS_DIR,
    CORS_ORIGINS,
    CROPS_DIR,
    DB_PATH,
    KEYS_DIR,
    MAX_JSON_BODY_BYTES,
    PRODUCT_NAME,
    PRODUCT_TAGLINE,
    RATE_LIMIT_ENABLED,
    SECURITY_HEADERS_ENABLED,
    TEAM_NAME,
    UPLOADS_DIR,
)
from app.database.db import IntegrityDatabase
from app.models.schemas import APIError
from app.routes import (
    auth,
    chain,
    checkpoints,
    devices,
    forensics,
    investigations,
    signaling,
    sources,
    stream,
    tamper,
    upload,
    verify,
    ws,
)
from app.security.hardening import (
    RuntimeTelemetry,
    SlidingWindowRateLimiter,
    install_log_redaction,
    redact_text,
)
from app.security.signing import ProducerSigner
from app.services import security_integration
from app.services.video_capture import VideoCaptureManager
from app.services.video_upload import VideoUploadManager
from app.services.ws_manager import WebSocketManager

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
install_log_redaction()
logger = logging.getLogger("frameseal.main")


def _apply_security_headers(response: JSONResponse, request_id: str) -> None:
    if not SECURITY_HEADERS_ENABLED:
        return
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    response.headers.setdefault(
        "Permissions-Policy", "camera=(self), microphone=(), geolocation=()"
    )
    response.headers.setdefault("X-Request-ID", request_id)


def _resolve_client_ip(request: Request) -> str:
    direct_host = request.client.host if request.client else "unknown"
    if direct_host in ("127.0.0.1", "::1", "localhost"):
        forwarded = request.headers.get("x-forwarded-for") or request.headers.get("x-real-ip")
        if forwarded:
            return forwarded.split(",")[0].strip()
    return direct_host


class AppContext:
    """Shared backend service container attached to app.state.ctx."""

    def __init__(
        self,
        db_path: Path | str = DB_PATH,
        keys_dir: Optional[Path | str] = None,
        uploads_dir: Optional[Path | str] = None,
        crops_dir: Optional[Path | str] = None,
        backups_dir: Optional[Path | str] = None,
        rate_limits: Optional[dict[str, tuple[int, int]]] = None,
        rate_limit_enabled: Optional[bool] = None,
    ) -> None:
        resolved_db = Path(db_path)
        resolved_keys = (
            Path(keys_dir)
            if keys_dir is not None
            else (KEYS_DIR if resolved_db == DB_PATH else resolved_db.parent / "keys")
        )
        resolved_uploads = (
            Path(uploads_dir)
            if uploads_dir is not None
            else (UPLOADS_DIR if resolved_db == DB_PATH else resolved_db.parent / "uploads")
        )
        resolved_crops = (
            Path(crops_dir)
            if crops_dir is not None
            else (CROPS_DIR if resolved_db == DB_PATH else resolved_db.parent / "crops")
        )
        resolved_backups = (
            Path(backups_dir)
            if backups_dir is not None
            else (BACKUPS_DIR if resolved_db == DB_PATH else resolved_db.parent / "backups")
        )

        self.telemetry = RuntimeTelemetry()
        self.rate_limiter = SlidingWindowRateLimiter(
            enabled=RATE_LIMIT_ENABLED if rate_limit_enabled is None else rate_limit_enabled,
            limits=rate_limits,
        )
        self.crops_dir = resolved_crops
        self.backups_dir = resolved_backups

        self.signer = ProducerSigner(keys_dir=resolved_keys)
        self.db = IntegrityDatabase(
            db_path=resolved_db,
            signer=self.signer,
            telemetry=self.telemetry,
        )
        self.ws = WebSocketManager()
        self.capture = VideoCaptureManager(
            db=self.db, ws_manager=self.ws, signer=self.signer
        )
        self.uploads = VideoUploadManager(
            db=self.db,
            ws_manager=self.ws,
            signer=self.signer,
            uploads_dir=resolved_uploads,
            telemetry=self.telemetry,
        )
        self._alert_lock = threading.Lock()
        self._alert_seq = 0

    def next_alert_seq(self) -> int:
        with self._alert_lock:
            self._alert_seq += 1
            return self._alert_seq


def create_app(
    db_path: Optional[Path | str] = None,
    keys_dir: Optional[Path | str] = None,
    uploads_dir: Optional[Path | str] = None,
    rate_limits: Optional[dict[str, tuple[int, int]]] = None,
    rate_limit_enabled: Optional[bool] = None,
) -> FastAPI:
    resolved_db_path = db_path if db_path is not None else DB_PATH

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI) -> AsyncIterator[None]:
        ctx = fastapi_app.state.ctx
        ctx.ws.set_event_loop(asyncio.get_running_loop())
        pub_fp = ctx.signer.get_public_identity()["public_key_fingerprint"]
        summary = ctx.db.get_summary()
        logger.info(
            "SAKSHYA backend started (db=%s, persisted_records=%d, checkpoints=%d, ed25519_fp=%s...)",
            ctx.db.db_path,
            summary["total_records"],
            summary["checkpoints_count"],
            pub_fp[:16],
        )
        reaper_stop = asyncio.Event()

        async def _session_reaper_loop() -> None:
            while not reaper_stop.is_set():
                try:
                    await asyncio.wait_for(reaper_stop.wait(), timeout=15.0)
                    break
                except asyncio.TimeoutError:
                    pass
                try:
                    cleanup = ctx.db.cleanup_sessions(purge_disconnected=False)
                    for item in cleanup.get("marked_disconnected", []):
                        await signaling.close_channel(
                            item.get("channel_id"),
                            reason=f"Session {item.get('reason')}",
                        )
                        if item.get("reason") == "heartbeat_timeout":
                            await ctx.ws.broadcast(
                                "stream_interrupted",
                                {
                                    "device_id": item.get("device_id"),
                                    "source_id": item.get("device_id"),
                                    "reason": "Mobile camera heartbeat timeout",
                                },
                            )
                            await ctx.ws.broadcast(
                                "device_disconnected",
                                {
                                    "device_id": item.get("device_id"),
                                    "source_id": item.get("device_id"),
                                    "status": "disconnected",
                                    "reason": "heartbeat_timeout",
                                    "purged": False,
                                },
                            )
                    if (
                        cleanup.get("expired_tokens")
                        or cleanup.get("marked_reconnecting")
                        or cleanup.get("marked_disconnected")
                    ):
                        await ctx.ws.broadcast("devices_cleaned", cleanup)
                        await ctx.ws.broadcast("integrity_update", ctx.capture.get_integrity_dict())
                except Exception as exc:
                    logger.debug("Session reaper sweep warning: %s", exc)

        reaper_task = asyncio.create_task(_session_reaper_loop())
        try:
            yield
        finally:
            reaper_stop.set()
            reaper_task.cancel()
            try:
                await reaper_task
            except asyncio.CancelledError:
                pass
            ctx.capture.stop(allow_idle=True)
            logger.info("SAKSHYA backend shut down cleanly.")

    fastapi_app = FastAPI(
        title="SAKSHYA API",
        description="Every Frame Has a Story. Every Story Deserves Proof. Real-Time Cryptographic Video Integrity & Digital Forensics System.",
        version="2.0.0",
        lifespan=lifespan,
    )
    fastapi_app.state.ctx = AppContext(
        db_path=resolved_db_path,
        keys_dir=keys_dir,
        uploads_dir=uploads_dir,
        rate_limits=rate_limits,
        rate_limit_enabled=rate_limit_enabled,
    )

    @fastapi_app.middleware("http")
    async def security_hardening_middleware(request: Request, call_next):
        ctx: AppContext = request.app.state.ctx
        request_id = uuid.uuid4().hex[:12]
        path = request.url.path
        ctx.telemetry.increment("api_requests")

        # 1. Enforce request size guard on non-video-upload HTTP payloads
        content_len_raw = request.headers.get("content-length")
        if content_len_raw is not None:
            try:
                content_len = int(content_len_raw)
                if content_len < 0:
                    raise ValueError("negative")
            except ValueError:
                resp = JSONResponse(
                    status_code=400,
                    content={
                        "error": {
                            "code": "INVALID_CONTENT_LENGTH",
                            "message": "Invalid Content-Length header.",
                            "details": {},
                        }
                    },
                )
                _apply_security_headers(resp, request_id)
                ctx.telemetry.increment("api_errors_4xx")
                return resp

            if not path.startswith("/api/videos/upload") and content_len > MAX_JSON_BODY_BYTES:
                ctx.telemetry.record_event(
                    category="api",
                    code="REQUEST_BODY_TOO_LARGE",
                    message=f"Rejected oversized payload ({content_len} bytes) on {request.method} {path}.",
                    severity="WARNING",
                    counter="api_errors_4xx",
                    details={"path": path, "content_length": content_len},
                )
                resp = JSONResponse(
                    status_code=413,
                    content={
                        "error": {
                            "code": "REQUEST_BODY_TOO_LARGE",
                            "message": f"Request payload exceeds {MAX_JSON_BODY_BYTES}-byte limit.",
                            "details": {"max_bytes": MAX_JSON_BODY_BYTES},
                        }
                    },
                )
                _apply_security_headers(resp, request_id)
                return resp

        # 2. Enforce per-IP sliding-window rate limits on API endpoints
        rl_meta: Optional[dict[str, int]] = None
        if path.startswith("/api/") and path not in ("/api/health",):
            client_ip = _resolve_client_ip(request)
            bucket = ctx.rate_limiter.classify_request(request.method, path)
            allowed, retry_after, rl_meta = ctx.rate_limiter.check(client_ip, bucket)
            if not allowed:
                ctx.telemetry.record_event(
                    category="security",
                    code="RATE_LIMIT_EXCEEDED",
                    message=f"Rate limit exceeded on bucket '{bucket}' for {request.method} {path}.",
                    severity="WARNING",
                    counter="rate_limit_blocks",
                    details={"bucket": bucket, "path": path, "retry_after_sec": retry_after},
                )
                ctx.telemetry.increment("api_errors_4xx")
                resp = JSONResponse(
                    status_code=429,
                    headers={"Retry-After": str(retry_after)},
                    content={
                        "error": {
                            "code": "RATE_LIMIT_EXCEEDED",
                            "message": "Too many requests; please retry shortly.",
                            "details": {"bucket": bucket, "retry_after_seconds": retry_after},
                        }
                    },
                )
                _apply_security_headers(resp, request_id)
                return resp

        response = await call_next(request)
        if response.status_code >= 500:
            ctx.telemetry.increment("api_errors_5xx")
        elif response.status_code >= 400:
            ctx.telemetry.increment("api_errors_4xx")
            if response.status_code in (401, 403):
                ctx.telemetry.increment("auth_failures")

        if SECURITY_HEADERS_ENABLED:
            response.headers.setdefault("X-Content-Type-Options", "nosniff")
            response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
            response.headers.setdefault("Referrer-Policy", "no-referrer")
            response.headers.setdefault(
                "Permissions-Policy", "camera=(self), microphone=(), geolocation=()"
            )
            response.headers.setdefault("X-Request-ID", request_id)
        if rl_meta and rl_meta.get("limit"):
            response.headers.setdefault("X-RateLimit-Limit", str(rl_meta["limit"]))
            response.headers.setdefault("X-RateLimit-Remaining", str(rl_meta["remaining"]))
        return response

    fastapi_app.add_middleware(
        CORSMiddleware,
        allow_origins=CORS_ORIGINS,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Accept",
            "Origin",
            "Range",
            "X-Requested-With",
            "X-Request-ID",
        ],
        expose_headers=[
            "X-Request-ID",
            "X-Sakshya-Report-Id",
            "X-Sakshya-Report-Sha256",
            "Retry-After",
        ],
    )

    @fastapi_app.exception_handler(APIError)
    async def api_error_handler(_request: Request, exc: APIError) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": exc.code,
                    "message": redact_text(exc.message),
                    "details": exc.details,
                }
            },
        )

    @fastapi_app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        safe_errors = []
        for err in exc.errors():
            cleaned = {k: v for k, v in err.items() if k != "input"}
            if "msg" in cleaned and isinstance(cleaned["msg"], str):
                cleaned["msg"] = redact_text(cleaned["msg"])
            safe_errors.append(cleaned)
        return JSONResponse(
            status_code=400,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": "Invalid request parameters or JSON payload.",
                    "details": {"errors": safe_errors},
                }
            },
        )

    @fastapi_app.exception_handler(StarletteHTTPException)
    async def http_exception_handler(
        _request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content={
                "error": {
                    "code": f"HTTP_{exc.status_code}",
                    "message": redact_text(str(exc.detail)),
                    "details": {},
                }
            },
        )

    @fastapi_app.exception_handler(Exception)
    async def unhandled_exception_handler(
        request: Request, exc: Exception
    ) -> JSONResponse:
        ctx_obj = getattr(request.app.state, "ctx", None)
        if ctx_obj is not None and getattr(ctx_obj, "telemetry", None) is not None:
            ctx_obj.telemetry.record_event(
                category="api",
                code="INTERNAL_ERROR",
                message=f"Unhandled server exception on {request.method} {request.url.path}: {type(exc).__name__}",
                severity="ERROR",
            )
        logger.exception("Unhandled server exception: %s", redact_text(str(exc)))
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": "An unexpected internal server error occurred.",
                    "details": {},
                }
            },
        )

    @fastapi_app.get("/health", tags=["health"])
    @fastapi_app.get("/api/health", tags=["health"])
    async def health_check(request: Request) -> dict[str, object]:
        ctx = request.app.state.ctx
        pub_id = ctx.signer.get_public_identity()
        return {
            "status": "ok",
            "product": PRODUCT_NAME,
            "tagline": PRODUCT_TAGLINE,
            "team": TEAM_NAME,
            "chain_protocol": "FS1-LINK",
            "signature_algorithm": "Ed25519",
            "public_key_fingerprint": pub_id["public_key_fingerprint"],
            "verification_module_loaded": security_integration.is_verification_available(),
            "tamper_module_loaded": security_integration.is_tamper_available(),
        }

    fastapi_app.include_router(auth.router)
    fastapi_app.include_router(stream.router)
    fastapi_app.include_router(chain.router)
    fastapi_app.include_router(verify.router)
    fastapi_app.include_router(tamper.router)
    fastapi_app.include_router(checkpoints.router)
    fastapi_app.include_router(upload.router)
    fastapi_app.include_router(investigations.router)
    fastapi_app.include_router(forensics.router)
    fastapi_app.include_router(devices.router)
    fastapi_app.include_router(sources.router)
    fastapi_app.include_router(signaling.router)
    fastapi_app.include_router(ws.router)

    return fastapi_app


app = create_app()
