"""Phase 5 backend security hardening, input validation, log redaction, rate limiting, and observability."""

from __future__ import annotations

import logging
import os
import re
import shutil
import sys
import threading
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Optional

# ---------------------------------------------------------------------------
# Secret redaction for logs and error diagnostics
# ---------------------------------------------------------------------------

_PEM_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.MULTILINE,
)
_PREF_TOKEN_RE = re.compile(
    r"\b(?:fshost|fsobs|rec|obsinv|wst|pair)_[A-Za-z0-9._-]{4,}\b"
)
_BEARER_RE = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{6,}", re.IGNORECASE)
_QUERY_SECRET_RE = re.compile(
    r"((?:token|reconnect_token|invite_token|host_secret|secret|password|private_key|authorization)=)([^&\s\"']+)",
    re.IGNORECASE,
)
_DATA_IMAGE_B64_RE = re.compile(
    r"(data:image/[a-zA-Z0-9.+-]+;base64,)[A-Za-z0-9+/=\s]{48,}"
)
_JSON_B64_FIELD_RE = re.compile(
    r'("(?:image_base64|private_key|private_pem|signing_key|secret)"\s*:\s*")([^"]{16,})(")',
    re.IGNORECASE,
)


def redact_text(value: str) -> str:
    """Redact private keys, capability tokens, bearer headers, and base64 image blobs."""
    if not value:
        return value
    text = _PEM_PRIVATE_KEY_RE.sub("[REDACTED_PRIVATE_KEY]", value)
    text = _PREF_TOKEN_RE.sub("[REDACTED_TOKEN]", text)
    text = _BEARER_RE.sub("Bearer [REDACTED_TOKEN]", text)
    text = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", text)
    text = _DATA_IMAGE_B64_RE.sub(r"\1[REDACTED_BASE64]", text)
    text = _JSON_B64_FIELD_RE.sub(r"\1[REDACTED]\3", text)
    return text


def _sanitize_arg(arg: Any) -> Any:
    if isinstance(arg, str):
        return redact_text(arg)
    if isinstance(arg, Mapping):
        sanitized: dict[Any, Any] = {}
        for k, v in arg.items():
            key_lower = str(k).lower()
            if any(
                sensitive in key_lower
                for sensitive in (
                    "private_key",
                    "private_pem",
                    "secret",
                    "password",
                    "token",
                    "authorization",
                    "cookie",
                    "image_base64",
                )
            ):
                sanitized[k] = "[REDACTED]"
            else:
                sanitized[k] = _sanitize_arg(v)
        return sanitized
    if isinstance(arg, tuple):
        return tuple(_sanitize_arg(item) for item in arg)
    if isinstance(arg, list):
        return [_sanitize_arg(item) for item in arg]
    return arg


class SecretRedactingFilter(logging.Filter):
    """Logging filter that strips secrets and private keys from log records."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str):
            record.msg = redact_text(record.msg)
        if record.args:
            record.args = _sanitize_arg(record.args)
        return True


def install_log_redaction() -> SecretRedactingFilter:
    """Attach SecretRedactingFilter once across root and framework loggers."""
    filt = SecretRedactingFilter()
    target_loggers = [
        logging.getLogger(),
        logging.getLogger("uvicorn"),
        logging.getLogger("uvicorn.error"),
        logging.getLogger("uvicorn.access"),
        logging.getLogger("fastapi"),
        logging.getLogger("sakshya"),
    ]
    for logger in target_loggers:
        if not any(isinstance(existing, SecretRedactingFilter) for existing in logger.filters):
            logger.addFilter(filt)
        for handler in logger.handlers:
            if not any(
                isinstance(existing, SecretRedactingFilter)
                for existing in handler.filters
            ):
                handler.addFilter(filt)
    return filt


# ---------------------------------------------------------------------------
# Filename, path containment, MIME, and payload validation
# ---------------------------------------------------------------------------

_SAFE_FILENAME_CHAR_RE = re.compile(r"[^A-Za-z0-9._-]+")
_MULTI_DOT_RE = re.compile(r"\.{2,}")

ALLOWED_VIDEO_MIME_TYPES: frozenset[str] = frozenset(
    {
        "",
        "video/mp4",
        "video/quicktime",
        "video/x-msvideo",
        "video/avi",
        "video/msvideo",
        "video/x-matroska",
        "video/webm",
        "application/octet-stream",
        "binary/octet-stream",
    }
)

_FORBIDDEN_FRAME_PREFIXES: tuple[bytes, ...] = (
    b"MZ",  # PE / Windows executable
    b"\x7fELF",  # ELF binary
    b"#!/",  # Unix script
    b"<html",
    b"<!doctype",
    b"<script",
    b"<?php",
    b"<?xml",
    b"<svg",
)


class PayloadTooLargeError(ValueError):
    """Raised when an upload or frame payload exceeds configured byte limits."""


def sanitize_filename(
    raw_name: Optional[str],
    fallback: str = "upload.mp4",
    max_len: int = 120,
) -> str:
    """Return a traversal-safe, control-character-free basename for storage and headers."""
    if not raw_name or not isinstance(raw_name, str):
        return fallback

    cleaned = raw_name.replace("\x00", "").replace("\\", "/")
    cleaned = "".join(ch for ch in cleaned if ord(ch) >= 32)
    basename = PurePosixPath(cleaned).name.strip()
    if not basename or basename in {".", ".."}:
        return fallback

    basename = _SAFE_FILENAME_CHAR_RE.sub("_", basename)
    basename = _MULTI_DOT_RE.sub(".", basename)
    basename = basename.strip("._- ")
    if not basename or basename in {".", ".."}:
        return fallback

    if len(basename) > max_len:
        suffix = PurePosixPath(basename).suffix[:12]
        stem_budget = max(1, max_len - len(suffix))
        stem = basename[: len(basename) - len(suffix)] if suffix else basename
        stem = stem[:stem_budget].rstrip("._- ") or "file"
        basename = f"{stem}{suffix}"

    return basename


def ensure_within_directory(base_dir: Path | str, target_path: Path | str) -> Path:
    """Resolve `target_path` and verify it lies inside `base_dir`."""
    base = Path(base_dir).resolve(strict=False)
    candidate = Path(target_path)
    if not candidate.is_absolute():
        candidate = base / candidate
    resolved = candidate.resolve(strict=False)
    try:
        resolved.relative_to(base)
    except ValueError as exc:
        raise ValueError(
            f"Path '{resolved.name}' escapes confined directory '{base.name}'."
        ) from exc
    return resolved


def validate_upload_mime_type(
    content_type: Optional[str],
    ext: str,
) -> tuple[bool, str]:
    """Validate declared upload Content-Type header (defense-in-depth alongside magic bytes)."""
    normalized = (content_type or "").split(";", 1)[0].strip().lower()
    if normalized in ALLOWED_VIDEO_MIME_TYPES:
        return True, ""
    if normalized.startswith("video/"):
        return True, ""
    return (
        False,
        f"Unsupported Content-Type '{normalized}' for video upload ({ext}).",
    )


def validate_frame_payload_bytes(
    raw_bytes: bytes,
    max_bytes: int = 8 * 1024 * 1024,
) -> None:
    """Validate decoded live camera frame bytes for size and forbidden executable/markup payloads."""
    if not raw_bytes:
        raise ValueError("Decoded frame payload is empty.")
    if len(raw_bytes) > max_bytes:
        raise PayloadTooLargeError(
            f"Decoded frame payload ({len(raw_bytes)} bytes) exceeds {max_bytes}-byte limit."
        )
    prefix = raw_bytes[:64].lstrip().lower()
    for bad in _FORBIDDEN_FRAME_PREFIXES:
        if prefix.startswith(bad.lower()):
            raise ValueError(
                "Decoded frame payload resembles executable or markup content and was rejected."
            )


# ---------------------------------------------------------------------------
# Sliding-window rate limiter
# ---------------------------------------------------------------------------

DEFAULT_RATE_LIMITS: dict[str, tuple[int, int]] = {
    # (max_requests, window_seconds)
    "auth": (180, 60),
    "upload": (60, 60),
    "ingest": (900, 60),
    "admin": (90, 60),
    "read": (1800, 60),
}


class SlidingWindowRateLimiter:
    """Thread-safe per-(bucket, client_ip) sliding-window rate limiter."""

    def __init__(
        self,
        enabled: bool = True,
        limits: Optional[dict[str, tuple[int, int]]] = None,
    ) -> None:
        self.enabled = enabled
        self.limits: dict[str, tuple[int, int]] = dict(limits or DEFAULT_RATE_LIMITS)
        self._lock = threading.Lock()
        self._events: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._calls = 0

    def classify_request(self, method: str, path: str) -> str:
        upper = method.upper()
        if path.startswith("/api/auth/") or path in {
            "/api/devices/pairing",
            "/api/system/observer-invite",
            "/api/system/observer-session",
        }:
            return "auth"
        if path.startswith("/api/videos/upload") or (
            path.startswith("/api/videos/") and path.endswith("/analyze")
        ):
            return "upload"
        if path.startswith("/api/devices/") and path.endswith("/frame"):
            return "ingest"
        if upper in {"POST", "PUT", "PATCH", "DELETE"} and (
            path.startswith("/api/tamper")
            or path.startswith("/api/system/backup")
            or path.startswith("/api/system/observer-session")
            or path.startswith("/api/settings")
            or path.startswith("/api/sources/")
        ):
            return "admin"
        return "read"

    def check(
        self,
        client_ip: str,
        bucket: str,
        now: Optional[float] = None,
    ) -> tuple[bool, int, dict[str, int]]:
        """Check whether `(bucket, client_ip)` may proceed; returns `(allowed, retry_after_sec, meta)`."""
        if not self.enabled:
            return True, 0, {"limit": 0, "remaining": 0, "reset": 0}

        max_req, window_sec = self.limits.get(bucket, self.limits["read"])
        ts = time.monotonic() if now is None else now
        cutoff = ts - window_sec
        key = (bucket, client_ip or "unknown")

        with self._lock:
            dq = self._events[key]
            while dq and dq[0] <= cutoff:
                dq.popleft()

            self._calls += 1
            if self._calls % 500 == 0:
                stale_keys = [
                    k
                    for k, events in self._events.items()
                    if not events or events[-1] <= ts - max(window_sec * 2, 120)
                ]
                for stale_k in stale_keys:
                    self._events.pop(stale_k, None)

            if len(dq) >= max_req:
                oldest = dq[0]
                retry_after = max(1, int((oldest + window_sec) - ts) + 1)
                return (
                    False,
                    retry_after,
                    {
                        "limit": max_req,
                        "remaining": 0,
                        "reset": retry_after,
                    },
                )

            dq.append(ts)
            remaining = max(0, max_req - len(dq))
            return (
                True,
                0,
                {
                    "limit": max_req,
                    "remaining": remaining,
                    "reset": window_sec,
                },
            )


# ---------------------------------------------------------------------------
# Structured runtime observability & resource diagnostics
# ---------------------------------------------------------------------------


def _utc_now_iso() -> str:
    return (
        datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


def _get_process_rss_bytes() -> Optional[int]:
    """Return real process resident memory in bytes when supported by the OS, else None."""
    try:
        if sys.platform.startswith("win"):
            import ctypes
            from ctypes import wintypes

            class _PROCESS_MEMORY_COUNTERS(ctypes.Structure):
                _fields_ = [
                    ("cb", wintypes.DWORD),
                    ("PageFaultCount", wintypes.DWORD),
                    ("PeakWorkingSetSize", ctypes.c_size_t),
                    ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t),
                    ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = _PROCESS_MEMORY_COUNTERS()
            counters.cb = ctypes.sizeof(counters)
            handle = ctypes.windll.kernel32.GetCurrentProcess()
            if ctypes.windll.psapi.GetProcessMemoryInfo(
                handle, ctypes.byref(counters), counters.cb
            ):
                return int(counters.WorkingSetSize)
            return None

        import resource  # type: ignore

        usage = resource.getrusage(resource.RUSAGE_SELF)
        rss = int(usage.ru_maxrss)
        if sys.platform == "darwin":
            return rss
        return rss * 1024
    except Exception:
        return None


def get_resource_snapshot(paths: Mapping[str, Path]) -> dict[str, Any]:
    """Collect real disk usage and process RSS without fabricating unsupported metrics."""
    disk_stats: dict[str, Any] = {}
    for label, path in paths.items():
        probe = Path(path)
        while not probe.exists() and probe.parent != probe:
            probe = probe.parent
        try:
            usage = shutil.disk_usage(probe)
            disk_stats[label] = {
                "path": str(Path(path)),
                "total_bytes": int(usage.total),
                "used_bytes": int(usage.used),
                "free_bytes": int(usage.free),
            }
        except Exception:
            disk_stats[label] = {
                "path": str(Path(path)),
                "available": False,
            }

    rss_bytes = _get_process_rss_bytes()
    return {
        "process_rss_bytes": rss_bytes,
        "process_rss_mb": round(rss_bytes / (1024 * 1024), 2)
        if rss_bytes is not None
        else None,
        "disk": disk_stats,
    }


class RuntimeTelemetry:
    """In-memory diagnostic counters and bounded redacted event trail."""

    def __init__(self, max_events: int = 200) -> None:
        self._lock = threading.Lock()
        self._started_at_utc = _utc_now_iso()
        self._counters: dict[str, int] = {
            "api_requests": 0,
            "api_errors_4xx": 0,
            "api_errors_5xx": 0,
            "rate_limit_blocks": 0,
            "auth_failures": 0,
            "video_processing_failures": 0,
            "stream_failures": 0,
            "verification_failures": 0,
            "database_errors": 0,
            "backup_operations": 0,
        }
        self._events: deque[dict[str, Any]] = deque(maxlen=max_events)
        self._logger = logging.getLogger("sakshya.security")

    def increment(self, counter: str, amount: int = 1) -> int:
        with self._lock:
            self._counters[counter] = self._counters.get(counter, 0) + amount
            return self._counters[counter]

    def record_event(
        self,
        *,
        category: str,
        code: str,
        message: str,
        severity: str = "WARNING",
        counter: Optional[str] = None,
        details: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        safe_message = redact_text(message)
        safe_details = _sanitize_arg(details or {})
        entry = {
            "timestamp_utc": _utc_now_iso(),
            "category": category,
            "severity": severity,
            "code": code,
            "message": safe_message,
            "details": safe_details,
        }
        with self._lock:
            if counter:
                self._counters[counter] = self._counters.get(counter, 0) + 1
            self._events.appendleft(entry)

        log_level = (
            logging.ERROR
            if severity in {"ERROR", "CRITICAL"}
            else logging.WARNING
            if severity == "WARNING"
            else logging.INFO
        )
        self._logger.log(
            log_level,
            "[%s] %s: %s | details=%s",
            category,
            code,
            safe_message,
            safe_details,
        )
        return entry

    def snapshot(self, limit: int = 25) -> dict[str, Any]:
        with self._lock:
            return {
                "started_at_utc": self._started_at_utc,
                "counters": dict(self._counters),
                "recent_events": list(self._events)[:limit],
            }
