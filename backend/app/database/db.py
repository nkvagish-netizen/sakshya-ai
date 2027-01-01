"""Thread-safe SQLite vault for FrameSeal frames, FS1-LINK chain, Ed25519 checkpoints,
derived crops, incidents, uploaded videos, and isolated tamper simulation overlays.

Security guarantee:
- Production tables (`chain_records`, `frame_blobs`, `signed_checkpoints`) are NEVER
  overwritten or mutated by tamper simulations or frame cropping.
- All 7 attack scenarios execute exclusively on isolated copy tables (`sim_*`).
"""

from __future__ import annotations

import base64
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import secrets
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any, Iterator, Optional

from app.config import (
    CHAIN_PROTOCOL,
    CHECKPOINT_INTERVAL,
    DB_PATH,
    DEFAULT_ENCODING,
    GENESIS_HASH,
)
from app.models.schemas import IntegrityStatus
from app.services.hashing import (
    build_chain_record,
    compute_chain_hash,
    compute_dhash,
    compute_frame_hash,
    compute_fs1_chain_hash,
    utc_now_iso,
)


class ClientHashMismatchError(PermissionError):
    """Raised when a client-supplied hash fails backend recomputation."""


class SequenceConflictError(PermissionError):
    """Raised when a duplicate sequence number submits conflicting bytes."""


def hash_token(raw_token: str) -> str:
    """Compute SHA-256 hex digest so bearer/reconnect/observer secrets are never stored in plaintext."""
    return hashlib.sha256(str(raw_token).encode("utf-8")).hexdigest()


class IntegrityDatabase:
    """Synchronized SQLite repository persisting original frame bytes, FS1-LINK chain, and checkpoints."""

    def __init__(
        self,
        db_path: Path | str = DB_PATH,
        *,
        signer: Optional[Any] = None,
        checkpoint_interval: int = CHECKPOINT_INTERVAL,
        telemetry: Optional[Any] = None,
    ) -> None:
        self.db_path = Path(db_path)
        self._signer = signer
        self._telemetry = telemetry
        self.checkpoint_interval = max(1, int(checkpoint_interval))
        self._lock = threading.RLock()
        self._init_db()

    def set_signer(self, signer: Any) -> None:
        with self._lock:
            self._signer = signer

    def set_telemetry(self, telemetry: Any) -> None:
        with self._lock:
            self._telemetry = telemetry

    @property
    def signer(self) -> Optional[Any]:
        return self._signer

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(
            str(self.db_path),
            timeout=30.0,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA journal_mode=WAL;")
            conn.execute("PRAGMA synchronous=NORMAL;")
            conn.execute("PRAGMA foreign_keys=OFF;")
            yield conn
            conn.commit()
        except Exception as exc:
            conn.rollback()
            if self._telemetry is not None:
                self._telemetry.record_event(
                    category="database",
                    code="DATABASE_ERROR",
                    message=f"SQLite transaction error on '{self.db_path.name}': {exc}",
                    severity="ERROR",
                    counter="database_errors",
                )
            raise
        finally:
            conn.close()

    def _ensure_column(
        self, conn: sqlite3.Connection, table: str, col: str, col_def: str
    ) -> None:
        existing = {
            row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()
        }
        if col not in existing:
            conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {col_def}")

    def _init_db(self) -> None:
        """Create/migrate tables without wiping any persisted production data."""
        with self._lock:
            self.db_path.parent.mkdir(parents=True, exist_ok=True)
            with self._connect() as conn:
                conn.executescript(
                    """
                    CREATE TABLE IF NOT EXISTS chain_records (
                        sequence_index INTEGER PRIMARY KEY,
                        frame_id INTEGER NOT NULL,
                        session_id TEXT NOT NULL DEFAULT 'default',
                        source_type TEXT NOT NULL DEFAULT 'webcam',
                        timestamp TEXT NOT NULL,
                        frame_hash TEXT NOT NULL,
                        dhash TEXT,
                        previous_hash TEXT NOT NULL,
                        chain_hash TEXT NOT NULL,
                        chain_protocol TEXT NOT NULL DEFAULT 'FS1-LINK',
                        checkpoint_id INTEGER,
                        byte_size INTEGER NOT NULL,
                        encoding TEXT NOT NULL DEFAULT 'image/jpeg'
                    );

                    CREATE INDEX IF NOT EXISTS idx_chain_records_frame_id
                        ON chain_records(frame_id);

                    CREATE TABLE IF NOT EXISTS frame_blobs (
                        frame_id INTEGER PRIMARY KEY,
                        frame_bytes BLOB NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS frame_thumbnails (
                        frame_id INTEGER PRIMARY KEY,
                        thumb_bytes BLOB NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS trusted_references (
                        reference_id TEXT PRIMARY KEY,
                        session_id TEXT NOT NULL,
                        upload_id TEXT,
                        filename TEXT NOT NULL,
                        file_sha256 TEXT,
                        extract_fps REAL NOT NULL DEFAULT 2.0,
                        max_frames INTEGER NOT NULL DEFAULT 40,
                        jpeg_quality INTEGER NOT NULL DEFAULT 85,
                        total_frames INTEGER NOT NULL DEFAULT 0,
                        checkpoints_count INTEGER NOT NULL DEFAULT 0,
                        chain_head TEXT,
                        created_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS verification_history (
                        job_id TEXT PRIMARY KEY,
                        upload_id TEXT,
                        filename TEXT NOT NULL,
                        mode TEXT NOT NULL,
                        verdict TEXT NOT NULL,
                        verified_frames INTEGER NOT NULL DEFAULT 0,
                        total_frames INTEGER NOT NULL DEFAULT 0,
                        affected_frames INTEGER NOT NULL DEFAULT 0,
                        first_affected_frame INTEGER,
                        reason TEXT,
                        reference_id TEXT,
                        duration_ms REAL NOT NULL DEFAULT 0.0,
                        created_at TEXT NOT NULL,
                        details_json TEXT NOT NULL DEFAULT '{}'
                    );

                    CREATE TABLE IF NOT EXISTS signed_checkpoints (
                        checkpoint_number INTEGER PRIMARY KEY,
                        session_id TEXT NOT NULL,
                        start_frame_id INTEGER NOT NULL,
                        end_frame_id INTEGER NOT NULL,
                        chain_head TEXT NOT NULL,
                        algorithm TEXT NOT NULL DEFAULT 'Ed25519',
                        key_id TEXT,
                        key_version INTEGER NOT NULL DEFAULT 1,
                        public_key_fingerprint TEXT NOT NULL,
                        signature_hex TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS sim_chain_records (
                        sequence_index INTEGER PRIMARY KEY,
                        frame_id INTEGER NOT NULL,
                        session_id TEXT NOT NULL DEFAULT 'default',
                        source_type TEXT NOT NULL DEFAULT 'webcam',
                        timestamp TEXT NOT NULL,
                        frame_hash TEXT NOT NULL,
                        dhash TEXT,
                        previous_hash TEXT NOT NULL,
                        chain_hash TEXT NOT NULL,
                        chain_protocol TEXT NOT NULL DEFAULT 'FS1-LINK',
                        checkpoint_id INTEGER,
                        byte_size INTEGER NOT NULL,
                        encoding TEXT NOT NULL DEFAULT 'image/jpeg'
                    );

                    CREATE TABLE IF NOT EXISTS sim_frame_blobs (
                        frame_id INTEGER PRIMARY KEY,
                        frame_bytes BLOB NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS sim_signed_checkpoints (
                        checkpoint_number INTEGER PRIMARY KEY,
                        session_id TEXT NOT NULL,
                        start_frame_id INTEGER NOT NULL,
                        end_frame_id INTEGER NOT NULL,
                        chain_head TEXT NOT NULL,
                        algorithm TEXT NOT NULL DEFAULT 'Ed25519',
                        key_id TEXT,
                        key_version INTEGER NOT NULL DEFAULT 1,
                        public_key_fingerprint TEXT NOT NULL,
                        signature_hex TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS checkpoint_verification_history (
                        verification_id TEXT PRIMARY KEY,
                        verified_at TEXT NOT NULL,
                        session_id TEXT,
                        total_checkpoints INTEGER NOT NULL DEFAULT 0,
                        all_signatures_valid INTEGER NOT NULL DEFAULT 1,
                        all_heads_consistent INTEGER NOT NULL DEFAULT 1,
                        key_id TEXT,
                        key_version INTEGER NOT NULL DEFAULT 1,
                        public_key_fingerprint TEXT,
                        summary TEXT NOT NULL DEFAULT '',
                        results_json TEXT NOT NULL DEFAULT '[]'
                    );

                    CREATE TABLE IF NOT EXISTS incidents (
                        incident_id TEXT PRIMARY KEY,
                        timestamp TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        frame_id INTEGER,
                        incident_type TEXT NOT NULL,
                        severity TEXT NOT NULL,
                        expected_hash TEXT,
                        actual_hash TEXT,
                        verification_result TEXT NOT NULL,
                        signature_status TEXT,
                        description TEXT NOT NULL,
                        details_json TEXT NOT NULL DEFAULT '{}'
                    );

                    CREATE TABLE IF NOT EXISTS derived_crops (
                        crop_id TEXT PRIMARY KEY,
                        frame_id INTEGER NOT NULL,
                        created_at TEXT NOT NULL,
                        file_path TEXT NOT NULL,
                        x INTEGER NOT NULL,
                        y INTEGER NOT NULL,
                        width INTEGER NOT NULL,
                        height INTEGER NOT NULL,
                        crop_hash TEXT NOT NULL,
                        label TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS uploaded_videos (
                        upload_id TEXT PRIMARY KEY,
                        filename TEXT NOT NULL,
                        file_path TEXT NOT NULL,
                        file_size_bytes INTEGER NOT NULL,
                        duration_sec REAL NOT NULL,
                        fps REAL NOT NULL,
                        total_frames INTEGER NOT NULL,
                        width INTEGER NOT NULL,
                        height INTEGER NOT NULL,
                        file_sha256 TEXT NOT NULL,
                        uploaded_at TEXT NOT NULL,
                        session_id TEXT,
                        investigation_id TEXT
                    );

                    CREATE TABLE IF NOT EXISTS investigations (
                        investigation_id TEXT PRIMARY KEY,
                        upload_id TEXT,
                        session_id TEXT,
                        source_id TEXT,
                        reference_id TEXT,
                        latest_job_id TEXT,
                        filename TEXT NOT NULL,
                        file_fingerprint TEXT,
                        file_size_bytes INTEGER NOT NULL DEFAULT 0,
                        media_metadata_json TEXT NOT NULL DEFAULT '{}',
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        processing_status TEXT NOT NULL DEFAULT 'UPLOADED',
                        current_stage TEXT NOT NULL DEFAULT 'file_validation',
                        pipeline_stages_json TEXT NOT NULL DEFAULT '[]',
                        progress_percent REAL NOT NULL DEFAULT 0.0,
                        frame_count INTEGER NOT NULL DEFAULT 0,
                        verified_frames INTEGER NOT NULL DEFAULT 0,
                        affected_frames INTEGER NOT NULL DEFAULT 0,
                        verification_status TEXT NOT NULL DEFAULT 'UNVERIFIABLE',
                        verdict TEXT,
                        failure_reason TEXT,
                        mode TEXT,
                        checkpoints_json TEXT NOT NULL DEFAULT '[]',
                        evidence_summary_json TEXT NOT NULL DEFAULT '{}'
                    );

                    CREATE INDEX IF NOT EXISTS idx_investigations_upload
                        ON investigations(upload_id);
                    CREATE INDEX IF NOT EXISTS idx_investigations_session
                        ON investigations(session_id);

                    CREATE TABLE IF NOT EXISTS system_state (
                        key TEXT PRIMARY KEY,
                        value TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS devices (
                        device_id TEXT PRIMARY KEY,
                        source_id TEXT,
                        channel_id TEXT,
                        device_name TEXT NOT NULL,
                        device_type TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'connected',
                        session_id TEXT,
                        reconnect_token TEXT,
                        session_expires_at TEXT,
                        last_error TEXT,
                        camera_facing TEXT,
                        disconnected_at TEXT,
                        fps REAL NOT NULL DEFAULT 0.0,
                        frame_count INTEGER NOT NULL DEFAULT 0,
                        last_heartbeat TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        metadata_json TEXT NOT NULL DEFAULT '{}'
                    );

                    CREATE TABLE IF NOT EXISTS pairing_sessions (
                        token TEXT PRIMARY KEY,
                        channel_id TEXT NOT NULL,
                        device_id TEXT NOT NULL,
                        source_id TEXT,
                        device_name TEXT NOT NULL,
                        status TEXT NOT NULL DEFAULT 'pending',
                        session_id TEXT,
                        reconnect_token TEXT,
                        expires_at TEXT NOT NULL,
                        session_expires_at TEXT,
                        paired_at TEXT,
                        created_at TEXT NOT NULL,
                        client_info_json TEXT NOT NULL DEFAULT '{}'
                    );

                    CREATE TABLE IF NOT EXISTS source_chains (
                        source_id TEXT PRIMARY KEY,
                        device_id TEXT NOT NULL,
                        device_name TEXT NOT NULL,
                        source_type TEXT NOT NULL,
                        session_id TEXT NOT NULL DEFAULT 'default',
                        status TEXT NOT NULL DEFAULT 'connected',
                        last_source_seq INTEGER NOT NULL DEFAULT 0,
                        expected_next_client_seq INTEGER NOT NULL DEFAULT 1,
                        highest_client_seq INTEGER NOT NULL DEFAULT 0,
                        chain_head TEXT NOT NULL,
                        latest_frame_id INTEGER,
                        latest_frame_hash TEXT,
                        latest_timestamp TEXT,
                        total_frames INTEGER NOT NULL DEFAULT 0,
                        valid_frames INTEGER NOT NULL DEFAULT 0,
                        compromised_frames INTEGER NOT NULL DEFAULT 0,
                        missing_seq_count INTEGER NOT NULL DEFAULT 0,
                        duplicate_count INTEGER NOT NULL DEFAULT 0,
                        delayed_count INTEGER NOT NULL DEFAULT 0,
                        verification_status TEXT NOT NULL DEFAULT 'EMPTY',
                        fps REAL NOT NULL DEFAULT 0.0,
                        last_heartbeat TEXT NOT NULL,
                        updated_at TEXT NOT NULL
                    );

                    CREATE TABLE IF NOT EXISTS auth_tokens (
                        token_id TEXT PRIMARY KEY,
                        role TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        label TEXT NOT NULL DEFAULT '',
                        token_hash TEXT,
                        invite_hash TEXT,
                        status TEXT NOT NULL DEFAULT 'pending',
                        expires_at TEXT NOT NULL,
                        invite_expires_at TEXT,
                        created_at TEXT NOT NULL,
                        claimed_at TEXT,
                        revoked_at TEXT,
                        last_seen_at TEXT,
                        metadata_json TEXT NOT NULL DEFAULT '{}'
                    );

                    CREATE INDEX IF NOT EXISTS idx_auth_tokens_hash
                        ON auth_tokens(token_hash);

                    CREATE TABLE IF NOT EXISTS ws_tickets (
                        ticket_hash TEXT PRIMARY KEY,
                        role TEXT NOT NULL,
                        session_id TEXT NOT NULL,
                        actor_id TEXT,
                        label TEXT NOT NULL DEFAULT '',
                        expires_at TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        used_at TEXT
                    );

                    CREATE TABLE IF NOT EXISTS live_sessions (
                        session_id TEXT PRIMARY KEY,
                        label TEXT NOT NULL DEFAULT 'Four-Device Live Demonstration',
                        status TEXT NOT NULL DEFAULT 'active',
                        investigation_id TEXT,
                        created_at TEXT NOT NULL,
                        ended_at TEXT
                    );

                    CREATE TABLE IF NOT EXISTS report_history (
                        report_id TEXT PRIMARY KEY,
                        investigation_id TEXT,
                        session_id TEXT,
                        source_id TEXT,
                        filename TEXT NOT NULL DEFAULT 'Unknown Source',
                        format TEXT NOT NULL,
                        summary_classification TEXT NOT NULL,
                        report_sha256 TEXT NOT NULL,
                        frame_count INTEGER NOT NULL DEFAULT 0,
                        checkpoint_count INTEGER NOT NULL DEFAULT 0,
                        created_by TEXT NOT NULL DEFAULT 'host',
                        created_at TEXT NOT NULL,
                        summary_json TEXT NOT NULL DEFAULT '{}'
                    );

                    CREATE TABLE IF NOT EXISTS evidence_audit_events (
                        event_id TEXT PRIMARY KEY,
                        investigation_id TEXT,
                        session_id TEXT,
                        report_id TEXT,
                        event_type TEXT NOT NULL,
                        actor TEXT NOT NULL DEFAULT 'system',
                        summary TEXT NOT NULL,
                        details_json TEXT NOT NULL DEFAULT '{}',
                        created_at TEXT NOT NULL
                    );

                    CREATE INDEX IF NOT EXISTS idx_audit_inv_sess
                        ON evidence_audit_events(investigation_id, session_id);
                    """
                )
                # Forward-migrate any older database schema cleanly
                for tbl in ("chain_records", "sim_chain_records"):
                    self._ensure_column(conn, tbl, "session_id", "TEXT NOT NULL DEFAULT 'default'")
                    self._ensure_column(conn, tbl, "source_type", "TEXT NOT NULL DEFAULT 'webcam'")
                    self._ensure_column(conn, tbl, "device_id", "TEXT NOT NULL DEFAULT 'dev_laptop_webcam'")
                    self._ensure_column(conn, tbl, "source_id", "TEXT")
                    self._ensure_column(conn, tbl, "source_seq", "INTEGER")
                    self._ensure_column(conn, tbl, "client_seq", "INTEGER")
                    self._ensure_column(conn, tbl, "source_previous_hash", "TEXT")
                    self._ensure_column(conn, tbl, "source_chain_hash", "TEXT")
                    self._ensure_column(conn, tbl, "ingestion_status", "TEXT NOT NULL DEFAULT 'ok'")
                    self._ensure_column(conn, tbl, "dhash", "TEXT")
                    self._ensure_column(conn, tbl, "chain_protocol", "TEXT NOT NULL DEFAULT 'FS1-LINK'")
                    self._ensure_column(conn, tbl, "checkpoint_id", "INTEGER")
                    self._ensure_column(conn, tbl, "media_timestamp_ms", "REAL")
                for col, col_def in (
                    ("source_id", "TEXT"),
                    ("channel_id", "TEXT"),
                    ("parent_session_id", "TEXT"),
                    ("investigation_id", "TEXT"),
                    ("reconnect_token", "TEXT"),
                    ("reconnect_token_hash", "TEXT"),
                    ("session_expires_at", "TEXT"),
                    ("last_error", "TEXT"),
                    ("camera_facing", "TEXT"),
                    ("disconnected_at", "TEXT"),
                ):
                    self._ensure_column(conn, "devices", col, col_def)
                for col, col_def in (
                    ("source_id", "TEXT"),
                    ("device_type", "TEXT NOT NULL DEFAULT 'mobile_camera'"),
                    ("parent_session_id", "TEXT"),
                    ("investigation_id", "TEXT"),
                    ("session_id", "TEXT"),
                    ("reconnect_token", "TEXT"),
                    ("reconnect_token_hash", "TEXT"),
                    ("session_expires_at", "TEXT"),
                    ("paired_at", "TEXT"),
                ):
                    self._ensure_column(conn, "pairing_sessions", col, col_def)
                self._ensure_column(conn, "uploaded_videos", "investigation_id", "TEXT")
                self._ensure_column(conn, "verification_history", "investigation_id", "TEXT")
                for tbl in ("signed_checkpoints", "sim_signed_checkpoints"):
                    self._ensure_column(conn, tbl, "key_id", "TEXT")
                    self._ensure_column(conn, tbl, "key_version", "INTEGER NOT NULL DEFAULT 1")
                self._ensure_default_devices(conn)
                self._ensure_default_state(conn)

    def _ensure_default_devices(self, conn: sqlite3.Connection) -> None:
        now = utc_now_iso()
        conn.execute(
            """
            INSERT OR IGNORE INTO devices (
                device_id, source_id, channel_id, device_name, device_type, status, session_id, fps, frame_count, last_heartbeat, created_at, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "dev_laptop_webcam",
                "src_laptop_webcam",
                None,
                "Laptop Primary Camera",
                "laptop_webcam",
                "connected",
                "default",
                0.0,
                0,
                now,
                now,
                '{"resolution": "1280x720", "location": "Local Console"}',
            ),
        )
        conn.execute(
            "UPDATE devices SET source_id = COALESCE(source_id, 'src_laptop_webcam') WHERE device_id = 'dev_laptop_webcam'"
        )

    def _ensure_default_state(self, conn: sqlite3.Connection) -> None:
        count = conn.execute("SELECT COUNT(*) FROM chain_records").fetchone()[0]
        default_status = (
            IntegrityStatus.EMPTY.value if count == 0 else IntegrityStatus.INTACT.value
        )
        defaults = {
            "integrity_status": default_status,
            "tamper_active": "0",
            "active_tamper_count": "0",
            "snapshot_available": "0",
            "sim_stream_cut": "0",
            "valid_records": str(count),
            "compromised_records": "0",
            "active_session_id": "default",
            "demo_session_id": f"demo_{uuid.uuid4().hex[:10]}",
            "demo_session_status": "active",
            "demo_session_label": "Four-Device Live Demonstration",
            "demo_session_created_at": utc_now_iso(),
            "strict_host_auth": "0",
        }
        for key, value in defaults.items():
            conn.execute(
                "INSERT OR IGNORE INTO system_state (key, value) VALUES (?, ?)",
                (key, value),
            )
        demo_id = self._get_state_value(conn, "demo_session_id", defaults["demo_session_id"])
        demo_label = self._get_state_value(conn, "demo_session_label", defaults["demo_session_label"])
        demo_status = self._get_state_value(conn, "demo_session_status", "active")
        demo_created = self._get_state_value(conn, "demo_session_created_at", defaults["demo_session_created_at"])
        conn.execute(
            """
            INSERT OR IGNORE INTO live_sessions (session_id, label, status, investigation_id, created_at, ended_at)
            VALUES (?, ?, ?, NULL, ?, NULL)
            """,
            (demo_id, demo_label, demo_status, demo_created),
        )

        current_status = self._get_state_value(conn, "integrity_status", default_status)
        if count == 0 and current_status != IntegrityStatus.EMPTY.value:
            self._set_state_value(conn, "integrity_status", IntegrityStatus.EMPTY.value)
            self._set_state_value(conn, "valid_records", "0")
            self._set_state_value(conn, "compromised_records", "0")
        elif count > 0 and current_status == IntegrityStatus.EMPTY.value:
            self._set_state_value(conn, "integrity_status", IntegrityStatus.INTACT.value)
            self._set_state_value(conn, "valid_records", str(count))
            self._set_state_value(conn, "compromised_records", "0")

    @staticmethod
    def _get_state_value(conn: sqlite3.Connection, key: str, default: str) -> str:
        row = conn.execute(
            "SELECT value FROM system_state WHERE key = ?", (key,)
        ).fetchone()
        return row["value"] if row is not None else default

    @staticmethod
    def _set_state_value(conn: sqlite3.Connection, key: str, value: str) -> None:
        conn.execute(
            """
            INSERT INTO system_state (key, value) VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, value),
        )

    def _is_simulation_active(self, conn: sqlite3.Connection) -> bool:
        return (
            self._get_state_value(conn, "tamper_active", "0") == "1"
            and self._get_state_value(conn, "snapshot_available", "0") == "1"
        )

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> dict[str, Any]:
        keys = row.keys()
        fid = int(row["frame_id"])
        return {
            "sequence_index": int(row["sequence_index"]),
            "frame_id": fid,
            "seq": fid,
            "session_id": str(row["session_id"]) if "session_id" in keys and row["session_id"] else "default",
            "source_type": str(row["source_type"]) if "source_type" in keys and row["source_type"] else "webcam",
            "device_id": str(row["device_id"]) if "device_id" in keys and row["device_id"] else "dev_laptop_webcam",
            "source_id": str(row["source_id"]) if "source_id" in keys and row["source_id"] else None,
            "source_seq": int(row["source_seq"]) if "source_seq" in keys and row["source_seq"] is not None else None,
            "client_seq": int(row["client_seq"]) if "client_seq" in keys and row["client_seq"] is not None else None,
            "timestamp": str(row["timestamp"]),
            "frame_hash": str(row["frame_hash"]),
            "dhash": str(row["dhash"]) if "dhash" in keys and row["dhash"] is not None else None,
            "previous_hash": str(row["previous_hash"]),
            "chain_hash": str(row["chain_hash"]),
            "source_previous_hash": str(row["source_previous_hash"]) if "source_previous_hash" in keys and row["source_previous_hash"] else None,
            "source_chain_hash": str(row["source_chain_hash"]) if "source_chain_hash" in keys and row["source_chain_hash"] else None,
            "ingestion_status": str(row["ingestion_status"]) if "ingestion_status" in keys and row["ingestion_status"] else "ok",
            "chain_protocol": str(row["chain_protocol"]) if "chain_protocol" in keys and row["chain_protocol"] else CHAIN_PROTOCOL,
            "checkpoint_id": int(row["checkpoint_id"]) if "checkpoint_id" in keys and row["checkpoint_id"] is not None else None,
            "byte_size": int(row["byte_size"]),
            "encoding": str(row["encoding"]),
            "media_timestamp_ms": (
                float(row["media_timestamp_ms"])
                if "media_timestamp_ms" in keys and row["media_timestamp_ms"] is not None
                else None
            ),
        }

    # ------------------------------------------------------------------
    # FrameSeal 2.0 Device & Pairing Methods
    # ------------------------------------------------------------------

    @staticmethod
    def _verify_device_secret(row_or_dict: Any, provided_token: Optional[str]) -> bool:
        if not provided_token:
            return False
        if isinstance(row_or_dict, sqlite3.Row):
            keys = set(row_or_dict.keys())
            tok_hash = row_or_dict["reconnect_token_hash"] if "reconnect_token_hash" in keys else None
            tok_legacy = row_or_dict["reconnect_token"] if "reconnect_token" in keys else None
        else:
            tok_hash = row_or_dict.get("reconnect_token_hash")
            tok_legacy = row_or_dict.get("reconnect_token")

        if tok_hash:
            return secrets.compare_digest(hash_token(provided_token), str(tok_hash))
        if tok_legacy:
            return secrets.compare_digest(str(provided_token), str(tok_legacy))
        return False

    @staticmethod
    def _row_to_device(row: sqlite3.Row, *, include_secret: bool = False) -> dict[str, Any]:
        keys = row.keys()
        meta = {}
        try:
            meta = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
        except Exception:
            pass
        item: dict[str, Any] = {
            "device_id": row["device_id"],
            "source_id": row["source_id"] if "source_id" in keys else None,
            "channel_id": row["channel_id"] if "channel_id" in keys else None,
            "device_name": row["device_name"],
            "device_type": row["device_type"],
            "status": row["status"],
            "session_id": row["session_id"],
            "parent_session_id": row["parent_session_id"] if "parent_session_id" in keys else None,
            "investigation_id": row["investigation_id"] if "investigation_id" in keys else None,
            "origin_assurance": "LIVE_CAPTURE_SESSION_BOUND",
            "fps": float(row["fps"]),
            "frame_count": int(row["frame_count"]),
            "last_heartbeat": row["last_heartbeat"],
            "created_at": row["created_at"],
            "session_expires_at": row["session_expires_at"] if "session_expires_at" in keys else None,
            "last_error": row["last_error"] if "last_error" in keys else None,
            "camera_facing": row["camera_facing"] if "camera_facing" in keys else None,
            "metadata": meta,
        }
        if include_secret:
            if "reconnect_token_hash" in keys and row["reconnect_token_hash"]:
                item["reconnect_token_hash"] = row["reconnect_token_hash"]
            if "reconnect_token" in keys and row["reconnect_token"]:
                item["reconnect_token"] = row["reconnect_token"]
        return item

    def list_devices(self, *, run_cleanup: bool = True) -> list[dict[str, Any]]:
        if run_cleanup:
            self.cleanup_sessions(purge_disconnected=False)
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM devices ORDER BY created_at ASC"
            ).fetchall()
            return [self._row_to_device(r) for r in rows]

    def get_device(self, device_id: str, *, include_secret: bool = False) -> Optional[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM devices WHERE device_id = ?", (device_id,)
            ).fetchone()
            if not row:
                return None
            return self._row_to_device(row, include_secret=include_secret)

    def get_device_sessions_map(self) -> dict[str, str]:
        with self._lock, self._connect() as conn:
            sessions: dict[str, str] = {}
            try:
                sc_rows = conn.execute(
                    """
                    SELECT device_id, session_id FROM source_chains
                    WHERE device_id IS NOT NULL AND device_id != ''
                      AND session_id IS NOT NULL AND session_id != ''
                    """
                ).fetchall()
                for r in sc_rows:
                    sessions[str(r["device_id"])] = str(r["session_id"])
            except Exception:
                pass
            rows = conn.execute(
                """
                SELECT device_id, session_id FROM devices
                WHERE device_type IN ('mobile_camera', 'browser_camera', 'laptop_camera')
                  AND session_id IS NOT NULL AND session_id != ''
                """
            ).fetchall()
            for r in rows:
                sessions[str(r["device_id"])] = str(r["session_id"])
            return sessions

    def register_device(
        self,
        device_id: str,
        device_name: str,
        device_type: str = "mobile_camera",
        status: str = "connected",
        session_id: Optional[str] = None,
        source_id: Optional[str] = None,
        channel_id: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        now = utc_now_iso()
        meta_json = json.dumps(metadata or {})
        resolved_source = source_id or f"src_{uuid.uuid4().hex[:10]}"
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO devices (
                    device_id, source_id, channel_id, device_name, device_type, status, session_id, fps, frame_count, last_heartbeat, created_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 0.0, 0, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    device_name = excluded.device_name,
                    status = excluded.status,
                    source_id = COALESCE(devices.source_id, excluded.source_id),
                    channel_id = COALESCE(excluded.channel_id, devices.channel_id),
                    session_id = COALESCE(excluded.session_id, devices.session_id),
                    last_heartbeat = excluded.last_heartbeat,
                    metadata_json = excluded.metadata_json
                """,
                (device_id, resolved_source, channel_id, device_name, device_type, status, session_id, now, now, meta_json),
            )
        return self.get_device(device_id) or {}

    def update_device_heartbeat(
        self,
        device_id: str,
        fps: float = 0.0,
        frame_count: Optional[int] = None,
        latency_ms: Optional[float] = None,
    ) -> bool:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT metadata_json FROM devices WHERE device_id = ? AND status NOT IN ('disconnected', 'expired')",
                (device_id,),
            ).fetchone()
            if not row:
                return False
            meta_json = row["metadata_json"] or "{}"
            if latency_ms is not None:
                try:
                    meta = json.loads(meta_json)
                except Exception:
                    meta = {}
                meta["latency_ms"] = round(float(latency_ms), 2)
                meta_json = json.dumps(meta)

            if frame_count is not None:
                cur = conn.execute(
                    """
                    UPDATE devices
                    SET last_heartbeat = ?, fps = ?, frame_count = ?, metadata_json = ?,
                        status = CASE WHEN status = 'reconnecting' THEN 'streaming' ELSE status END
                    WHERE device_id = ? AND status NOT IN ('disconnected', 'expired')
                    """,
                    (now, fps, frame_count, meta_json, device_id),
                )
            else:
                cur = conn.execute(
                    """
                    UPDATE devices
                    SET last_heartbeat = ?, fps = ?, metadata_json = ?,
                        status = CASE WHEN status = 'reconnecting' THEN 'streaming' ELSE status END
                    WHERE device_id = ? AND status NOT IN ('disconnected', 'expired')
                    """,
                    (now, fps, meta_json, device_id),
                )
            return cur.rowcount > 0

    def update_device_state(
        self,
        device_id: str,
        *,
        status: str,
        last_error: Optional[str] = None,
        camera_facing: Optional[str] = None,
        metadata_updates: Optional[dict[str, Any]] = None,
        reconnect_token: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
            if not row:
                return None
            if row["status"] in ("disconnected", "expired"):
                return None
            keys = set(row.keys())
            has_secret = bool(
                ("reconnect_token_hash" in keys and row["reconnect_token_hash"])
                or ("reconnect_token" in keys and row["reconnect_token"])
            )
            if reconnect_token is not None and has_secret and not self._verify_device_secret(row, reconnect_token):
                raise PermissionError("Invalid reconnect_token for device state update.")

            meta = {}
            try:
                meta = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
            except Exception:
                pass
            if metadata_updates:
                meta.update(metadata_updates)

            cleared_error = None if status in ("streaming", "connected", "paused") else last_error
            if last_error is not None and status in ("permission_denied", "camera_error", "reconnecting"):
                cleared_error = last_error

            conn.execute(
                """
                UPDATE devices
                SET status = ?,
                    last_heartbeat = ?,
                    last_error = ?,
                    camera_facing = COALESCE(?, camera_facing),
                    metadata_json = ?
                WHERE device_id = ?
                """,
                (status, now, cleared_error, camera_facing, json.dumps(meta), device_id),
            )
            updated = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
            return self._row_to_device(updated) if updated else None

    def set_device_status(self, device_id: str, status: str) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                "UPDATE devices SET status = ? WHERE device_id = ?",
                (status, device_id),
            )
            return cur.rowcount > 0

    def count_active_remote_cameras(self) -> int:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT COUNT(*) FROM devices
                WHERE device_type IN ('mobile_camera', 'browser_camera', 'laptop_camera')
                  AND status NOT IN ('disconnected', 'expired')
                """
            ).fetchone()
            return int(row[0] or 0)

    def create_pairing_session(
        self,
        device_name: str = "Mobile Camera",
        ttl_seconds: int = 300,
        *,
        device_type: str = "mobile_camera",
        parent_session_id: Optional[str] = None,
        investigation_id: Optional[str] = None,
    ) -> dict[str, Any]:
        token = f"pair_{secrets.token_urlsafe(18)}"
        channel_id = f"chan_{uuid.uuid4().hex[:12]}"
        device_id = f"dev_{'browser' if device_type == 'browser_camera' else 'mobile'}_{uuid.uuid4().hex[:8]}"
        source_id = f"src_{uuid.uuid4().hex[:10]}"
        now = datetime.now(timezone.utc)
        expires_at = (now + timedelta(seconds=ttl_seconds)).isoformat()
        now_str = now.isoformat()
        resolved_type = (
            device_type
            if device_type in ("mobile_camera", "browser_camera", "laptop_camera")
            else "mobile_camera"
        )

        with self._lock, self._connect() as conn:
            active_demo = parent_session_id or self._get_state_value(conn, "demo_session_id", "demo_default")
            conn.execute(
                """
                INSERT INTO pairing_sessions (
                    token, channel_id, device_id, source_id, device_name, device_type,
                    parent_session_id, investigation_id, status, expires_at, created_at, client_info_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, '{}')
                """,
                (
                    token,
                    channel_id,
                    device_id,
                    source_id,
                    device_name,
                    resolved_type,
                    active_demo,
                    investigation_id,
                    expires_at,
                    now_str,
                ),
            )
            # Pre-register pending device placeholder (automatically cleaned if QR expires un-scanned)
            conn.execute(
                """
                INSERT OR IGNORE INTO devices (
                    device_id, source_id, channel_id, device_name, device_type, status, session_id,
                    parent_session_id, investigation_id, fps, frame_count, last_heartbeat, created_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, 'idle', NULL, ?, ?, 0.0, 0, ?, ?, '{}')
                """,
                (
                    device_id,
                    source_id,
                    channel_id,
                    device_name,
                    resolved_type,
                    active_demo,
                    investigation_id,
                    now_str,
                    now_str,
                ),
            )

        return {
            "token": token,
            "channel_id": channel_id,
            "device_id": device_id,
            "source_id": source_id,
            "device_name": device_name,
            "device_type": resolved_type,
            "parent_session_id": active_demo,
            "investigation_id": investigation_id,
            "expires_at": expires_at,
            "expires_in_sec": ttl_seconds,
            "status": "pending",
        }

    def get_pairing_session(self, token: str) -> Optional[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM pairing_sessions WHERE token = ?", (token,)
            ).fetchone()
            if not row:
                return None
            now_dt = datetime.now(timezone.utc)
            now_iso = now_dt.isoformat()
            status = row["status"]
            try:
                exp_dt = datetime.fromisoformat(row["expires_at"])
                if exp_dt.tzinfo is None:
                    exp_dt = exp_dt.replace(tzinfo=timezone.utc)
            except Exception:
                exp_dt = now_dt
            remaining_sec = max(0, int((exp_dt - now_dt).total_seconds()))

            if status == "pending" and row["expires_at"] <= now_iso:
                status = "expired"
                remaining_sec = 0
                conn.execute(
                    "UPDATE pairing_sessions SET status = 'expired' WHERE token = ?",
                    (token,),
                )
                conn.execute(
                    "DELETE FROM devices WHERE device_id = ? AND status = 'idle' AND frame_count = 0",
                    (row["device_id"],),
                )

            client_info = {}
            try:
                client_info = json.loads(row["client_info_json"]) if row["client_info_json"] else {}
            except Exception:
                pass

            keys = row.keys()
            return {
                "token": row["token"],
                "channel_id": row["channel_id"],
                "device_id": row["device_id"],
                "source_id": row["source_id"] if "source_id" in keys else None,
                "device_name": row["device_name"],
                "device_type": row["device_type"] if "device_type" in keys and row["device_type"] else "mobile_camera",
                "parent_session_id": row["parent_session_id"] if "parent_session_id" in keys else None,
                "investigation_id": row["investigation_id"] if "investigation_id" in keys else None,
                "status": status,
                "expires_at": row["expires_at"],
                "expires_in_sec": remaining_sec,
                "created_at": row["created_at"],
                "session_id": row["session_id"] if "session_id" in keys else None,
                "client_info": client_info,
            }

    def complete_pairing(
        self,
        token: str,
        device_name: Optional[str] = None,
        client_info: Optional[dict[str, Any]] = None,
        camera_facing: Optional[str] = None,
        session_ttl_seconds: int = 3600,
    ) -> Optional[dict[str, Any]]:
        session = self.get_pairing_session(token)
        if not session or session["status"] != "pending":
            return None

        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        session_expires_at = (now_dt + timedelta(seconds=session_ttl_seconds)).isoformat()
        final_name = device_name or session["device_name"]
        client_info_json = json.dumps(client_info or {})
        session_id = f"mob_{uuid.uuid4().hex[:10]}"
        reconnect_token = f"rec_{secrets.token_urlsafe(24)}"
        reconnect_hash = hash_token(reconnect_token)
        source_id = session.get("source_id") or f"src_{uuid.uuid4().hex[:10]}"
        device_type = session.get("device_type") or "mobile_camera"
        parent_session_id = session.get("parent_session_id")
        investigation_id = session.get("investigation_id")

        with self._lock, self._connect() as conn:
            if not parent_session_id:
                parent_session_id = self._get_state_value(conn, "demo_session_id", "demo_default")
            conn.execute(
                """
                UPDATE pairing_sessions
                SET status = 'paired', device_name = ?, session_id = ?, reconnect_token = NULL,
                    reconnect_token_hash = ?, session_expires_at = ?, paired_at = ?, client_info_json = ?
                WHERE token = ? AND status = 'pending'
                """,
                (final_name, session_id, reconnect_hash, session_expires_at, now, client_info_json, token),
            )
            conn.execute(
                """
                INSERT INTO devices (
                    device_id, source_id, channel_id, device_name, device_type, status, session_id,
                    parent_session_id, investigation_id, reconnect_token, reconnect_token_hash,
                    session_expires_at, last_error, camera_facing, disconnected_at,
                    fps, frame_count, last_heartbeat, created_at, metadata_json
                ) VALUES (?, ?, ?, ?, ?, 'connected', ?, ?, ?, NULL, ?, ?, NULL, ?, NULL, 0.0, 0, ?, ?, ?)
                ON CONFLICT(device_id) DO UPDATE SET
                    status = 'connected',
                    device_name = excluded.device_name,
                    device_type = excluded.device_type,
                    source_id = COALESCE(devices.source_id, excluded.source_id),
                    channel_id = excluded.channel_id,
                    session_id = excluded.session_id,
                    parent_session_id = COALESCE(devices.parent_session_id, excluded.parent_session_id),
                    investigation_id = COALESCE(devices.investigation_id, excluded.investigation_id),
                    reconnect_token = NULL,
                    reconnect_token_hash = excluded.reconnect_token_hash,
                    session_expires_at = excluded.session_expires_at,
                    last_error = NULL,
                    camera_facing = COALESCE(excluded.camera_facing, devices.camera_facing),
                    disconnected_at = NULL,
                    last_heartbeat = excluded.last_heartbeat,
                    metadata_json = excluded.metadata_json
                """,
                (
                    session["device_id"],
                    source_id,
                    session["channel_id"],
                    final_name,
                    device_type,
                    session_id,
                    parent_session_id,
                    investigation_id,
                    reconnect_hash,
                    session_expires_at,
                    camera_facing,
                    now,
                    now,
                    client_info_json,
                ),
            )
            current_active = self._get_state_value(conn, "active_session_id", "default")
            if current_active == "default":
                self._set_state_value(conn, "active_session_id", str(session_id))

        session["status"] = "paired"
        session["device_name"] = final_name
        session["device_type"] = device_type
        session["source_id"] = source_id
        session["session_id"] = session_id
        session["parent_session_id"] = parent_session_id
        session["investigation_id"] = investigation_id
        session["origin_assurance"] = "LIVE_CAPTURE_SESSION_BOUND"
        session["reconnect_token"] = reconnect_token
        session["session_expires_at"] = session_expires_at
        return session

    def reconnect_device(
        self,
        device_id: str,
        reconnect_token: str,
        *,
        device_name: Optional[str] = None,
        client_info: Optional[dict[str, Any]] = None,
        session_ttl_seconds: int = 3600,
    ) -> tuple[str, Optional[dict[str, Any]]]:
        """Re-authenticate an already-paired mobile node after temporary network drop."""
        if not reconnect_token:
            return "INVALID_TOKEN", None

        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
            if not row:
                return "NOT_FOUND", None
            if row["status"] == "disconnected":
                return "DISCONNECTED", None
            keys = set(row.keys())
            has_secret = bool(
                ("reconnect_token_hash" in keys and row["reconnect_token_hash"])
                or ("reconnect_token" in keys and row["reconnect_token"])
            )
            if not has_secret or not self._verify_device_secret(row, reconnect_token):
                return "INVALID_TOKEN", None

            now_dt = datetime.now(timezone.utc)
            now_iso = now_dt.isoformat()
            exp_iso = row["session_expires_at"] if "session_expires_at" in keys else None
            if exp_iso and exp_iso <= now_iso:
                conn.execute(
                    "UPDATE devices SET status = 'expired', reconnect_token = NULL, reconnect_token_hash = NULL WHERE device_id = ?",
                    (device_id,),
                )
                return "EXPIRED", None

            new_exp = (now_dt + timedelta(seconds=session_ttl_seconds)).isoformat()
            final_name = device_name or row["device_name"]
            meta = {}
            try:
                meta = json.loads(row["metadata_json"]) if row["metadata_json"] else {}
            except Exception:
                pass
            if client_info:
                meta.update(client_info)

            conn.execute(
                """
                UPDATE devices
                SET status = 'connected',
                    device_name = ?,
                    last_heartbeat = ?,
                    session_expires_at = ?,
                    last_error = NULL,
                    metadata_json = ?
                WHERE device_id = ?
                """,
                (final_name, now_iso, new_exp, json.dumps(meta), device_id),
            )
            updated = conn.execute("SELECT * FROM devices WHERE device_id = ?", (device_id,)).fetchone()
            return "OK", (self._row_to_device(updated) if updated else None)

    def disconnect_device(self, device_id: str, *, purge: bool = False) -> Optional[str]:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT channel_id FROM devices WHERE device_id = ?", (device_id,)).fetchone()
            if not row:
                return None
            channel_id = row["channel_id"]
            if purge and device_id != "dev_laptop_webcam":
                conn.execute("DELETE FROM pairing_sessions WHERE device_id = ?", (device_id,))
                conn.execute("DELETE FROM devices WHERE device_id = ?", (device_id,))
            else:
                conn.execute(
                    """
                    UPDATE devices
                    SET status = 'disconnected',
                        reconnect_token = NULL,
                        reconnect_token_hash = NULL,
                        disconnected_at = ?,
                        fps = 0.0
                    WHERE device_id = ?
                    """,
                    (now, device_id),
                )
                conn.execute(
                    """
                    UPDATE pairing_sessions
                    SET status = 'disconnected', reconnect_token = NULL, reconnect_token_hash = NULL
                    WHERE device_id = ?
                    """,
                    (device_id,),
                )
            return channel_id

    def validate_channel_access(
        self,
        channel_id: str,
        *,
        role: str = "receiver",
        token: Optional[str] = None,
    ) -> tuple[bool, str, Optional[str]]:
        """Validate WebRTC signaling channel existence, expiry, and sender token isolation."""
        with self._lock, self._connect() as conn:
            dev = conn.execute("SELECT * FROM devices WHERE channel_id = ?", (channel_id,)).fetchone()
            sess = conn.execute(
                "SELECT * FROM pairing_sessions WHERE channel_id = ? ORDER BY created_at DESC LIMIT 1",
                (channel_id,),
            ).fetchone()
            if not dev and not sess:
                return False, "Signaling channel not found.", None

            now_iso = datetime.now(timezone.utc).isoformat()
            if dev:
                if dev["status"] in ("disconnected", "expired"):
                    return False, f"Device session is {dev['status']}.", None
                exp = dev["session_expires_at"]
                if exp and exp <= now_iso:
                    return False, "Device session has expired.", None

            if role == "sender":
                sender_ok = False
                if token:
                    if dev and self._verify_device_secret(dev, token):
                        sender_ok = True
                    elif sess and sess["status"] in ("pending", "paired") and sess["token"]:
                        sender_ok = secrets.compare_digest(token, str(sess["token"]))
                if not sender_ok:
                    return False, "Sender token invalid or unauthorized for this signaling channel.", None

            device_id = str(dev["device_id"]) if dev else (str(sess["device_id"]) if sess else None)
            return True, "ok", device_id

    def cleanup_sessions(
        self,
        *,
        stale_heartbeat_sec: int = 20,
        stale_disconnect_sec: int = 60,
        purge_disconnected: bool = False,
    ) -> dict[str, Any]:
        """Expire old pairing tokens, mark dropped streams, and clean up disconnected sessions."""
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        stale_hb_cutoff = (now_dt - timedelta(seconds=stale_heartbeat_sec)).isoformat()
        stale_dc_cutoff = (now_dt - timedelta(seconds=stale_disconnect_sec)).isoformat()

        expired_tokens = 0
        removed_idle_placeholders = 0
        marked_reconnecting: list[str] = []
        marked_disconnected: list[dict[str, Optional[str]]] = []
        purged_devices = 0

        with self._lock, self._connect() as conn:
            # 1. Expire pending pairing QR tokens past TTL and remove un-scanned placeholders
            expired_rows = conn.execute(
                "SELECT token, device_id FROM pairing_sessions WHERE status = 'pending' AND expires_at <= ?",
                (now_iso,),
            ).fetchall()
            if expired_rows:
                expired_tokens = len(expired_rows)
                conn.execute(
                    "UPDATE pairing_sessions SET status = 'expired' WHERE status = 'pending' AND expires_at <= ?",
                    (now_iso,),
                )
                for er in expired_rows:
                    cur = conn.execute(
                        "DELETE FROM devices WHERE device_id = ? AND status = 'idle' AND frame_count = 0",
                        (er["device_id"],),
                    )
                    removed_idle_placeholders += int(cur.rowcount or 0)

            # 2. Expire mobile sessions past session_expires_at
            exp_devs = conn.execute(
                """
                SELECT device_id, channel_id FROM devices
                WHERE device_type IN ('mobile_camera', 'browser_camera', 'laptop_camera')
                  AND status NOT IN ('disconnected', 'expired')
                  AND session_expires_at IS NOT NULL
                  AND session_expires_at <= ?
                """,
                (now_iso,),
            ).fetchall()
            for ed in exp_devs:
                conn.execute(
                    "UPDATE devices SET status = 'expired', reconnect_token = NULL, reconnect_token_hash = NULL, fps = 0.0 WHERE device_id = ?",
                    (ed["device_id"],),
                )
                conn.execute(
                    "UPDATE pairing_sessions SET status = 'expired', reconnect_token = NULL, reconnect_token_hash = NULL WHERE device_id = ?",
                    (ed["device_id"],),
                )
                marked_disconnected.append({"device_id": ed["device_id"], "channel_id": ed["channel_id"], "reason": "expired"})

            # 3. Handle stale heartbeats: streaming -> reconnecting -> disconnected
            drop_devs = conn.execute(
                """
                SELECT device_id, channel_id, status, last_heartbeat FROM devices
                WHERE device_type IN ('mobile_camera', 'browser_camera', 'laptop_camera')
                  AND status IN ('streaming', 'connected', 'reconnecting')
                """
            ).fetchall()
            for dd in drop_devs:
                hb = str(dd["last_heartbeat"] or "")
                if dd["status"] in ("streaming", "connected") and hb < stale_hb_cutoff:
                    conn.execute(
                        "UPDATE devices SET status = 'reconnecting', fps = 0.0 WHERE device_id = ?",
                        (dd["device_id"],),
                    )
                    marked_reconnecting.append(dd["device_id"])
                elif dd["status"] == "reconnecting" and hb < stale_dc_cutoff:
                    conn.execute(
                        "UPDATE devices SET status = 'disconnected', reconnect_token = NULL, reconnect_token_hash = NULL, disconnected_at = ?, fps = 0.0 WHERE device_id = ?",
                        (now_iso, dd["device_id"]),
                    )
                    conn.execute(
                        "UPDATE pairing_sessions SET status = 'disconnected', reconnect_token = NULL, reconnect_token_hash = NULL WHERE device_id = ?",
                        (dd["device_id"],),
                    )
                    marked_disconnected.append({"device_id": dd["device_id"], "channel_id": dd["channel_id"], "reason": "heartbeat_timeout"})

            # 3b. Mark expired auth tokens and purge expired/used WS tickets
            conn.execute(
                """
                UPDATE auth_tokens SET status = 'expired', token_hash = NULL, invite_hash = NULL
                WHERE status IN ('pending', 'active')
                  AND ((status = 'pending' AND invite_expires_at IS NOT NULL AND invite_expires_at <= ?)
                       OR (expires_at <= ?))
                """,
                (now_iso, now_iso),
            )
            conn.execute(
                "DELETE FROM ws_tickets WHERE expires_at <= ? OR used_at IS NOT NULL",
                (now_iso,),
            )

            # 4. Explicitly purge disconnected/expired rows when requested
            if purge_disconnected:
                cur_d = conn.execute(
                    "DELETE FROM devices WHERE device_id != 'dev_laptop_webcam' AND status IN ('disconnected', 'expired', 'idle')"
                )
                purged_devices = int(cur_d.rowcount or 0)
                conn.execute(
                    "DELETE FROM pairing_sessions WHERE status IN ('disconnected', 'expired')"
                )

        return {
            "expired_tokens": expired_tokens,
            "removed_idle_placeholders": removed_idle_placeholders,
            "marked_reconnecting": marked_reconnecting,
            "marked_disconnected": marked_disconnected,
            "purged_devices": purged_devices,
        }

    def _advance_source_chain_in_tx(
        self,
        conn: sqlite3.Connection,
        *,
        source_id: str,
        device_id: str,
        device_name: str,
        source_type: str,
        session_id: str,
        status: str,
        frame_id: int,
        frame_hash: str,
        dhash: str,
        timestamp: str,
        fps: float = 0.0,
        client_seq: Optional[int] = None,
        missing_gap: int = 0,
        is_delayed: bool = False,
    ) -> dict[str, Any]:
        """Advance and persist independent per-source chain state within an active SQLite transaction."""
        sc_row = conn.execute(
            "SELECT * FROM source_chains WHERE source_id = ?", (source_id,)
        ).fetchone()
        prev_seq = int(sc_row["last_source_seq"]) if sc_row else 0
        new_source_seq = prev_seq + 1
        source_previous_hash = (
            GENESIS_HASH if new_source_seq == 1 else str(sc_row["chain_head"])
        )
        source_chain_hash = compute_fs1_chain_hash(
            prev_chain_hash=source_previous_hash,
            frame_hash=frame_hash,
            dhash=dhash,
            seq=new_source_seq,
            timestamp=timestamp,
        )
        new_total = (int(sc_row["total_frames"]) if sc_row else 0) + 1
        new_valid = (int(sc_row["valid_frames"]) if sc_row else 0) + 1
        compromised = int(sc_row["compromised_frames"]) if sc_row else 0
        new_missing = (int(sc_row["missing_seq_count"]) if sc_row else 0) + max(0, missing_gap)
        new_delayed = (int(sc_row["delayed_count"]) if sc_row else 0) + (1 if is_delayed else 0)
        dup_count = int(sc_row["duplicate_count"]) if sc_row else 0
        effective_client_seq = int(client_seq) if client_seq is not None else new_source_seq
        highest_client = max(int(sc_row["highest_client_seq"]) if sc_row else 0, effective_client_seq)
        exp_next_client = max(int(sc_row["expected_next_client_seq"]) if sc_row else 1, effective_client_seq + 1)
        prev_ver = str(sc_row["verification_status"]) if sc_row else "INTACT"
        ver_status = "COMPROMISED" if (compromised > 0 or prev_ver == "COMPROMISED") else "INTACT"
        eff_fps = float(fps) if fps and fps > 0 else (float(sc_row["fps"]) if sc_row else 0.0)

        conn.execute(
            """
            INSERT INTO source_chains (
                source_id, device_id, device_name, source_type, session_id, status,
                last_source_seq, expected_next_client_seq, highest_client_seq,
                chain_head, latest_frame_id, latest_frame_hash, latest_timestamp,
                total_frames, valid_frames, compromised_frames,
                missing_seq_count, duplicate_count, delayed_count,
                verification_status, fps, last_heartbeat, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(source_id) DO UPDATE SET
                device_id = excluded.device_id,
                device_name = excluded.device_name,
                source_type = excluded.source_type,
                session_id = excluded.session_id,
                status = excluded.status,
                last_source_seq = excluded.last_source_seq,
                expected_next_client_seq = excluded.expected_next_client_seq,
                highest_client_seq = excluded.highest_client_seq,
                chain_head = excluded.chain_head,
                latest_frame_id = excluded.latest_frame_id,
                latest_frame_hash = excluded.latest_frame_hash,
                latest_timestamp = excluded.latest_timestamp,
                total_frames = excluded.total_frames,
                valid_frames = excluded.valid_frames,
                missing_seq_count = excluded.missing_seq_count,
                delayed_count = excluded.delayed_count,
                verification_status = excluded.verification_status,
                fps = CASE WHEN excluded.fps > 0 THEN excluded.fps ELSE source_chains.fps END,
                last_heartbeat = excluded.last_heartbeat,
                updated_at = excluded.updated_at
            """,
            (
                source_id,
                device_id,
                device_name,
                source_type,
                session_id,
                status,
                new_source_seq,
                exp_next_client,
                highest_client,
                source_chain_hash,
                frame_id,
                frame_hash,
                timestamp,
                new_total,
                new_valid,
                compromised,
                new_missing,
                dup_count,
                new_delayed,
                ver_status,
                eff_fps,
                timestamp,
                timestamp,
            ),
        )
        return {
            "source_seq": new_source_seq,
            "source_previous_hash": source_previous_hash,
            "source_chain_hash": source_chain_hash,
            "source_total_frames": new_total,
        }

    def list_sources(self) -> list[dict[str, Any]]:
        """Return authoritative per-source chain telemetry merged with live device status."""
        self.cleanup_sessions(purge_disconnected=False)
        with self._lock, self._connect() as conn:
            sc_rows = conn.execute(
                "SELECT * FROM source_chains ORDER BY updated_at DESC"
            ).fetchall()
            dev_rows = conn.execute(
                "SELECT * FROM devices ORDER BY created_at ASC"
            ).fetchall()

            dev_by_id = {str(r["device_id"]): self._row_to_device(r) for r in dev_rows}
            dev_by_src = {
                str(d["source_id"]): d for d in dev_by_id.values() if d.get("source_id")
            }

            result: list[dict[str, Any]] = []
            seen_sources: set[str] = set()
            for r in sc_rows:
                sid = str(r["source_id"])
                seen_sources.add(sid)
                dev = dev_by_id.get(str(r["device_id"])) or dev_by_src.get(sid)
                result.append({
                    "source_id": sid,
                    "device_id": str(r["device_id"]),
                    "device_name": dev["device_name"] if dev else str(r["device_name"]),
                    "source_type": str(r["source_type"]),
                    "session_id": str(r["session_id"]),
                    "status": dev["status"] if dev else str(r["status"]),
                    "fps": float(dev["fps"]) if dev and dev.get("fps") else float(r["fps"] or 0.0),
                    "total_frames": int(r["total_frames"]),
                    "valid_frames": int(r["valid_frames"]),
                    "compromised_frames": int(r["compromised_frames"]),
                    "latest_frame_id": r["latest_frame_id"],
                    "latest_source_seq": int(r["last_source_seq"]),
                    "latest_frame_hash": r["latest_frame_hash"],
                    "chain_head": str(r["chain_head"]),
                    "latest_timestamp": r["latest_timestamp"],
                    "verification_status": str(r["verification_status"]),
                    "last_heartbeat": dev["last_heartbeat"] if dev else str(r["last_heartbeat"]),
                    "missing_seq_count": int(r["missing_seq_count"]),
                    "duplicate_count": int(r["duplicate_count"]),
                    "delayed_count": int(r["delayed_count"]),
                })

            # Include active devices that haven't sealed frames yet so dashboard shows all connected devices
            for dev in dev_by_id.values():
                sid = str(dev.get("source_id") or dev["device_id"])
                if sid in seen_sources:
                    continue
                if dev["device_type"] == "mobile_camera" and dev["status"] in ("idle", "expired"):
                    continue
                result.append({
                    "source_id": sid,
                    "device_id": dev["device_id"],
                    "device_name": dev["device_name"],
                    "source_type": dev["device_type"],
                    "session_id": dev.get("session_id") or "default",
                    "status": dev["status"],
                    "fps": float(dev.get("fps") or 0.0),
                    "total_frames": int(dev.get("frame_count") or 0),
                    "valid_frames": 0,
                    "compromised_frames": 0,
                    "latest_frame_id": None,
                    "latest_source_seq": 0,
                    "latest_frame_hash": None,
                    "chain_head": GENESIS_HASH,
                    "latest_timestamp": None,
                    "verification_status": "EMPTY",
                    "last_heartbeat": dev["last_heartbeat"],
                    "missing_seq_count": 0,
                    "duplicate_count": 0,
                    "delayed_count": 0,
                })
            return result

    def get_source_records(self, source_id: str, *, limit: int = 500, offset: int = 0) -> tuple[int, list[dict[str, Any]]]:
        with self._lock, self._connect() as conn:
            table = "sim_chain_records" if self._is_simulation_active(conn) else "chain_records"
            total = int(
                conn.execute(
                    f"SELECT COUNT(*) FROM {table} WHERE source_id = ?",
                    (source_id,),
                ).fetchone()[0]
            )
            rows = conn.execute(
                f"""
                SELECT * FROM {table}
                WHERE source_id = ?
                ORDER BY COALESCE(source_seq, sequence_index + 1) ASC, sequence_index ASC
                LIMIT ? OFFSET ?
                """,
                (source_id, limit, offset),
            ).fetchall()
            return total, [self._row_to_record(r) for r in rows]

    def get_source_info(self, source_id: str) -> Optional[dict[str, Any]]:
        for src in self.list_sources():
            if src["source_id"] == source_id:
                return src
        return None

    def update_source_verification_result(self, source_id: str, report: dict[str, Any]) -> None:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE source_chains
                SET verification_status = ?,
                    valid_frames = ?,
                    compromised_frames = ?,
                    updated_at = ?
                WHERE source_id = ?
                """,
                (
                    str(report.get("status", "INTACT")),
                    int(report.get("valid_records", 0)),
                    int(report.get("compromised_records", 0)),
                    now,
                    source_id,
                ),
            )

    def sync_source_state(
        self,
        device_id: str,
        *,
        status: Optional[str] = None,
        fps: Optional[float] = None,
        last_heartbeat: Optional[str] = None,
    ) -> None:
        now = last_heartbeat or utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE source_chains
                SET status = COALESCE(?, status),
                    fps = CASE WHEN ? IS NOT NULL THEN ? ELSE fps END,
                    last_heartbeat = ?,
                    updated_at = ?
                WHERE device_id = ?
                """,
                (status, fps, fps, now, now, device_id),
            )

    def append_device_frame(
        self,
        device_id: str,
        frame_bytes: bytes,
        timestamp: Optional[str] = None,
        encoding: str = "image/jpeg",
        session_id: Optional[str] = None,
        reconnect_token: Optional[str] = None,
        client_seq: Optional[int] = None,
        client_frame_hash: Optional[str] = None,
        fps: Optional[float] = None,
    ) -> dict[str, Any]:
        """Cryptographically seal a frame received from a mobile camera or paired device."""
        if not frame_bytes:
            raise ValueError("frame_bytes cannot be empty")
        if client_seq is not None and client_seq < 1:
            raise ValueError("client_seq must be a positive integer (>= 1).")

        now = timestamp or utc_now_iso()
        # SECURITY: Always compute SHA-256 on raw frame bytes exclusively on the trusted backend.
        frame_hash = compute_frame_hash(frame_bytes)
        dhash_str = compute_dhash(frame_bytes)

        dev = self.get_device(device_id, include_secret=True)
        if dev is None:
            raise LookupError(f"Unknown device '{device_id}'. Pair the device first.")
        if dev["status"] in ("disconnected", "expired"):
            raise PermissionError(f"Device '{device_id}' session is {dev['status']} and cannot ingest frames.")
        if dev["device_type"] in ("mobile_camera", "browser_camera", "laptop_camera") and (not dev.get("session_id") or session_id == "default"):
            raise PermissionError(
                f"Session isolation violation: device '{device_id}' requires an active paired session_id."
            )
        if session_id and dev.get("session_id") and session_id != dev["session_id"]:
            raise PermissionError(
                f"Session isolation violation: provided session_id '{session_id}' does not match device '{device_id}' session."
            )
        has_secret = bool(dev.get("reconnect_token_hash") or dev.get("reconnect_token"))
        if reconnect_token is not None and has_secret:
            if not self._verify_device_secret(dev, reconnect_token):
                raise PermissionError(f"Invalid reconnect_token for device '{device_id}'.")

        effective_session = session_id or dev.get("session_id") or "default"
        source_id = dev.get("source_id") or device_id

        # SECURITY: Never trust a client-provided hash; fail loudly if client claims an altered hash.
        if client_frame_hash is not None:
            normalized_client = str(client_frame_hash).strip().lower()
            if normalized_client != frame_hash:
                raise ClientHashMismatchError(
                    f"Client hash proof rejected: claimed '{normalized_client[:16]}...' does not match backend SHA-256 '{frame_hash[:16]}...'."
                )

        missing_sequences: list[int] = []
        is_delayed = False
        ingestion_status = "ok"

        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")

            # Duplicate & out-of-order / missing sequence checks when client_seq is provided
            if client_seq is not None:
                dup_row = conn.execute(
                    """
                    SELECT * FROM chain_records
                    WHERE source_id = ? AND session_id = ? AND client_seq = ?
                    LIMIT 1
                    """,
                    (source_id, effective_session, client_seq),
                ).fetchone()
                if dup_row is not None:
                    if str(dup_row["frame_hash"]) != frame_hash:
                        raise SequenceConflictError(
                            f"Sequence conflict on source '{source_id}': client_seq={client_seq} already exists with different frame bytes."
                        )
                    conn.execute(
                        "UPDATE source_chains SET duplicate_count = duplicate_count + 1, updated_at = ? WHERE source_id = ?",
                        (now, source_id),
                    )
                    sc_cur = conn.execute("SELECT total_frames FROM source_chains WHERE source_id = ?", (source_id,)).fetchone()
                    conn.commit()
                    rec_dup = self._row_to_record(dup_row)
                    return {
                        "frame_id": rec_dup["frame_id"],
                        "sequence_index": rec_dup["sequence_index"],
                        "source_device": device_id,
                        "source_id": source_id,
                        "session_id": effective_session,
                        "source_seq": rec_dup.get("source_seq"),
                        "client_seq": client_seq,
                        "timestamp": rec_dup["timestamp"],
                        "frame_hash": rec_dup["frame_hash"],
                        "dhash": rec_dup.get("dhash"),
                        "previous_hash": rec_dup["previous_hash"],
                        "chain_hash": rec_dup["chain_hash"],
                        "source_previous_hash": rec_dup.get("source_previous_hash"),
                        "source_chain_hash": rec_dup.get("source_chain_hash"),
                        "hash_authority": "backend_sha256",
                        "verification_state": "verified",
                        "ingestion_status": "duplicate",
                        "duplicate": True,
                        "delayed": False,
                        "missing_sequences": [],
                        "checkpoint_created": False,
                        "checkpoint_id": rec_dup.get("checkpoint_id"),
                        "source_total_frames": int(sc_cur["total_frames"]) if sc_cur else 1,
                        "byte_size": rec_dup["byte_size"],
                        "fps": float(fps or dev.get("fps") or 1.0),
                    }

                sc_state = conn.execute(
                    "SELECT expected_next_client_seq, highest_client_seq FROM source_chains WHERE source_id = ?",
                    (source_id,),
                ).fetchone()
                exp_next = int(sc_state["expected_next_client_seq"]) if sc_state else 1
                highest = int(sc_state["highest_client_seq"]) if sc_state else 0
                if client_seq < highest:
                    is_delayed = True
                    ingestion_status = "delayed"
                elif client_seq > exp_next:
                    missing_sequences = list(range(exp_next, client_seq))
                    ingestion_status = "gap_detected"

            seq_row = conn.execute("SELECT MAX(sequence_index), MAX(frame_id) FROM chain_records").fetchone()
            last_seq = seq_row[0] if seq_row[0] is not None else -1
            last_fid = seq_row[1] if seq_row[1] is not None else 0
            new_seq = last_seq + 1
            new_fid = last_fid + 1

            if new_seq == 0:
                prev_hash = GENESIS_HASH
            else:
                prev_row = conn.execute(
                    "SELECT chain_hash FROM chain_records WHERE sequence_index = ?",
                    (last_seq,),
                ).fetchone()
                prev_hash = prev_row["chain_hash"] if prev_row else GENESIS_HASH

            chain_hash = compute_chain_hash(
                frame_id=new_fid,
                timestamp=now,
                frame_hash=frame_hash,
                previous_hash=prev_hash,
                dhash=dhash_str,
            )

            # Advance isolated source-specific chain
            src_info = self._advance_source_chain_in_tx(
                conn,
                source_id=source_id,
                device_id=device_id,
                device_name=dev["device_name"],
                source_type=dev["device_type"],
                session_id=effective_session,
                status="streaming",
                frame_id=new_fid,
                frame_hash=frame_hash,
                dhash=dhash_str,
                timestamp=now,
                fps=float(fps or dev.get("fps") or 1.0),
                client_seq=client_seq,
                missing_gap=len(missing_sequences),
                is_delayed=is_delayed,
            )

            checkpoint_id = None
            checkpoint_created = False
            checkpoint_obj: Optional[dict[str, Any]] = None
            if new_fid > 0 and (new_fid % self.checkpoint_interval == 0) and self.signer:
                cp_num_row = conn.execute("SELECT MAX(checkpoint_number) FROM signed_checkpoints").fetchone()
                cp_num = (cp_num_row[0] or 0) + 1
                start_fid = max(1, new_fid - self.checkpoint_interval + 1)
                pub_id = self.signer.get_public_identity()
                cp_res = self.signer.sign_checkpoint(
                    checkpoint_number=cp_num,
                    session_id=effective_session,
                    start_frame_id=start_fid,
                    end_frame_id=new_fid,
                    chain_head=chain_hash,
                )
                sig_hex = cp_res["signature_hex"]
                cp_created_at = cp_res["created_at"]
                conn.execute(
                    """
                    INSERT INTO signed_checkpoints (
                        checkpoint_number, session_id, start_frame_id, end_frame_id,
                        chain_head, algorithm, key_id, key_version, public_key_fingerprint, signature_hex, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cp_num,
                        effective_session,
                        start_fid,
                        new_fid,
                        chain_hash,
                        "Ed25519",
                        cp_res.get("key_id") or pub_id.get("key_id"),
                        int(cp_res.get("key_version") or pub_id.get("key_version") or 1),
                        pub_id["public_key_fingerprint"],
                        sig_hex,
                        cp_created_at,
                    ),
                )
                checkpoint_id = cp_num
                checkpoint_created = True
                checkpoint_obj = cp_res

            dev_source_type = str(dev.get("device_type") or "mobile_camera")
            conn.execute(
                """
                INSERT INTO chain_records (
                    sequence_index, frame_id, session_id, source_type, device_id, source_id,
                    source_seq, client_seq, timestamp, frame_hash, dhash, previous_hash, chain_hash,
                    source_previous_hash, source_chain_hash, ingestion_status,
                    chain_protocol, checkpoint_id, byte_size, encoding
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'FS1-LINK', ?, ?, ?)
                """,
                (
                    new_seq,
                    new_fid,
                    effective_session,
                    dev_source_type,
                    device_id,
                    source_id,
                    src_info["source_seq"],
                    client_seq if client_seq is not None else src_info["source_seq"],
                    now,
                    frame_hash,
                    dhash_str,
                    prev_hash,
                    chain_hash,
                    src_info["source_previous_hash"],
                    src_info["source_chain_hash"],
                    ingestion_status,
                    checkpoint_id,
                    len(frame_bytes),
                    encoding,
                ),
            )
            conn.execute(
                "INSERT INTO frame_blobs (frame_id, frame_bytes) VALUES (?, ?)",
                (new_fid, frame_bytes),
            )

            try:
                from app.services.video_upload import make_thumbnail_bytes
                thumb_bytes = make_thumbnail_bytes(frame_bytes)
                conn.execute(
                    "INSERT OR REPLACE INTO frame_thumbnails (frame_id, thumb_bytes) VALUES (?, ?)",
                    (new_fid, thumb_bytes),
                )
            except Exception:
                pass

            eff_fps_dev = float(fps) if fps and fps > 0 else float(dev.get("fps") or 1.0)
            conn.execute(
                """
                UPDATE devices
                SET frame_count = frame_count + 1, fps = ?, last_heartbeat = ?, status = 'streaming', last_error = NULL
                WHERE device_id = ?
                """,
                (eff_fps_dev, now, device_id),
            )
            self._set_state_value(conn, "integrity_status", IntegrityStatus.INTACT.value)
            self._set_state_value(conn, "valid_records", str(new_seq + 1))
            if self._get_state_value(conn, "active_session_id", "default") == "default":
                self._set_state_value(conn, "active_session_id", str(effective_session))
            conn.commit()

        return {
            "frame_id": new_fid,
            "sequence_index": new_seq,
            "source_device": device_id,
            "source_id": source_id,
            "session_id": effective_session,
            "source_seq": src_info["source_seq"],
            "client_seq": client_seq if client_seq is not None else src_info["source_seq"],
            "timestamp": now,
            "frame_hash": frame_hash,
            "dhash": dhash_str,
            "previous_hash": prev_hash,
            "chain_hash": chain_hash,
            "source_previous_hash": src_info["source_previous_hash"],
            "source_chain_hash": src_info["source_chain_hash"],
            "hash_authority": "backend_sha256",
            "verification_state": "verified",
            "ingestion_status": ingestion_status,
            "duplicate": False,
            "delayed": is_delayed,
            "missing_sequences": missing_sequences,
            "checkpoint_created": checkpoint_created,
            "checkpoint_id": checkpoint_id,
            "checkpoint": checkpoint_obj,
            "source_total_frames": src_info["source_total_frames"],
            "byte_size": len(frame_bytes),
            "fps": eff_fps_dev,
        }


    @staticmethod
    def _row_to_checkpoint(row: sqlite3.Row) -> dict[str, Any]:
        keys = set(row.keys())
        fp = str(row["public_key_fingerprint"])
        return {
            "checkpoint_number": int(row["checkpoint_number"]),
            "session_id": str(row["session_id"]),
            "start_frame_id": int(row["start_frame_id"]),
            "end_frame_id": int(row["end_frame_id"]),
            "chain_head": str(row["chain_head"]),
            "algorithm": str(row["algorithm"]),
            "key_id": (row["key_id"] if "key_id" in keys and row["key_id"] else fp[:16]),
            "key_version": int(row["key_version"]) if "key_version" in keys and row["key_version"] is not None else 1,
            "public_key_fingerprint": fp,
            "signature_hex": str(row["signature_hex"]),
            "created_at": str(row["created_at"]),
        }

    # ------------------------------------------------------------------
    # Production Chain Append + Automatic Ed25519 Signed Checkpoints
    # ------------------------------------------------------------------

    def append_frame_with_checkpoint(
        self,
        frame_bytes: bytes,
        timestamp: str,
        *,
        session_id: str = "default",
        source_type: str = "webcam",
        encoding: str = DEFAULT_ENCODING,
        thumb_bytes: Optional[bytes] = None,
        device_id: str = "dev_laptop_webcam",
        source_id: Optional[str] = None,
        fps: float = 0.0,
        media_timestamp_ms: Optional[float] = None,
    ) -> tuple[dict[str, Any], Optional[dict[str, Any]]]:
        """Atomically hash (SHA-256 + dHash + FS1-LINK), persist, and sign Ed25519 checkpoint every 15 frames."""
        records, checkpoints, _summary = self.append_frames_batch_with_checkpoints(
            items=[(frame_bytes, timestamp, thumb_bytes, media_timestamp_ms)],
            session_id=session_id,
            source_type=source_type,
            encoding=encoding,
            device_id=device_id,
            source_id=source_id,
            fps=fps,
        )
        return records[0], (checkpoints[0] if checkpoints else None)

    def append_frames_batch_with_checkpoints(
        self,
        items: list[tuple[Any, ...]],
        *,
        session_id: str = "default",
        source_type: str = "upload",
        encoding: str = DEFAULT_ENCODING,
        device_id: str = "dev_laptop_webcam",
        source_id: Optional[str] = None,
        fps: float = 0.0,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
        """Batch-persist sealed frames, thumbnails, per-source chain state, and Ed25519 checkpoints."""
        if not items:
            return [], [], self.get_summary()

        resolved_source_id = source_id or (
            "src_laptop_webcam" if source_type in ("webcam", "synthetic", "file") else f"src_{session_id}"
        )
        if source_type == "upload" and device_id == "dev_laptop_webcam":
            device_id = f"dev_{session_id}"
        source_name = (
            "Laptop Primary Camera" if source_type in ("webcam", "synthetic", "file") else f"Video Upload ({session_id})"
        )

        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                tail = conn.execute(
                    """
                    SELECT sequence_index, chain_hash
                    FROM chain_records
                    ORDER BY sequence_index DESC
                    LIMIT 1
                    """
                ).fetchone()
                max_frame_row = conn.execute(
                    "SELECT MAX(frame_id) AS max_id FROM chain_records"
                ).fetchone()
                max_blob_row = conn.execute(
                    "SELECT MAX(frame_id) AS max_id FROM frame_blobs"
                ).fetchone()

                if tail is None:
                    sequence_index = 0
                    previous_hash = GENESIS_HASH
                else:
                    sequence_index = int(tail["sequence_index"]) + 1
                    previous_hash = str(tail["chain_hash"])

                max_existing_id = max(
                    int(max_frame_row["max_id"] or 0),
                    int(max_blob_row["max_id"] or 0),
                )
                frame_id = max_existing_id

                created_records: list[dict[str, Any]] = []
                created_checkpoints: list[dict[str, Any]] = []

                record_rows: list[tuple[Any, ...]] = []
                blob_rows: list[tuple[Any, ...]] = []
                thumb_rows: list[tuple[Any, ...]] = []
                cp_backfills: list[tuple[int, int, int]] = []
                cp_rows: list[tuple[Any, ...]] = []

                for raw_item in items:
                    if len(raw_item) == 4:
                        frame_bytes, timestamp, thumb_bytes, media_ts_ms = raw_item
                    else:
                        frame_bytes, timestamp, thumb_bytes = raw_item
                        media_ts_ms = None
                    frame_id += 1
                    record = build_chain_record(
                        sequence_index=sequence_index,
                        frame_id=frame_id,
                        timestamp=timestamp,
                        frame_bytes=frame_bytes,
                        previous_hash=previous_hash,
                        session_id=session_id,
                        source_type=source_type,
                        encoding=encoding,
                        use_fs1_link=True,
                    )
                    record["media_timestamp_ms"] = (
                        float(media_ts_ms) if media_ts_ms is not None else None
                    )

                    src_info = self._advance_source_chain_in_tx(
                        conn,
                        source_id=resolved_source_id,
                        device_id=device_id,
                        device_name=source_name,
                        source_type=source_type,
                        session_id=session_id,
                        status="streaming",
                        frame_id=frame_id,
                        frame_hash=record["frame_hash"],
                        dhash=record["dhash"],
                        timestamp=timestamp,
                        fps=fps,
                    )
                    record["device_id"] = device_id
                    record["source_id"] = resolved_source_id
                    record["source_seq"] = src_info["source_seq"]
                    record["client_seq"] = src_info["source_seq"]
                    record["source_previous_hash"] = src_info["source_previous_hash"]
                    record["source_chain_hash"] = src_info["source_chain_hash"]
                    record["ingestion_status"] = "ok"
                    record["source_total_frames"] = src_info["source_total_frames"]

                    checkpoint_id: Optional[int] = None
                    if (
                        self._signer is not None
                        and frame_id % self.checkpoint_interval == 0
                    ):
                        cp_num = frame_id // self.checkpoint_interval
                        start_fid = frame_id - self.checkpoint_interval + 1
                        checkpoint = self._signer.sign_checkpoint(
                            checkpoint_number=cp_num,
                            session_id=session_id,
                            start_frame_id=start_fid,
                            end_frame_id=frame_id,
                            chain_head=record["chain_hash"],
                        )
                        checkpoint_id = cp_num
                        created_checkpoints.append(checkpoint)
                        cp_rows.append(
                            (
                                checkpoint["checkpoint_number"],
                                checkpoint["session_id"],
                                checkpoint["start_frame_id"],
                                checkpoint["end_frame_id"],
                                checkpoint["chain_head"],
                                checkpoint["algorithm"],
                                checkpoint.get("key_id") or checkpoint["public_key_fingerprint"][:16],
                                int(checkpoint.get("key_version") or 1),
                                checkpoint["public_key_fingerprint"],
                                checkpoint["signature_hex"],
                                checkpoint["created_at"],
                            )
                        )
                        cp_backfills.append((cp_num, start_fid, frame_id))
                        for prev_rec in created_records:
                            if start_fid <= prev_rec["frame_id"] < frame_id:
                                prev_rec["checkpoint_id"] = cp_num

                    record["checkpoint_id"] = checkpoint_id
                    created_records.append(record)

                    record_rows.append(
                        (
                            record["sequence_index"],
                            record["frame_id"],
                            record["session_id"],
                            record["source_type"],
                            device_id,
                            resolved_source_id,
                            record["source_seq"],
                            record["client_seq"],
                            record["timestamp"],
                            record["frame_hash"],
                            record["dhash"],
                            record["previous_hash"],
                            record["chain_hash"],
                            record["source_previous_hash"],
                            record["source_chain_hash"],
                            "ok",
                            record["chain_protocol"],
                            record["checkpoint_id"],
                            record["byte_size"],
                            record["encoding"],
                            record.get("media_timestamp_ms"),
                        )
                    )
                    blob_rows.append((record["frame_id"], sqlite3.Binary(frame_bytes)))
                    if thumb_bytes:
                        thumb_rows.append((record["frame_id"], sqlite3.Binary(thumb_bytes)))

                    previous_hash = record["chain_hash"]
                    sequence_index += 1

                conn.executemany(
                    """
                    INSERT INTO chain_records (
                        sequence_index, frame_id, session_id, source_type, device_id, source_id,
                        source_seq, client_seq, timestamp, frame_hash, dhash, previous_hash, chain_hash,
                        source_previous_hash, source_chain_hash, ingestion_status,
                        chain_protocol, checkpoint_id, byte_size, encoding, media_timestamp_ms
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    record_rows,
                )
                if source_type in ("webcam", "synthetic", "file") and items:
                    conn.execute(
                        """
                        UPDATE devices
                        SET frame_count = frame_count + ?, fps = ?, last_heartbeat = ?, status = 'streaming'
                        WHERE device_id = ?
                        """,
                        (len(items), float(fps or 0.0), items[-1][1], device_id),
                    )
                conn.executemany(
                    "INSERT INTO frame_blobs (frame_id, frame_bytes) VALUES (?, ?)",
                    blob_rows,
                )
                if thumb_rows:
                    conn.executemany(
                        "INSERT OR REPLACE INTO frame_thumbnails (frame_id, thumb_bytes) VALUES (?, ?)",
                        thumb_rows,
                    )
                if cp_rows:
                    conn.executemany(
                        """
                        INSERT OR REPLACE INTO signed_checkpoints (
                            checkpoint_number, session_id, start_frame_id, end_frame_id,
                            chain_head, algorithm, key_id, key_version, public_key_fingerprint,
                            signature_hex, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        cp_rows,
                    )
                for cp_num, start_fid, end_fid in cp_backfills:
                    conn.execute(
                        """
                        UPDATE chain_records
                        SET checkpoint_id = ?
                        WHERE frame_id >= ? AND frame_id < ?
                        """,
                        (cp_num, start_fid, end_fid),
                    )

                self._set_state_value(conn, "active_session_id", str(session_id))

                total_records = int(
                    conn.execute("SELECT COUNT(*) FROM chain_records").fetchone()[0]
                )
                checkpoints_count = int(
                    conn.execute("SELECT COUNT(*) FROM signed_checkpoints").fetchone()[0]
                )
                incidents_count = int(
                    conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
                )
                sim_active = self._is_simulation_active(conn)
                current_status = self._get_state_value(
                    conn, "integrity_status", IntegrityStatus.EMPTY.value
                )
                if not sim_active:
                    if current_status in (
                        IntegrityStatus.EMPTY.value,
                        IntegrityStatus.INTACT.value,
                    ):
                        integrity_status = IntegrityStatus.INTACT.value
                        valid_records = total_records
                        compromised_records = 0
                        self._set_state_value(conn, "integrity_status", integrity_status)
                        self._set_state_value(conn, "valid_records", str(valid_records))
                        self._set_state_value(conn, "compromised_records", "0")
                    else:
                        integrity_status = current_status
                        compromised_records = int(
                            self._get_state_value(conn, "compromised_records", "0")
                        )
                        valid_records = max(0, total_records - compromised_records)
                        self._set_state_value(conn, "valid_records", str(valid_records))
                else:
                    integrity_status = current_status
                    valid_records = int(self._get_state_value(conn, "valid_records", str(total_records)))
                    compromised_records = int(self._get_state_value(conn, "compromised_records", "0"))

                conn.commit()
                last_rec = created_records[-1]
                summary = {
                    "total_records": total_records,
                    "valid_records": valid_records,
                    "compromised_records": compromised_records,
                    "latest_frame_id": last_rec["frame_id"],
                    "latest_chain_hash": last_rec["chain_hash"],
                    "integrity_status": integrity_status,
                    "tamper_active": sim_active,
                    "active_tamper_count": int(self._get_state_value(conn, "active_tamper_count", "0")),
                    "checkpoints_count": checkpoints_count,
                    "incidents_count": incidents_count,
                    "heartbeat_ok": self._get_state_value(conn, "sim_stream_cut", "0") != "1",
                }
                return created_records, created_checkpoints, summary

    def append_frame(
        self,
        frame_bytes: bytes,
        timestamp: str,
        encoding: str = DEFAULT_ENCODING,
        *,
        session_id: str = "default",
        source_type: str = "webcam",
    ) -> dict[str, Any]:
        """Backward-compatible wrapper returning just the newly appended ChainRecord."""
        record, _checkpoint = self.append_frame_with_checkpoint(
            frame_bytes=frame_bytes,
            timestamp=timestamp,
            session_id=session_id,
            source_type=source_type,
            encoding=encoding,
        )
        return record

    # ------------------------------------------------------------------
    # Immutable Production Vault Readers
    # ------------------------------------------------------------------

    def get_production_records(self) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM chain_records ORDER BY sequence_index ASC"
                ).fetchall()
                return [self._row_to_record(row) for row in rows]

    def get_production_record(self, frame_id: int) -> Optional[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM chain_records WHERE frame_id = ? LIMIT 1",
                    (frame_id,),
                ).fetchone()
                return self._row_to_record(row) if row is not None else None

    def read_production_frame_bytes(self, frame_id: int) -> Optional[bytes]:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT frame_bytes FROM frame_blobs WHERE frame_id = ?",
                    (frame_id,),
                ).fetchone()
                return bytes(row["frame_bytes"]) if row is not None else None

    def get_production_checkpoints(self) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM signed_checkpoints ORDER BY checkpoint_number ASC"
                ).fetchall()
                return [self._row_to_checkpoint(row) for row in rows]

    # ------------------------------------------------------------------
    # Active View Queries (isolated simulation overlay when active)
    # ------------------------------------------------------------------

    def get_all_records(self) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                table = (
                    "sim_chain_records"
                    if self._is_simulation_active(conn)
                    else "chain_records"
                )
                rows = conn.execute(
                    f"SELECT * FROM {table} ORDER BY sequence_index ASC"
                ).fetchall()
                return [self._row_to_record(row) for row in rows]

    def get_active_record(self, frame_id: int) -> Optional[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                table = (
                    "sim_chain_records"
                    if self._is_simulation_active(conn)
                    else "chain_records"
                )
                row = conn.execute(
                    f"SELECT * FROM {table} WHERE frame_id = ? LIMIT 1",
                    (frame_id,),
                ).fetchone()
                return self._row_to_record(row) if row is not None else None

    def get_checkpoints(self) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                table = (
                    "sim_signed_checkpoints"
                    if self._is_simulation_active(conn)
                    else "signed_checkpoints"
                )
                rows = conn.execute(
                    f"SELECT * FROM {table} ORDER BY checkpoint_number ASC"
                ).fetchall()
                return [self._row_to_checkpoint(row) for row in rows]

    def get_chain_page(
        self,
        limit: int = 200,
        offset: int = 0,
        device_id: Optional[str] = None,
        session_id: Optional[str] = None,
        source_id: Optional[str] = None,
    ) -> tuple[int, list[dict[str, Any]]]:
        with self._lock:
            with self._connect() as conn:
                table = (
                    "sim_chain_records"
                    if self._is_simulation_active(conn)
                    else "chain_records"
                )
                clauses: list[str] = []
                params: list[Any] = []
                if device_id:
                    clauses.append("device_id = ?")
                    params.append(device_id)
                if session_id:
                    clauses.append("session_id = ?")
                    params.append(session_id)
                if source_id:
                    clauses.append("(source_id = ? OR (source_id IS NULL AND device_id = ?))")
                    params.extend([source_id, source_id])
                where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
                total = int(conn.execute(f"SELECT COUNT(*) FROM {table} {where}", tuple(params)).fetchone()[0])
                rows = conn.execute(
                    f"""
                    SELECT * FROM {table}
                    {where}
                    ORDER BY sequence_index ASC
                    LIMIT ? OFFSET ?
                    """,
                    (*params, limit, offset),
                ).fetchall()
                return total, [self._row_to_record(row) for row in rows]

    def get_frames_page(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        order: str = "desc",
        include_image: bool = False,
        device_id: Optional[str] = None,
        session_id: Optional[str] = None,
        source_id: Optional[str] = None,
    ) -> tuple[int, list[dict[str, Any]]]:
        direction = "ASC" if order.lower() == "asc" else "DESC"
        with self._lock:
            with self._connect() as conn:
                sim_active = self._is_simulation_active(conn)
                rec_table = "sim_chain_records" if sim_active else "chain_records"
                blob_table = "sim_frame_blobs" if sim_active else "frame_blobs"

                clauses_plain: list[str] = []
                clauses_join: list[str] = []
                params_filter: list[Any] = []
                if device_id:
                    clauses_plain.append("device_id = ?")
                    clauses_join.append("c.device_id = ?")
                    params_filter.append(device_id)
                if session_id:
                    clauses_plain.append("session_id = ?")
                    clauses_join.append("c.session_id = ?")
                    params_filter.append(session_id)
                if source_id:
                    clauses_plain.append("(source_id = ? OR (source_id IS NULL AND device_id = ?))")
                    clauses_join.append("(c.source_id = ? OR (c.source_id IS NULL AND c.device_id = ?))")
                    params_filter.extend([source_id, source_id])

                where_plain = f"WHERE {' AND '.join(clauses_plain)}" if clauses_plain else ""
                where_join = f"WHERE {' AND '.join(clauses_join)}" if clauses_join else ""

                total = int(
                    conn.execute(f"SELECT COUNT(*) FROM {rec_table} {where_plain}", tuple(params_filter)).fetchone()[0]
                )
                if include_image:
                    rows = conn.execute(
                        f"""
                        SELECT c.*, b.frame_bytes
                        FROM {rec_table} c
                        LEFT JOIN {blob_table} b ON b.frame_id = c.frame_id
                        {where_join}
                        ORDER BY c.sequence_index {direction}
                        LIMIT ? OFFSET ?
                        """,
                        (*params_filter, limit, offset),
                    ).fetchall()
                    items: list[dict[str, Any]] = []
                    for row in rows:
                        rec = self._row_to_record(row)
                        raw = row["frame_bytes"]
                        rec["image_base64"] = (
                            base64.b64encode(bytes(raw)).decode("ascii")
                            if raw is not None
                            else None
                        )
                        items.append(rec)
                    return total, items

                rows = conn.execute(
                    f"""
                    SELECT * FROM {rec_table}
                    {where_plain}
                    ORDER BY sequence_index {direction}
                    LIMIT ? OFFSET ?
                    """,
                    (*params_filter, limit, offset),
                ).fetchall()
                items = []
                for row in rows:
                    rec = self._row_to_record(row)
                    rec["image_base64"] = None
                    items.append(rec)
                return total, items

    def read_frame_bytes(self, frame_id: int) -> Optional[bytes]:
        with self._lock:
            with self._connect() as conn:
                blob_table = (
                    "sim_frame_blobs"
                    if self._is_simulation_active(conn)
                    else "frame_blobs"
                )
                row = conn.execute(
                    f"SELECT frame_bytes FROM {blob_table} WHERE frame_id = ?",
                    (frame_id,),
                ).fetchone()
                return bytes(row["frame_bytes"]) if row is not None else None

    def read_frame_thumbnail(
        self, frame_id: int, *, view: str = "received"
    ) -> Optional[bytes]:
        """Return lightweight display thumbnail bytes completely separate from original vault blobs."""
        with self._lock:
            with self._connect() as conn:
                sim_active = self._is_simulation_active(conn)
                if view == "received" and sim_active:
                    row = conn.execute(
                        "SELECT frame_bytes FROM sim_frame_blobs WHERE frame_id = ?",
                        (frame_id,),
                    ).fetchone()
                    if row is None:
                        return None
                    raw_sim = bytes(row["frame_bytes"])
                    try:
                        from app.services.video_upload import make_thumbnail_bytes
                        scaled = make_thumbnail_bytes(raw_sim)
                        return scaled if scaled is not None else raw_sim
                    except Exception:
                        return raw_sim
                trow = conn.execute(
                    "SELECT thumb_bytes FROM frame_thumbnails WHERE frame_id = ?",
                    (frame_id,),
                ).fetchone()
                if trow is not None:
                    return bytes(trow["thumb_bytes"])
                row = conn.execute(
                    "SELECT frame_bytes FROM frame_blobs WHERE frame_id = ?",
                    (frame_id,),
                ).fetchone()
                if row is None:
                    return None
                raw_orig = bytes(row["frame_bytes"])
                try:
                    from app.services.video_upload import make_thumbnail_bytes
                    scaled = make_thumbnail_bytes(raw_orig)
                    return scaled if scaled is not None else raw_orig
                except Exception:
                    return raw_orig

    # ------------------------------------------------------------------
    # Isolated Tamper Simulation Overlay (NEVER mutates production tables)
    # ------------------------------------------------------------------

    def ensure_simulation_copy(self) -> bool:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                already_cloned = (
                    self._get_state_value(conn, "snapshot_available", "0") == "1"
                )
                if already_cloned:
                    conn.commit()
                    return True

                conn.execute("DELETE FROM sim_chain_records")
                conn.execute("DELETE FROM sim_frame_blobs")
                conn.execute("DELETE FROM sim_signed_checkpoints")
                cols = (
                    "sequence_index, frame_id, session_id, source_type, device_id, source_id, "
                    "source_seq, client_seq, timestamp, frame_hash, dhash, previous_hash, chain_hash, "
                    "source_previous_hash, source_chain_hash, ingestion_status, "
                    "chain_protocol, checkpoint_id, byte_size, encoding, media_timestamp_ms"
                )
                conn.execute(
                    f"INSERT INTO sim_chain_records ({cols}) SELECT {cols} FROM chain_records"
                )
                conn.execute("INSERT INTO sim_frame_blobs SELECT * FROM frame_blobs")
                conn.execute(
                    "INSERT INTO sim_signed_checkpoints SELECT * FROM signed_checkpoints"
                )
                self._set_state_value(conn, "snapshot_available", "1")
                conn.commit()
                return True

    def get_simulation_records(self) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM sim_chain_records ORDER BY sequence_index ASC"
                ).fetchall()
                return [self._row_to_record(row) for row in rows]

    def get_simulation_checkpoints(self) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM sim_signed_checkpoints ORDER BY checkpoint_number ASC"
                ).fetchall()
                return [self._row_to_checkpoint(row) for row in rows]

    def replace_sim_checkpoints(self, checkpoints: list[dict[str, Any]]) -> int:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM sim_signed_checkpoints")
                for cp in checkpoints:
                    conn.execute(
                        """
                        INSERT INTO sim_signed_checkpoints (
                            checkpoint_number, session_id, start_frame_id, end_frame_id,
                            chain_head, algorithm, key_id, key_version, public_key_fingerprint, signature_hex, created_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            int(cp["checkpoint_number"]),
                            str(cp["session_id"]),
                            int(cp["start_frame_id"]),
                            int(cp["end_frame_id"]),
                            str(cp["chain_head"]),
                            str(cp.get("algorithm", "Ed25519")),
                            str(cp.get("key_id") or str(cp["public_key_fingerprint"])[:16]),
                            int(cp.get("key_version") or 1),
                            str(cp["public_key_fingerprint"]),
                            str(cp["signature_hex"]),
                            str(cp["created_at"]),
                        ),
                    )
                count = int(self._get_state_value(conn, "active_tamper_count", "0")) + 1
                self._set_state_value(conn, "tamper_active", "1")
                self._set_state_value(conn, "active_tamper_count", str(count))
                conn.commit()
                return count

    def read_sim_frame_bytes(self, frame_id: int) -> Optional[bytes]:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT frame_bytes FROM sim_frame_blobs WHERE frame_id = ?",
                    (frame_id,),
                ).fetchone()
                return bytes(row["frame_bytes"]) if row is not None else None

    def write_sim_frame_bytes(self, frame_id: int, frame_bytes: bytes) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO sim_frame_blobs (frame_id, frame_bytes) VALUES (?, ?)
                    ON CONFLICT(frame_id) DO UPDATE SET frame_bytes = excluded.frame_bytes
                    """,
                    (frame_id, sqlite3.Binary(frame_bytes)),
                )
                conn.commit()

    def replace_sim_records(
        self, records: list[dict[str, Any]], *, stream_cut: bool = False
    ) -> int:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM sim_chain_records")
                for idx, rec in enumerate(records):
                    seq_idx = int(rec.get("sequence_index", idx))
                    conn.execute(
                        """
                        INSERT INTO sim_chain_records (
                            sequence_index, frame_id, session_id, source_type, device_id, source_id,
                            source_seq, client_seq, timestamp, frame_hash, dhash, previous_hash, chain_hash,
                            source_previous_hash, source_chain_hash, ingestion_status,
                            chain_protocol, checkpoint_id, byte_size, encoding, media_timestamp_ms
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            seq_idx,
                            int(rec["frame_id"]),
                            str(rec.get("session_id", "default")),
                            str(rec.get("source_type", "webcam")),
                            str(rec.get("device_id") or "dev_laptop_webcam"),
                            rec.get("source_id"),
                            rec.get("source_seq"),
                            rec.get("client_seq"),
                            str(rec["timestamp"]),
                            str(rec["frame_hash"]),
                            rec.get("dhash"),
                            str(rec["previous_hash"]),
                            str(rec["chain_hash"]),
                            rec.get("source_previous_hash"),
                            rec.get("source_chain_hash"),
                            str(rec.get("ingestion_status") or "ok"),
                            str(rec.get("chain_protocol", CHAIN_PROTOCOL)),
                            rec.get("checkpoint_id"),
                            int(rec["byte_size"]),
                            str(rec.get("encoding", DEFAULT_ENCODING)),
                            rec.get("media_timestamp_ms"),
                        ),
                    )
                count = int(self._get_state_value(conn, "active_tamper_count", "0")) + 1
                self._set_state_value(conn, "tamper_active", "1")
                self._set_state_value(conn, "active_tamper_count", str(count))
                if stream_cut:
                    self._set_state_value(conn, "sim_stream_cut", "1")
                conn.commit()
                return count

    def is_stream_cut_simulated(self) -> bool:
        with self._lock:
            with self._connect() as conn:
                return self._get_state_value(conn, "sim_stream_cut", "0") == "1"

    def get_active_session_id(self) -> str:
        with self._lock:
            with self._connect() as conn:
                return self._get_state_value(conn, "active_session_id", "default")

    def set_active_session_id(self, session_id: str) -> None:
        with self._lock:
            with self._connect() as conn:
                self._set_state_value(conn, "active_session_id", str(session_id))

    def reset_simulation(self) -> tuple[str, int]:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                was_active = (
                    self._get_state_value(conn, "snapshot_available", "0") == "1"
                    or self._get_state_value(conn, "tamper_active", "0") == "1"
                    or self._get_state_value(conn, "sim_stream_cut", "0") == "1"
                )
                conn.execute("DELETE FROM sim_chain_records")
                conn.execute("DELETE FROM sim_frame_blobs")
                conn.execute("DELETE FROM sim_signed_checkpoints")

                prod_count = int(
                    conn.execute("SELECT COUNT(*) FROM chain_records").fetchone()[0]
                )
                self._set_state_value(conn, "snapshot_available", "0")
                self._set_state_value(conn, "tamper_active", "0")
                self._set_state_value(conn, "active_tamper_count", "0")
                self._set_state_value(conn, "sim_stream_cut", "0")
                status = (
                    IntegrityStatus.EMPTY.value
                    if prod_count == 0
                    else IntegrityStatus.INTACT.value
                )
                self._set_state_value(conn, "integrity_status", status)
                self._set_state_value(conn, "valid_records", str(prod_count))
                self._set_state_value(conn, "compromised_records", "0")
                conn.commit()
                return ("restore_snapshot" if was_active else "noop"), prod_count

    def clear_all(self, *, preserve_history: bool = False) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute("DELETE FROM chain_records")
                conn.execute("DELETE FROM frame_blobs")
                conn.execute("DELETE FROM frame_thumbnails")
                conn.execute("DELETE FROM signed_checkpoints")
                conn.execute("DELETE FROM sim_chain_records")
                conn.execute("DELETE FROM sim_frame_blobs")
                conn.execute("DELETE FROM sim_signed_checkpoints")
                conn.execute("DELETE FROM incidents")
                conn.execute("DELETE FROM derived_crops")
                conn.execute("DELETE FROM trusted_references")
                conn.execute("DELETE FROM source_chains")
                if not preserve_history:
                    conn.execute("DELETE FROM verification_history")
                    conn.execute("DELETE FROM checkpoint_verification_history")
                    conn.execute("DELETE FROM investigations")
                    conn.execute("DELETE FROM live_sessions")
                    conn.execute("DELETE FROM report_history")
                    conn.execute("DELETE FROM evidence_audit_events")
                    conn.execute("DELETE FROM pairing_sessions")
                    conn.execute("DELETE FROM devices WHERE device_id != 'dev_laptop_webcam'")
                    conn.execute("UPDATE devices SET frame_count = 0, fps = 0.0 WHERE device_id = 'dev_laptop_webcam'")
                else:
                    conn.execute("UPDATE devices SET frame_count = 0")
                self._set_state_value(conn, "active_session_id", "default")
                self._set_state_value(
                    conn, "integrity_status", IntegrityStatus.EMPTY.value
                )
                self._set_state_value(conn, "tamper_active", "0")
                self._set_state_value(conn, "active_tamper_count", "0")
                self._set_state_value(conn, "snapshot_available", "0")
                self._set_state_value(conn, "sim_stream_cut", "0")
                self._set_state_value(conn, "valid_records", "0")
                self._set_state_value(conn, "compromised_records", "0")
                conn.commit()

    # ------------------------------------------------------------------
    # Forensic Incidents, Derived Crops & Uploaded Videos
    # ------------------------------------------------------------------

    def record_incident(
        self,
        *,
        incident_id: str,
        session_id: str,
        frame_id: Optional[int],
        incident_type: str,
        severity: str,
        expected_hash: Optional[str],
        actual_hash: Optional[str],
        verification_result: str,
        signature_status: Optional[str],
        description: str,
        details: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        ts = utc_now_iso()
        record = {
            "incident_id": incident_id,
            "timestamp": ts,
            "session_id": session_id,
            "frame_id": frame_id,
            "incident_type": incident_type,
            "severity": severity,
            "expected_hash": expected_hash,
            "actual_hash": actual_hash,
            "verification_result": verification_result,
            "signature_status": signature_status,
            "description": description,
            "details": details or {},
        }
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT OR REPLACE INTO incidents (
                        incident_id, timestamp, session_id, frame_id,
                        incident_type, severity, expected_hash, actual_hash,
                        verification_result, signature_status, description, details_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        incident_id,
                        ts,
                        session_id,
                        frame_id,
                        incident_type,
                        severity,
                        expected_hash,
                        actual_hash,
                        verification_result,
                        signature_status,
                        description,
                        json.dumps(details or {}),
                    ),
                )
                conn.commit()
        return record

    def list_incidents(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM incidents ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                ).fetchall()
                return [
                    {
                        "incident_id": str(r["incident_id"]),
                        "timestamp": str(r["timestamp"]),
                        "session_id": str(r["session_id"]),
                        "frame_id": int(r["frame_id"]) if r["frame_id"] is not None else None,
                        "incident_type": str(r["incident_type"]),
                        "severity": str(r["severity"]),
                        "expected_hash": r["expected_hash"],
                        "actual_hash": r["actual_hash"],
                        "verification_result": str(r["verification_result"]),
                        "signature_status": r["signature_status"],
                        "description": str(r["description"]),
                        "details": json.loads(r["details_json"] or "{}"),
                    }
                    for r in rows
                ]

    def save_derived_crop(self, crop: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT INTO derived_crops (
                        crop_id, frame_id, created_at, file_path,
                        x, y, width, height, crop_hash, label
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        crop["crop_id"],
                        int(crop["frame_id"]),
                        crop["created_at"],
                        crop["file_path"],
                        int(crop["x"]),
                        int(crop["y"]),
                        int(crop["width"]),
                        int(crop["height"]),
                        crop["crop_hash"],
                        crop["label"],
                    ),
                )
                conn.commit()
        return crop

    def list_crops_for_frame(self, frame_id: int) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM derived_crops WHERE frame_id = ? ORDER BY created_at DESC",
                    (frame_id,),
                ).fetchall()
                return [dict(r) for r in rows]

    def get_crop(self, crop_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM derived_crops WHERE crop_id = ?", (crop_id,)
                ).fetchone()
                return dict(row) if row is not None else None

    def save_uploaded_video(self, video: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT OR REPLACE INTO uploaded_videos (
                        upload_id, filename, file_path, file_size_bytes,
                        duration_sec, fps, total_frames, width, height,
                        file_sha256, uploaded_at, session_id, investigation_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        video["upload_id"],
                        video["filename"],
                        video["file_path"],
                        int(video["file_size_bytes"]),
                        float(video["duration_sec"]),
                        float(video["fps"]),
                        int(video["total_frames"]),
                        int(video["width"]),
                        int(video["height"]),
                        video["file_sha256"],
                        video["uploaded_at"],
                        video.get("session_id"),
                        video.get("investigation_id"),
                    ),
                )
                conn.commit()
        self.record_evidence_audit_event(
            event_type="EVIDENCE_CREATED",
            investigation_id=video.get("investigation_id"),
            session_id=video.get("session_id"),
            actor="host",
            summary=f"Ingested original evidence file '{video['filename']}' ({int(video['file_size_bytes'])} bytes).",
            details={
                "upload_id": video["upload_id"],
                "file_sha256": video["file_sha256"],
            },
        )
        return video

    def update_uploaded_video_session(self, upload_id: str, session_id: str) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    "UPDATE uploaded_videos SET session_id = ? WHERE upload_id = ?",
                    (session_id, upload_id),
                )
                conn.commit()

    def get_uploaded_video(self, upload_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM uploaded_videos WHERE upload_id = ?",
                    (upload_id,),
                ).fetchone()
                return dict(row) if row is not None else None

    def find_uploaded_video_by_sha256(self, file_sha256: str) -> Optional[dict[str, Any]]:
        if not file_sha256:
            return None
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    """
                    SELECT * FROM uploaded_videos
                    WHERE file_sha256 = ?
                    ORDER BY uploaded_at DESC
                    LIMIT 1
                    """,
                    (str(file_sha256),),
                ).fetchone()
                return dict(row) if row is not None else None

    def find_uploaded_video_by_meta(
        self,
        *,
        filename: str,
        file_size_bytes: Optional[int] = None,
        file_sha256: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                if file_sha256:
                    row = conn.execute(
                        "SELECT * FROM uploaded_videos WHERE file_sha256 = ? ORDER BY uploaded_at DESC LIMIT 1",
                        (str(file_sha256),),
                    ).fetchone()
                    if row is not None:
                        return dict(row)
                if filename and file_size_bytes is not None:
                    row = conn.execute(
                        """
                        SELECT * FROM uploaded_videos
                        WHERE filename = ? AND file_size_bytes = ?
                        ORDER BY uploaded_at DESC
                        LIMIT 1
                        """,
                        (str(filename), int(file_size_bytes)),
                    ).fetchone()
                    if row is not None:
                        return dict(row)
                return None

    def list_uploaded_videos(self) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM uploaded_videos ORDER BY uploaded_at DESC"
                ).fetchall()
                return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Unified Forensic Investigations Persistence
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_investigation(row: sqlite3.Row) -> dict[str, Any]:
        uid = row["upload_id"]
        return {
            "investigation_id": str(row["investigation_id"]),
            "upload_id": uid,
            "session_id": row["session_id"],
            "source_id": row["source_id"],
            "reference_id": row["reference_id"],
            "latest_job_id": row["latest_job_id"],
            "filename": str(row["filename"]),
            "file_fingerprint": row["file_fingerprint"],
            "file_size_bytes": int(row["file_size_bytes"] or 0),
            "media_metadata": json.loads(row["media_metadata_json"] or "{}"),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
            "processing_status": str(row["processing_status"] or "UPLOADED"),
            "current_stage": str(row["current_stage"] or "file_validation"),
            "pipeline_stages": json.loads(row["pipeline_stages_json"] or "[]"),
            "progress_percent": float(row["progress_percent"] or 0.0),
            "frame_count": int(row["frame_count"] or 0),
            "verified_frames": int(row["verified_frames"] or 0),
            "affected_frames": int(row["affected_frames"] or 0),
            "verification_status": str(row["verification_status"] or "UNVERIFIABLE"),
            "verdict": row["verdict"],
            "failure_reason": row["failure_reason"],
            "mode": row["mode"],
            "checkpoints": json.loads(row["checkpoints_json"] or "[]"),
            "checkpoints_count": len(json.loads(row["checkpoints_json"] or "[]")),
            "evidence_summary": json.loads(row["evidence_summary_json"] or "{}"),
            "video_stream_url": f"/api/videos/{uid}/stream" if uid else None,
        }

    def upsert_investigation(self, data: dict[str, Any]) -> dict[str, Any]:
        inv_id = str(data["investigation_id"])
        now = utc_now_iso()
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                existing = conn.execute(
                    "SELECT * FROM investigations WHERE investigation_id = ?",
                    (inv_id,),
                ).fetchone()
                cur = self._row_to_investigation(existing) if existing is not None else {}

                merged_upload = data.get("upload_id", cur.get("upload_id"))
                merged_session = data.get("session_id", cur.get("session_id"))
                merged_source = data.get("source_id", cur.get("source_id"))
                merged_ref = data.get("reference_id", cur.get("reference_id"))
                merged_job = data.get("latest_job_id", cur.get("latest_job_id"))
                merged_filename = data.get("filename") or cur.get("filename") or "Unknown Source"
                merged_fp = data.get("file_fingerprint", cur.get("file_fingerprint"))
                merged_size = int(data.get("file_size_bytes", cur.get("file_size_bytes", 0)) or 0)
                merged_meta = data.get("media_metadata") if data.get("media_metadata") is not None else cur.get("media_metadata", {})
                created_at = cur.get("created_at") or data.get("created_at") or now
                updated_at = data.get("updated_at") or now
                proc_status = data.get("processing_status", cur.get("processing_status", "UPLOADED"))
                cur_stage = data.get("current_stage", cur.get("current_stage", "file_validation"))
                stages = data.get("pipeline_stages") if data.get("pipeline_stages") is not None else cur.get("pipeline_stages", [])
                pct = float(data.get("progress_percent", cur.get("progress_percent", 0.0)) or 0.0)
                frame_count = int(data.get("frame_count", cur.get("frame_count", 0)) or 0)
                verified_frames = int(data.get("verified_frames", cur.get("verified_frames", 0)) or 0)
                affected_frames = int(data.get("affected_frames", cur.get("affected_frames", 0)) or 0)
                ver_status = data.get("verification_status", cur.get("verification_status", "UNVERIFIABLE"))
                verdict = data.get("verdict", cur.get("verdict"))
                failure_reason = data.get("failure_reason", cur.get("failure_reason"))
                mode = data.get("mode", cur.get("mode"))
                checkpoints = data.get("checkpoints") if data.get("checkpoints") is not None else cur.get("checkpoints", [])
                ev_summary = data.get("evidence_summary") if data.get("evidence_summary") is not None else cur.get("evidence_summary", {})

                conn.execute(
                    """
                    INSERT OR REPLACE INTO investigations (
                        investigation_id, upload_id, session_id, source_id, reference_id,
                        latest_job_id, filename, file_fingerprint, file_size_bytes,
                        media_metadata_json, created_at, updated_at, processing_status,
                        current_stage, pipeline_stages_json, progress_percent, frame_count,
                        verified_frames, affected_frames, verification_status, verdict,
                        failure_reason, mode, checkpoints_json, evidence_summary_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        inv_id,
                        merged_upload,
                        merged_session,
                        merged_source,
                        merged_ref,
                        merged_job,
                        merged_filename,
                        merged_fp,
                        merged_size,
                        json.dumps(merged_meta),
                        created_at,
                        updated_at,
                        proc_status,
                        cur_stage,
                        json.dumps(stages),
                        pct,
                        frame_count,
                        verified_frames,
                        affected_frames,
                        ver_status,
                        verdict,
                        failure_reason,
                        mode,
                        json.dumps(checkpoints),
                        json.dumps(ev_summary),
                    ),
                )
                if merged_upload:
                    conn.execute(
                        "UPDATE uploaded_videos SET investigation_id = COALESCE(investigation_id, ?) WHERE upload_id = ?",
                        (inv_id, merged_upload),
                    )
                row = conn.execute(
                    "SELECT * FROM investigations WHERE investigation_id = ?",
                    (inv_id,),
                ).fetchone()
                conn.commit()
                return self._row_to_investigation(row)

    def get_investigation(self, investigation_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM investigations WHERE investigation_id = ?",
                    (investigation_id,),
                ).fetchone()
                if row is None:
                    return None
                inv = self._row_to_investigation(row)
                inc_count = int(
                    conn.execute(
                        "SELECT COUNT(*) FROM incidents WHERE session_id = ? OR details_json LIKE ?",
                        (inv.get("session_id") or "", f"%{investigation_id}%"),
                    ).fetchone()[0]
                )
                inv["incidents_count"] = inc_count
                return inv

    def get_investigation_by_upload(self, upload_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM investigations WHERE upload_id = ? ORDER BY updated_at DESC LIMIT 1",
                    (upload_id,),
                ).fetchone()
                return self._row_to_investigation(row) if row is not None else None

    def get_investigation_by_session(self, session_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM investigations WHERE session_id = ? ORDER BY updated_at DESC LIMIT 1",
                    (session_id,),
                ).fetchone()
                return self._row_to_investigation(row) if row is not None else None

    def list_investigations(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM investigations ORDER BY updated_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
                items: list[dict[str, Any]] = []
                for r in rows:
                    inv = self._row_to_investigation(r)
                    sess_id = inv.get("session_id")
                    inc_count = int(
                        conn.execute(
                            "SELECT COUNT(*) FROM incidents WHERE session_id = ? OR details_json LIKE ?",
                            (sess_id or "", f"%{inv['investigation_id']}%"),
                        ).fetchone()[0]
                    )
                    inv["incidents_count"] = inc_count
                    items.append(inv)
                return items

    def delete_investigation(self, investigation_id: str) -> bool:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                cur = conn.execute(
                    "DELETE FROM investigations WHERE investigation_id = ?",
                    (investigation_id,),
                )
                conn.commit()
                return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Trusted FrameSeal References & Verification History
    # ------------------------------------------------------------------

    def save_trusted_reference(self, ref: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT OR REPLACE INTO trusted_references (
                        reference_id, session_id, upload_id, filename, file_sha256,
                        extract_fps, max_frames, jpeg_quality, total_frames,
                        checkpoints_count, chain_head, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        ref["reference_id"],
                        ref["session_id"],
                        ref.get("upload_id"),
                        ref["filename"],
                        ref.get("file_sha256"),
                        float(ref.get("extract_fps", 2.0)),
                        int(ref.get("max_frames", 40)),
                        int(ref.get("jpeg_quality", 85)),
                        int(ref.get("total_frames", 0)),
                        int(ref.get("checkpoints_count", 0)),
                        ref.get("chain_head"),
                        ref["created_at"],
                    ),
                )
                conn.commit()
        return ref

    def list_trusted_references(self) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM trusted_references ORDER BY created_at DESC"
                ).fetchall()
                return [dict(r) for r in rows]

    def get_trusted_reference(self, reference_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT * FROM trusted_references WHERE reference_id = ? OR session_id = ? LIMIT 1",
                    (reference_id, reference_id),
                ).fetchone()
                return dict(row) if row is not None else None

    def record_evidence_audit_event(
        self,
        *,
        event_type: str,
        summary: str,
        investigation_id: Optional[str] = None,
        session_id: Optional[str] = None,
        report_id: Optional[str] = None,
        actor: str = "system",
        details: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        """Append an immutable custody / lifecycle audit event without mutating original evidence."""
        entry = {
            "event_id": f"evt_{uuid.uuid4().hex[:12]}",
            "investigation_id": investigation_id,
            "session_id": session_id,
            "report_id": report_id,
            "event_type": str(event_type),
            "actor": str(actor or "system"),
            "summary": str(summary),
            "details": details or {},
            "created_at": utc_now_iso(),
        }
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT INTO evidence_audit_events (
                    event_id, investigation_id, session_id, report_id,
                    event_type, actor, summary, details_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry["event_id"],
                    entry["investigation_id"],
                    entry["session_id"],
                    entry["report_id"],
                    entry["event_type"],
                    entry["actor"],
                    entry["summary"],
                    json.dumps(entry["details"]),
                    entry["created_at"],
                ),
            )
            conn.commit()
        return entry

    def list_evidence_audit_events(
        self,
        *,
        investigation_id: Optional[str] = None,
        session_id: Optional[str] = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            clauses: list[str] = []
            params: list[Any] = []
            if investigation_id and session_id:
                clauses.append("(investigation_id = ? OR session_id = ?)")
                params.extend([investigation_id, session_id])
            elif investigation_id:
                clauses.append("investigation_id = ?")
                params.append(investigation_id)
            elif session_id:
                clauses.append("session_id = ?")
                params.append(session_id)
            where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
            params.append(limit)
            rows = conn.execute(
                f"SELECT * FROM evidence_audit_events {where} ORDER BY created_at DESC LIMIT ?",
                tuple(params),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                details = {}
                try:
                    details = json.loads(r["details_json"] or "{}")
                except Exception:
                    pass
                out.append(
                    {
                        "event_id": str(r["event_id"]),
                        "investigation_id": r["investigation_id"],
                        "session_id": r["session_id"],
                        "report_id": r["report_id"],
                        "event_type": str(r["event_type"]),
                        "actor": str(r["actor"]),
                        "summary": str(r["summary"]),
                        "details": details,
                        "created_at": str(r["created_at"]),
                    }
                )
            return out

    def record_report_export(self, entry: dict[str, Any]) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                INSERT OR REPLACE INTO report_history (
                    report_id, investigation_id, session_id, source_id, filename,
                    format, summary_classification, report_sha256, frame_count,
                    checkpoint_count, created_by, created_at, summary_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(entry["report_id"]),
                    entry.get("investigation_id"),
                    entry.get("session_id"),
                    entry.get("source_id"),
                    str(entry.get("filename") or "Unknown Source"),
                    str(entry.get("format") or "json"),
                    str(entry.get("summary_classification") or "VERIFICATION_UNAVAILABLE"),
                    str(entry.get("report_sha256") or ""),
                    int(entry.get("frame_count", 0)),
                    int(entry.get("checkpoint_count", 0)),
                    str(entry.get("created_by") or "host"),
                    str(entry.get("created_at") or utc_now_iso()),
                    json.dumps(entry.get("summary") or {}),
                ),
            )
            conn.commit()
        return entry

    def list_report_history(
        self,
        *,
        investigation_id: Optional[str] = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if investigation_id:
                rows = conn.execute(
                    "SELECT * FROM report_history WHERE investigation_id = ? ORDER BY created_at DESC LIMIT ?",
                    (investigation_id, limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    "SELECT * FROM report_history ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                summary = {}
                try:
                    summary = json.loads(r["summary_json"] or "{}")
                except Exception:
                    pass
                out.append(
                    {
                        "report_id": str(r["report_id"]),
                        "investigation_id": r["investigation_id"],
                        "session_id": r["session_id"],
                        "source_id": r["source_id"],
                        "filename": str(r["filename"]),
                        "format": str(r["format"]),
                        "summary_classification": str(r["summary_classification"]),
                        "report_sha256": str(r["report_sha256"]),
                        "frame_count": int(r["frame_count"]),
                        "checkpoint_count": int(r["checkpoint_count"]),
                        "created_by": str(r["created_by"]),
                        "created_at": str(r["created_at"]),
                        "summary": summary,
                    }
                )
            return out

    def record_verification_history(self, entry: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT OR REPLACE INTO verification_history (
                        job_id, upload_id, filename, mode, verdict,
                        verified_frames, total_frames, affected_frames,
                        first_affected_frame, reason, reference_id,
                        duration_ms, created_at, details_json, investigation_id
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        entry["job_id"],
                        entry.get("upload_id"),
                        entry["filename"],
                        entry["mode"],
                        entry["verdict"],
                        int(entry.get("verified_frames", 0)),
                        int(entry.get("total_frames", 0)),
                        int(entry.get("affected_frames", 0)),
                        entry.get("first_affected_frame"),
                        entry.get("reason"),
                        entry.get("reference_id"),
                        float(entry.get("duration_ms", 0.0)),
                        entry["created_at"],
                        json.dumps(entry.get("details", {})),
                        entry.get("investigation_id"),
                    ),
                )
                conn.commit()
        self.record_evidence_audit_event(
            event_type="ANALYSIS_COMPLETED",
            investigation_id=entry.get("investigation_id"),
            session_id=entry.get("reference_id"),
            actor="host",
            summary=(
                f"Completed {entry['mode']} analysis on '{entry['filename']}': "
                f"verdict={entry['verdict']} ({entry.get('verified_frames', 0)}/{entry.get('total_frames', 0)} verified)."
            ),
            details={"job_id": entry["job_id"], "verdict": entry["verdict"]},
        )
        return entry

    def list_verification_history(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM verification_history ORDER BY created_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
                return [
                    {
                        "job_id": str(r["job_id"]),
                        "upload_id": r["upload_id"],
                        "filename": str(r["filename"]),
                        "mode": str(r["mode"]),
                        "verdict": str(r["verdict"]),
                        "verified_frames": int(r["verified_frames"]),
                        "total_frames": int(r["total_frames"]),
                        "affected_frames": int(r["affected_frames"]),
                        "first_affected_frame": (
                            int(r["first_affected_frame"])
                            if r["first_affected_frame"] is not None
                            else None
                        ),
                        "reason": r["reason"],
                        "reference_id": r["reference_id"],
                        "investigation_id": r["investigation_id"] if "investigation_id" in r.keys() else None,
                        "duration_ms": float(r["duration_ms"]),
                        "created_at": str(r["created_at"]),
                        "details": json.loads(r["details_json"] or "{}"),
                    }
                    for r in rows
                ]

    def get_verification_history_item(self, job_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                r = conn.execute(
                    "SELECT * FROM verification_history WHERE job_id = ?",
                    (job_id,),
                ).fetchone()
                if r is None:
                    return None
                return {
                    "job_id": str(r["job_id"]),
                    "upload_id": r["upload_id"],
                    "filename": str(r["filename"]),
                    "mode": str(r["mode"]),
                    "verdict": str(r["verdict"]),
                    "verified_frames": int(r["verified_frames"]),
                    "total_frames": int(r["total_frames"]),
                    "affected_frames": int(r["affected_frames"]),
                    "first_affected_frame": (
                        int(r["first_affected_frame"])
                        if r["first_affected_frame"] is not None
                        else None
                    ),
                    "reason": r["reason"],
                    "reference_id": r["reference_id"],
                    "investigation_id": r["investigation_id"] if "investigation_id" in r.keys() else None,
                    "duration_ms": float(r["duration_ms"]),
                    "created_at": str(r["created_at"]),
                    "details": json.loads(r["details_json"] or "{}"),
                }

    def record_checkpoint_verification(self, entry: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    INSERT OR REPLACE INTO checkpoint_verification_history (
                        verification_id, verified_at, session_id, total_checkpoints,
                        all_signatures_valid, all_heads_consistent, key_id, key_version,
                        public_key_fingerprint, summary, results_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        str(entry["verification_id"]),
                        str(entry["verified_at"]),
                        entry.get("session_id"),
                        int(entry.get("total_checkpoints", 0)),
                        1 if entry.get("all_signatures_valid", True) else 0,
                        1 if entry.get("all_heads_consistent", True) else 0,
                        entry.get("key_id"),
                        int(entry.get("key_version") or 1),
                        entry.get("public_key_fingerprint"),
                        str(entry.get("summary") or ""),
                        json.dumps(entry.get("results") or []),
                    ),
                )
                conn.commit()
        self.record_evidence_audit_event(
            event_type="VERIFICATION_EVENT",
            session_id=entry.get("session_id"),
            actor="host",
            summary=str(entry.get("summary") or "Executed Ed25519 checkpoint verification."),
            details={"verification_id": entry["verification_id"]},
        )
        return entry

    def list_checkpoint_verifications(self, limit: int = 30) -> list[dict[str, Any]]:
        with self._lock:
            with self._connect() as conn:
                rows = conn.execute(
                    "SELECT * FROM checkpoint_verification_history ORDER BY verified_at DESC LIMIT ?",
                    (limit,),
                ).fetchall()
                return [
                    {
                        "verification_id": str(r["verification_id"]),
                        "verified_at": str(r["verified_at"]),
                        "session_id": r["session_id"],
                        "total_checkpoints": int(r["total_checkpoints"]),
                        "all_signatures_valid": bool(r["all_signatures_valid"]),
                        "all_heads_consistent": bool(r["all_heads_consistent"]),
                        "key_id": r["key_id"],
                        "key_version": int(r["key_version"] or 1),
                        "public_key_fingerprint": r["public_key_fingerprint"],
                        "summary": str(r["summary"]),
                        "results": json.loads(r["results_json"] or "[]"),
                    }
                    for r in rows
                ]

    def update_integrity_state(
        self,
        *,
        integrity_status: str,
        valid_records: int,
        compromised_records: int,
    ) -> None:
        with self._lock:
            with self._connect() as conn:
                conn.execute("BEGIN IMMEDIATE")
                self._set_state_value(conn, "integrity_status", str(integrity_status))
                self._set_state_value(conn, "valid_records", str(int(valid_records)))
                self._set_state_value(
                    conn, "compromised_records", str(int(compromised_records))
                )
                conn.commit()

    def get_summary(self) -> dict[str, Any]:
        with self._lock:
            with self._connect() as conn:
                sim_active = self._is_simulation_active(conn)
                table = "sim_chain_records" if sim_active else "chain_records"
                cp_table = "sim_signed_checkpoints" if sim_active else "signed_checkpoints"

                total_records = int(
                    conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
                )
                checkpoints_count = int(
                    conn.execute(f"SELECT COUNT(*) FROM {cp_table}").fetchone()[0]
                )
                incidents_count = int(
                    conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
                )
                tail = conn.execute(
                    f"""
                    SELECT frame_id, chain_hash
                    FROM {table}
                    ORDER BY sequence_index DESC
                    LIMIT 1
                    """
                ).fetchone()

                default_status = (
                    IntegrityStatus.EMPTY.value
                    if total_records == 0
                    else IntegrityStatus.INTACT.value
                )
                integrity_status = self._get_state_value(
                    conn, "integrity_status", default_status
                )
                if total_records == 0:
                    integrity_status = IntegrityStatus.EMPTY.value

                valid_records = int(
                    self._get_state_value(conn, "valid_records", str(total_records))
                )
                compromised_records = int(
                    self._get_state_value(conn, "compromised_records", "0")
                )
                tamper_active = (
                    self._get_state_value(conn, "tamper_active", "0") == "1"
                )
                active_tamper_count = int(
                    self._get_state_value(conn, "active_tamper_count", "0")
                )
                snapshot_available = (
                    self._get_state_value(conn, "snapshot_available", "0") == "1"
                )
                stream_cut = self._get_state_value(conn, "sim_stream_cut", "0") == "1"

                return {
                    "total_records": total_records,
                    "valid_records": valid_records,
                    "compromised_records": compromised_records,
                    "latest_frame_id": int(tail["frame_id"]) if tail else None,
                    "latest_chain_hash": str(tail["chain_hash"]) if tail else None,
                    "integrity_status": integrity_status,
                    "tamper_active": tamper_active,
                    "active_tamper_count": active_tamper_count,
                    "snapshot_available": snapshot_available,
                    "checkpoints_count": checkpoints_count,
                    "incidents_count": incidents_count,
                    "stream_cut": stream_cut,
                }

    # ------------------------------------------------------------------
    # Phase 9: RBAC Tokens, Observer Sessions, WS Tickets & DB Health
    # ------------------------------------------------------------------

    def check_health(self) -> dict[str, Any]:
        """Execute a real SQLite probe, WAL mode check, and quick integrity verification."""
        try:
            with self._lock, self._connect() as conn:
                conn.execute("SELECT 1").fetchone()
                jm_row = conn.execute("PRAGMA journal_mode").fetchone()
                qc_row = conn.execute("PRAGMA quick_check(1)").fetchone()
            size_bytes = self.db_path.stat().st_size if self.db_path.is_file() else 0
            qc_val = str(qc_row[0]) if qc_row else "unknown"
            return {
                "ok": qc_val.lower() == "ok",
                "db_name": self.db_path.name,
                "size_bytes": int(size_bytes),
                "journal_mode": str(jm_row[0]) if jm_row else "unknown",
                "quick_check": qc_val,
                "error": None if qc_val.lower() == "ok" else qc_val,
            }
        except Exception as exc:
            return {
                "ok": False,
                "db_name": self.db_path.name,
                "size_bytes": 0,
                "journal_mode": "unavailable",
                "quick_check": "error",
                "error": str(exc),
            }

    def create_backup(
        self,
        backup_dir: Path | str,
        *,
        label: Optional[str] = None,
    ) -> dict[str, Any]:
        """Create an atomic, WAL-consistent SQLite backup verified with PRAGMA quick_check."""
        from app.security.hardening import ensure_within_directory, sanitize_filename

        target_dir = Path(backup_dir)
        target_dir.mkdir(parents=True, exist_ok=True)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        backup_id = f"bkp_{stamp}_{uuid.uuid4().hex[:8]}"
        safe_suffix = ""
        if label:
            safe_lbl = sanitize_filename(label, fallback="", max_len=32).rsplit(".", 1)[0]
            if safe_lbl:
                safe_suffix = f"_{safe_lbl}"
        filename = f"{backup_id}{safe_suffix}.sqlite3"
        final_path = ensure_within_directory(target_dir, filename)
        part_path = ensure_within_directory(target_dir, f".{filename}.part")

        try:
            with self._lock, self._connect() as src_conn:
                dst_conn = sqlite3.connect(str(part_path), timeout=30.0)
                try:
                    src_conn.backup(dst_conn)
                    dst_conn.commit()
                    qc_row = dst_conn.execute("PRAGMA quick_check(1)").fetchone()
                    qc_val = str(qc_row[0]) if qc_row else "unknown"
                    if qc_val.lower() != "ok":
                        raise RuntimeError(f"Backup integrity check failed: {qc_val}")
                finally:
                    dst_conn.close()

            part_path.replace(final_path)
            sha = hashlib.sha256()
            with open(final_path, "rb") as f:
                while True:
                    chunk = f.read(1024 * 1024)
                    if not chunk:
                        break
                    sha.update(chunk)

            if self._telemetry is not None:
                self._telemetry.record_event(
                    category="database",
                    code="BACKUP_CREATED",
                    message=f"Created verified SQLite backup '{filename}'.",
                    severity="INFO",
                    counter="backup_operations",
                    details={"backup_id": backup_id, "size_bytes": final_path.stat().st_size},
                )

            return {
                "backup_id": backup_id,
                "filename": filename,
                "size_bytes": int(final_path.stat().st_size),
                "sha256": sha.hexdigest(),
                "quick_check": "ok",
                "created_at": utc_now_iso(),
            }
        except Exception as exc:
            part_path.unlink(missing_ok=True)
            if self._telemetry is not None:
                self._telemetry.record_event(
                    category="database",
                    code="BACKUP_FAILED",
                    message=f"SQLite backup failed: {exc}",
                    severity="ERROR",
                    counter="database_errors",
                )
            raise

    def list_backups(self, backup_dir: Path | str) -> list[dict[str, Any]]:
        """List verified local SQLite backups sorted newest-first without leaking host filesystem paths."""
        from app.security.hardening import ensure_within_directory

        target_dir = Path(backup_dir)
        if not target_dir.is_dir():
            return []

        items: list[dict[str, Any]] = []
        for entry in sorted(target_dir.glob("*.sqlite3"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                safe_entry = ensure_within_directory(target_dir, entry.name)
            except ValueError:
                continue
            if not safe_entry.is_file():
                continue
            stat = safe_entry.stat()
            items.append(
                {
                    "backup_id": safe_entry.stem.split("_")[0] + "_" + safe_entry.stem.split("_")[1]
                    if len(safe_entry.stem.split("_")) >= 2
                    else safe_entry.stem,
                    "filename": safe_entry.name,
                    "size_bytes": int(stat.st_size),
                    "modified_at": datetime.fromtimestamp(stat.st_mtime, timezone.utc)
                    .replace(microsecond=0)
                    .isoformat()
                    .replace("+00:00", "Z"),
                }
            )
        return items

    def get_demo_session(self) -> dict[str, Any]:
        with self._lock, self._connect() as conn:
            return {
                "demo_session_id": self._get_state_value(conn, "demo_session_id", "demo_default"),
                "status": self._get_state_value(conn, "demo_session_status", "active"),
                "label": self._get_state_value(conn, "demo_session_label", "Four-Device Live Demonstration"),
                "created_at": self._get_state_value(conn, "demo_session_created_at", utc_now_iso()),
                "strict_host_auth": self._get_state_value(conn, "strict_host_auth", "0") == "1",
            }

    def set_strict_host_auth(self, locked: bool) -> bool:
        with self._lock, self._connect() as conn:
            self._set_state_value(conn, "strict_host_auth", "1" if locked else "0")
            return bool(locked)

    def start_new_demo_session(self, label: Optional[str] = None) -> dict[str, Any]:
        """Rotate to a fresh active demo session ID and revoke stale observer credentials."""
        now_iso = utc_now_iso()
        new_id = f"demo_{uuid.uuid4().hex[:10]}"
        eff_label = (label or "Four-Device Live Demonstration").strip() or "Four-Device Live Demonstration"
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(
                """
                UPDATE auth_tokens
                SET status = 'revoked', revoked_at = ?, token_hash = NULL, invite_hash = NULL
                WHERE role = 'observer' AND status IN ('pending', 'active')
                """,
                (now_iso,),
            )
            conn.execute("DELETE FROM ws_tickets WHERE role = 'observer'")
            conn.execute(
                "UPDATE live_sessions SET status = 'shutdown', ended_at = COALESCE(ended_at, ?) WHERE status = 'active'",
                (now_iso,),
            )
            conn.execute(
                """
                INSERT INTO live_sessions (session_id, label, status, investigation_id, created_at, ended_at)
                VALUES (?, ?, 'active', NULL, ?, NULL)
                """,
                (new_id, eff_label, now_iso),
            )
            self._set_state_value(conn, "demo_session_id", new_id)
            self._set_state_value(conn, "demo_session_status", "active")
            self._set_state_value(conn, "demo_session_label", eff_label)
            self._set_state_value(conn, "demo_session_created_at", now_iso)
            conn.commit()
        return {
            "demo_session_id": new_id,
            "status": "active",
            "label": eff_label,
            "created_at": now_iso,
        }

    def shutdown_demo_session(self) -> dict[str, Any]:
        """Revoke all observer tokens/tickets, disconnect all mobile cameras, and mark session ended."""
        now_iso = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            active_demo_id = self._get_state_value(conn, "demo_session_id", "demo_default")
            obs_cur = conn.execute(
                """
                UPDATE auth_tokens
                SET status = 'revoked', revoked_at = ?, invite_hash = NULL
                WHERE role = 'observer' AND status IN ('pending', 'active')
                """,
                (now_iso,),
            )
            dev_rows = conn.execute(
                "SELECT device_id, channel_id FROM devices WHERE device_type IN ('mobile_camera', 'browser_camera', 'laptop_camera') AND status != 'disconnected'"
            ).fetchall()
            disconnected_channels = [str(r["channel_id"]) for r in dev_rows if r["channel_id"]]
            disconnected_devices = [str(r["device_id"]) for r in dev_rows]
            conn.execute(
                """
                UPDATE devices
                SET status = 'disconnected', reconnect_token = NULL,
                    disconnected_at = ?, fps = 0.0
                WHERE device_type IN ('mobile_camera', 'browser_camera', 'laptop_camera') AND status != 'disconnected'
                """,
                (now_iso,),
            )
            conn.execute(
                """
                UPDATE pairing_sessions
                SET status = 'disconnected', reconnect_token = NULL
                WHERE status IN ('pending', 'paired')
                """
            )
            conn.execute(
                "UPDATE source_chains SET status = 'disconnected', fps = 0.0 WHERE device_id != 'dev_laptop_webcam'"
            )
            conn.execute(
                "UPDATE live_sessions SET status = 'shutdown', ended_at = ? WHERE session_id = ? OR status = 'active'",
                (now_iso, active_demo_id),
            )
            conn.execute("DELETE FROM ws_tickets")
            self._set_state_value(conn, "demo_session_status", "shutdown")
            conn.commit()
        return {
            "demo_session_id": active_demo_id,
            "revoked_observers": int(obs_cur.rowcount or 0),
            "disconnected_devices": disconnected_devices,
            "disconnected_channels": disconnected_channels,
            "status": "shutdown",
            "shutdown_at": now_iso,
        }

    def list_live_sessions(self, limit: int = 30) -> list[dict[str, Any]]:
        """List persisted active and historical live multi-device sessions with device & frame counts."""
        with self._lock, self._connect() as conn:
            sess_rows = conn.execute(
                "SELECT * FROM live_sessions ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            dev_rows = conn.execute(
                "SELECT * FROM devices WHERE device_type IN ('mobile_camera', 'browser_camera', 'laptop_camera') ORDER BY created_at ASC"
            ).fetchall()
            src_rows = conn.execute("SELECT * FROM source_chains").fetchall()
            src_by_dev = {str(s["device_id"]): dict(s) for s in src_rows}
            cp_rows = conn.execute("SELECT session_id, COUNT(*) AS c FROM signed_checkpoints GROUP BY session_id").fetchall()
            cp_by_sess = {str(c["session_id"]): int(c["c"]) for c in cp_rows}

            results: list[dict[str, Any]] = []
            for idx, sr in enumerate(sess_rows):
                sid = str(sr["session_id"])
                matched_devs = []
                for dr in dev_rows:
                    p_sid = dr["parent_session_id"] if "parent_session_id" in dr.keys() else None
                    if p_sid == sid or (p_sid is None and idx == len(sess_rows) - 1):
                        d_item = self._row_to_device(dr)
                        src = src_by_dev.get(str(dr["device_id"]))
                        if src:
                            d_item["source_frames"] = int(src.get("total_frames") or 0)
                            d_item["verification_status"] = src.get("verification_status", "UNVERIFIED")
                        matched_devs.append(d_item)

                dev_sessions = [str(d["session_id"]) for d in matched_devs if d.get("session_id")]
                total_frames = sum(
                    int(d.get("source_frames", d.get("frame_count", 0)) or 0)
                    for d in matched_devs
                )
                checkpoint_count = sum(cp_by_sess.get(ms, 0) for ms in dev_sessions)
                statuses = {str(d.get("verification_status") or "").upper() for d in matched_devs}
                if "COMPROMISED" in statuses or "TAMPERED" in statuses:
                    agg_status = "COMPROMISED"
                elif matched_devs and all(s == "INTACT" for s in statuses if s):
                    agg_status = "INTACT"
                elif total_frames > 0:
                    agg_status = "UNVERIFIED"
                else:
                    agg_status = "EMPTY"

                results.append(
                    {
                        "session_id": sid,
                        "label": str(sr["label"]),
                        "status": str(sr["status"]),
                        "investigation_id": sr["investigation_id"],
                        "created_at": str(sr["created_at"]),
                        "ended_at": sr["ended_at"],
                        "origin_assurance": "LIVE_CAPTURE_SESSION_BOUND",
                        "device_count": len(matched_devs),
                        "total_frames": total_frames,
                        "checkpoint_count": checkpoint_count,
                        "verification_status": agg_status,
                        "source_ids": [d["source_id"] for d in matched_devs if d.get("source_id")],
                        "device_sessions": dev_sessions,
                        "devices": matched_devs,
                    }
                )
            return results

    def issue_host_token(self, label: str = "Laptop 1 Host", ttl_seconds: int = 43200) -> dict[str, Any]:
        raw_token = f"fshost_{secrets.token_urlsafe(24)}"
        token_id = f"host_{uuid.uuid4().hex[:10]}"
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        exp_iso = (now_dt + timedelta(seconds=ttl_seconds)).isoformat()
        with self._lock, self._connect() as conn:
            demo_sess = self._get_state_value(conn, "demo_session_id", "demo_default")
            conn.execute(
                """
                INSERT INTO auth_tokens (
                    token_id, role, session_id, label, token_hash, invite_hash, status,
                    expires_at, created_at, claimed_at, metadata_json
                ) VALUES (?, 'host', ?, ?, ?, NULL, 'active', ?, ?, ?, '{}')
                """,
                (token_id, demo_sess, label, hash_token(raw_token), exp_iso, now_iso, now_iso),
            )
        return {
            "token_id": token_id,
            "role": "host",
            "host_token": raw_token,
            "demo_session_id": demo_sess,
            "expires_at": exp_iso,
        }

    def verify_host_token(self, raw_token: str) -> tuple[str, Optional[dict[str, Any]]]:
        if not raw_token or not raw_token.startswith("fshost_"):
            return "INVALID", None
        h = hash_token(raw_token)
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM auth_tokens WHERE role = 'host' AND token_hash = ? LIMIT 1",
                (h,),
            ).fetchone()
            if not row:
                return "INVALID", None
            if row["status"] == "revoked":
                return "REVOKED", None
            if row["expires_at"] <= now_iso or row["status"] == "expired":
                conn.execute("UPDATE auth_tokens SET status = 'expired', token_hash = NULL WHERE token_id = ?", (row["token_id"],))
                return "EXPIRED", None
            conn.execute("UPDATE auth_tokens SET last_seen_at = ? WHERE token_id = ?", (now_iso, row["token_id"]))
            return "OK", {
                "token_id": str(row["token_id"]),
                "role": "host",
                "label": str(row["label"]),
                "session_id": self._get_state_value(conn, "demo_session_id", str(row["session_id"])),
                "expires_at": str(row["expires_at"]),
            }

    def create_observer_invite(
        self,
        *,
        label: str = "Laptop 2 Observer",
        invite_ttl_seconds: int = 600,
        session_ttl_seconds: int = 14400,
    ) -> dict[str, Any]:
        invite_code = f"obsinv_{secrets.token_urlsafe(20)}"
        observer_id = f"obs_{uuid.uuid4().hex[:10]}"
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        invite_exp_iso = (now_dt + timedelta(seconds=invite_ttl_seconds)).isoformat()
        session_exp_iso = (now_dt + timedelta(seconds=session_ttl_seconds)).isoformat()
        clean_label = (label or "Laptop 2 Observer").strip() or "Laptop 2 Observer"

        with self._lock, self._connect() as conn:
            demo_sess = self._get_state_value(conn, "demo_session_id", "demo_default")
            if self._get_state_value(conn, "demo_session_status", "active") == "shutdown":
                demo_sess = f"demo_{uuid.uuid4().hex[:10]}"
                self._set_state_value(conn, "demo_session_id", demo_sess)
                self._set_state_value(conn, "demo_session_status", "active")
                self._set_state_value(conn, "demo_session_created_at", now_iso)
            conn.execute(
                """
                INSERT INTO auth_tokens (
                    token_id, role, session_id, label, token_hash, invite_hash, status,
                    expires_at, invite_expires_at, created_at, metadata_json
                ) VALUES (?, 'observer', ?, ?, NULL, ?, 'pending', ?, ?, ?, '{}')
                """,
                (observer_id, demo_sess, clean_label, hash_token(invite_code), session_exp_iso, invite_exp_iso, now_iso),
            )
        return {
            "observer_id": observer_id,
            "invite_code": invite_code,
            "label": clean_label,
            "session_id": demo_sess,
            "status": "pending",
            "invite_expires_at": invite_exp_iso,
            "expires_at": session_exp_iso,
            "invite_expires_in_sec": invite_ttl_seconds,
        }

    def exchange_observer_invite(
        self,
        invite_code: str,
        *,
        client_info: Optional[dict[str, Any]] = None,
    ) -> tuple[str, Optional[dict[str, Any]]]:
        if not invite_code:
            return "INVALID", None
        inv_hash = hash_token(invite_code.strip())
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM auth_tokens WHERE role = 'observer' AND invite_hash = ? LIMIT 1",
                (inv_hash,),
            ).fetchone()
            if not row:
                return "INVALID_OR_USED", None
            if row["status"] == "revoked":
                return "REVOKED", None
            if row["status"] != "pending":
                return "ALREADY_USED", None
            inv_exp = row["invite_expires_at"]
            if (inv_exp and inv_exp <= now_iso) or row["expires_at"] <= now_iso:
                conn.execute(
                    "UPDATE auth_tokens SET status = 'expired', invite_hash = NULL WHERE token_id = ?",
                    (row["token_id"],),
                )
                conn.commit()
                return "EXPIRED", None
            cur_demo = self._get_state_value(conn, "demo_session_id", "demo_default")
            cur_status = self._get_state_value(conn, "demo_session_status", "active")
            if cur_status == "shutdown" or str(row["session_id"]) != cur_demo:
                return "SESSION_MISMATCH", None

            raw_session_tok = f"fsobs_{secrets.token_urlsafe(24)}"
            meta_json = json.dumps(client_info or {})
            conn.execute(
                """
                UPDATE auth_tokens
                SET status = 'active',
                    token_hash = ?,
                    invite_hash = NULL,
                    claimed_at = ?,
                    last_seen_at = ?,
                    metadata_json = ?
                WHERE token_id = ? AND status = 'pending'
                """,
                (hash_token(raw_session_tok), now_iso, now_iso, meta_json, row["token_id"]),
            )
            conn.commit()
            return "OK", {
                "observer_id": str(row["token_id"]),
                "role": "observer",
                "label": str(row["label"]),
                "session_id": str(row["session_id"]),
                "expires_at": str(row["expires_at"]),
                "session_token": raw_session_tok,
            }

    def verify_observer_token(self, raw_token: str) -> tuple[str, Optional[dict[str, Any]]]:
        if not raw_token:
            return "INVALID", None
        h = hash_token(raw_token.strip())
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM auth_tokens WHERE role = 'observer' AND token_hash = ? LIMIT 1",
                (h,),
            ).fetchone()
            if not row:
                return "INVALID", None
            if row["status"] == "revoked":
                return "REVOKED", None
            if row["expires_at"] <= now_iso or row["status"] == "expired":
                conn.execute(
                    "UPDATE auth_tokens SET status = 'expired', token_hash = NULL WHERE token_id = ?",
                    (row["token_id"],),
                )
                return "EXPIRED", None
            if row["status"] != "active":
                return "REVOKED", None
            cur_demo = self._get_state_value(conn, "demo_session_id", "demo_default")
            cur_status = self._get_state_value(conn, "demo_session_status", "active")
            if cur_status == "shutdown" or str(row["session_id"]) != cur_demo:
                return "SESSION_MISMATCH", None

            conn.execute(
                "UPDATE auth_tokens SET last_seen_at = ? WHERE token_id = ?",
                (now_iso, row["token_id"]),
            )
            return "OK", {
                "observer_id": str(row["token_id"]),
                "role": "observer",
                "label": str(row["label"]),
                "session_id": str(row["session_id"]),
                "expires_at": str(row["expires_at"]),
                "claimed_at": row["claimed_at"],
                "last_seen_at": now_iso,
            }

    def list_observers(self, limit: int = 50) -> list[dict[str, Any]]:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE auth_tokens SET status = 'expired', token_hash = NULL, invite_hash = NULL
                WHERE role = 'observer' AND status IN ('pending', 'active')
                  AND ((status = 'pending' AND invite_expires_at IS NOT NULL AND invite_expires_at <= ?)
                       OR (expires_at <= ?))
                """,
                (now_iso, now_iso),
            )
            rows = conn.execute(
                """
                SELECT token_id, label, session_id, status, expires_at, invite_expires_at,
                       created_at, claimed_at, revoked_at, last_seen_at
                FROM auth_tokens
                WHERE role = 'observer'
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [
                {
                    "observer_id": str(r["token_id"]),
                    "label": str(r["label"]),
                    "session_id": str(r["session_id"]),
                    "status": str(r["status"]),
                    "expires_at": str(r["expires_at"]),
                    "invite_expires_at": r["invite_expires_at"],
                    "created_at": str(r["created_at"]),
                    "claimed_at": r["claimed_at"],
                    "revoked_at": r["revoked_at"],
                    "last_seen_at": r["last_seen_at"],
                }
                for r in rows
            ]

    def count_active_observers(self) -> dict[str, int]:
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            cur_demo = self._get_state_value(conn, "demo_session_id", "demo_default")
            active = int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM auth_tokens
                    WHERE role = 'observer' AND session_id = ? AND status = 'active' AND expires_at > ?
                    """,
                    (cur_demo, now_iso),
                ).fetchone()[0]
            )
            pending = int(
                conn.execute(
                    """
                    SELECT COUNT(*) FROM auth_tokens
                    WHERE role = 'observer' AND session_id = ? AND status = 'pending'
                      AND (invite_expires_at IS NULL OR invite_expires_at > ?) AND expires_at > ?
                    """,
                    (cur_demo, now_iso, now_iso),
                ).fetchone()[0]
            )
            revoked = int(
                conn.execute(
                    "SELECT COUNT(*) FROM auth_tokens WHERE role = 'observer' AND status = 'revoked'"
                ).fetchone()[0]
            )
            return {"active": active, "pending": pending, "revoked": revoked}

    def revoke_observer(self, observer_id: str) -> Optional[dict[str, Any]]:
        now_iso = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT token_id, label, session_id, status FROM auth_tokens WHERE token_id = ? AND role = 'observer'",
                (observer_id,),
            ).fetchone()
            if not row:
                return None
            conn.execute(
                """
                UPDATE auth_tokens
                SET status = 'revoked', revoked_at = ?, invite_hash = NULL
                WHERE token_id = ?
                """,
                (now_iso, observer_id),
            )
            conn.commit()
            return {
                "observer_id": str(row["token_id"]),
                "label": str(row["label"]),
                "session_id": str(row["session_id"]),
                "status": "revoked",
                "revoked_at": now_iso,
            }

    def revoke_observer_by_token(self, raw_token: str) -> bool:
        if not raw_token:
            return False
        now_iso = utc_now_iso()
        h = hash_token(raw_token)
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                UPDATE auth_tokens
                SET status = 'revoked', revoked_at = ?, invite_hash = NULL
                WHERE role = 'observer' AND token_hash = ?
                """,
                (now_iso, h),
            )
            return (cur.rowcount or 0) > 0

    def authenticate_camera_token(self, raw_token: str) -> tuple[str, Optional[dict[str, Any]]]:
        if not raw_token:
            return "INVALID", None
        h = hash_token(raw_token)
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM devices WHERE reconnect_token_hash = ? OR reconnect_token = ? LIMIT 1",
                (h, raw_token),
            ).fetchone()
            if not row:
                return "INVALID", None
            if row["status"] in ("disconnected", "expired"):
                return "DISCONNECTED", None
            exp = row["session_expires_at"]
            if exp and exp <= now_iso:
                conn.execute(
                    "UPDATE devices SET status = 'expired', reconnect_token = NULL, reconnect_token_hash = NULL WHERE device_id = ?",
                    (row["device_id"],),
                )
                return "EXPIRED", None
            return "OK", self._row_to_device(row, include_secret=False)

    def create_ws_ticket(
        self,
        *,
        role: str,
        session_id: str,
        actor_id: Optional[str],
        label: str = "",
        ttl_seconds: int = 45,
    ) -> dict[str, Any]:
        raw_ticket = f"wst_{secrets.token_urlsafe(18)}"
        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        exp_iso = (now_dt + timedelta(seconds=ttl_seconds)).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute(
                "DELETE FROM ws_tickets WHERE expires_at <= ? OR used_at IS NOT NULL",
                (now_iso,),
            )
            conn.execute(
                """
                INSERT INTO ws_tickets (
                    ticket_hash, role, session_id, actor_id, label, expires_at, created_at, used_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (hash_token(raw_ticket), role, session_id, actor_id, label, exp_iso, now_iso),
            )
        return {"ticket": raw_ticket, "expires_at": exp_iso, "role": role}

    def consume_ws_ticket(self, raw_ticket: str) -> tuple[str, Optional[dict[str, Any]]]:
        if not raw_ticket:
            return "INVALID", None
        h = hash_token(raw_ticket)
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._lock, self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute(
                "SELECT * FROM ws_tickets WHERE ticket_hash = ?",
                (h,),
            ).fetchone()
            if not row:
                return "INVALID", None
            if row["used_at"] is not None:
                return "USED", None
            if row["expires_at"] <= now_iso:
                return "EXPIRED", None
            conn.execute(
                "UPDATE ws_tickets SET used_at = ? WHERE ticket_hash = ?",
                (now_iso, h),
            )
            if str(row["role"]) == "observer" and row["actor_id"]:
                obs = conn.execute(
                    "SELECT status, expires_at, session_id FROM auth_tokens WHERE token_id = ? AND role = 'observer'",
                    (row["actor_id"],),
                ).fetchone()
                cur_demo = self._get_state_value(conn, "demo_session_id", "demo_default")
                cur_status = self._get_state_value(conn, "demo_session_status", "active")
                if not obs or obs["status"] != "active" or obs["expires_at"] <= now_iso or cur_status == "shutdown" or str(obs["session_id"]) != cur_demo:
                    conn.commit()
                    return "REVOKED", None
            conn.commit()
            return "OK", {
                "role": str(row["role"]),
                "session_id": str(row["session_id"]),
                "actor_id": row["actor_id"],
                "label": str(row["label"]),
            }
