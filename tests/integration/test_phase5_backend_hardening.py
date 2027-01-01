"""Phase 5: Backend Hardening, Input Security, Log Redaction, Backup Reliability, Rate Limiting & Telemetry Tests."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import logging
from pathlib import Path
import sqlite3
import sys

import cv2
import numpy as np
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import MAX_JSON_BODY_BYTES
from app.main import create_app
from app.security.hardening import (
    SecretRedactingFilter,
    ensure_within_directory,
    redact_text,
    sanitize_filename,
)
from app.security.signing import verify_checkpoint_signature_with_public_key


def _make_jpeg(label: str = "F", width: int = 160, height: int = 120) -> bytes:
    img = np.zeros((height, width, 3), dtype=np.uint8)
    img[:, :] = (20, 48, 84)
    cv2.putText(img, label, (12, 72), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (240, 240, 240), 2)
    ok, buf = cv2.imencode(".jpg", img, [int(cv2.IMWRITE_JPEG_QUALITY), 80])
    assert ok
    return bytes(buf)


def _make_mp4(path: Path, *, num_frames: int = 6) -> Path:
    fourcc = cv2.VideoWriter_fourcc(*"mp4v")
    writer = cv2.VideoWriter(str(path), fourcc, 6.0, (160, 120))
    assert writer.isOpened()
    try:
        for i in range(num_frames):
            img = np.zeros((120, 160, 3), dtype=np.uint8)
            img[:, :] = (18, 40 + i * 10, 90)
            cv2.putText(img, f"M{i+1}", (20, 70), cv2.FONT_HERSHEY_SIMPLEX, 0.65, (255, 255, 255), 2)
            writer.write(img)
    finally:
        writer.release()
    return path


def test_phase5_invalid_uploads_mime_magic_traversal_and_orphan_cleanup(tmp_path: Path) -> None:
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    orphan = uploads_dir / ".vid_orphan.mp4.part"
    orphan.write_bytes(b"stale partial upload")

    app = create_app(
        db_path=tmp_path / "phase5_uploads.db",
        keys_dir=tmp_path / "keys",
        uploads_dir=uploads_dir,
    )
    assert not orphan.exists(), "Orphaned .part upload should be swept during startup."

    valid_mp4 = _make_mp4(tmp_path / "sample.mp4")
    mp4_bytes = valid_mp4.read_bytes()

    with TestClient(app) as client:
        # 1. Spoofed MIME content type rejected even when bytes resemble MP4
        res_mime = client.post(
            "/api/videos/upload",
            files={"file": ("spoof.mp4", mp4_bytes, "text/html")},
        )
        assert res_mime.status_code == 415
        assert res_mime.json()["error"]["code"] == "UNSUPPORTED_MEDIA_TYPE"

        # 2. Executable disguised as .mp4 rejected by magic-byte inspection
        res_exe = client.post(
            "/api/videos/upload",
            files={"file": ("payload.mp4", b"MZ" + b"\x90" * 128, "video/mp4")},
        )
        assert res_exe.status_code == 400
        assert res_exe.json()["error"]["code"] == "INVALID_VIDEO_CONTENT"

        # 3. Empty file rejected cleanly with zero leftover files
        res_empty = client.post(
            "/api/videos/upload",
            files={"file": ("empty.mp4", b"", "video/mp4")},
        )
        assert res_empty.status_code == 400

        # 4. Path traversal filename sanitized safely and confined inside uploads_dir
        res_trav = client.post(
            "/api/videos/upload",
            files={"file": ("../../etc/passwd.mp4", mp4_bytes, "video/mp4")},
        )
        assert res_trav.status_code == 200
        body = res_trav.json()
        assert "/" not in body["filename"]
        assert ".." not in body["filename"]
        assert body["filename"] == "passwd.mp4"
        assert list(uploads_dir.glob("*.part")) == []

        health = client.get("/api/system/health").json()
        assert health["observability"]["counters"]["video_processing_failures"] >= 3


def test_phase5_unauthorized_access_path_traversal_and_private_key_isolation(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "phase5_rbac.db",
        keys_dir=tmp_path / "keys",
        uploads_dir=tmp_path / "uploads",
    )

    assert sanitize_filename("..\\..\\evil\x00name?.mp4") == "evilname_.mp4"
    escaped_raised = False
    try:
        ensure_within_directory(tmp_path / "crops", tmp_path / "keys" / "producer_ed25519.pem")
    except ValueError:
        escaped_raised = True
    assert escaped_raised

    with TestClient(app) as client:
        boot = client.post("/api/auth/host/bootstrap").json()
        host_hdr = {"Authorization": f"Bearer {boot['host_token']}"}
        inv = client.post(
            "/api/auth/observer-session",
            json={"label": "Phase5 Observer", "ttl_seconds": 600},
            headers=host_hdr,
        ).json()
        obs_ex = client.post(
            "/api/auth/observer/exchange",
            json={"invite_code": inv["invite_code"]},
        ).json()
        obs_hdr = {"Authorization": f"Bearer {obs_ex['session_token']}"}

        # Observer & remote anonymous blocked from backup creation and listing
        for hdr in (obs_hdr, {"Host": "192.168.1.40:5173", "X-Real-IP": "192.168.1.88"}):
            assert client.post("/api/system/backup", headers=hdr).status_code in (401, 403)
            assert client.get("/api/system/backups", headers=hdr).status_code in (401, 403)

        # Health endpoint for Observer must NOT leak host disk paths (`resources`)
        obs_health = client.get("/api/system/health", headers=obs_hdr)
        assert obs_health.status_code == 200
        assert "resources" not in obs_health.json()["observability"]
        assert "PRIVATE KEY" not in obs_health.text

        # Public key endpoint must never contain private keys
        pk_resp = client.get("/api/checkpoints/public-key", headers=obs_hdr)
        assert pk_resp.status_code == 200
        assert "PRIVATE KEY" not in pk_resp.text

        # Stream start file traversal / bad extension blocked
        bad_stream = client.post(
            "/api/stream/start",
            json={"source": "file", "file_path": "../../secrets.txt", "fps": 2.0},
            headers=host_hdr,
        )
        assert bad_stream.status_code == 400
        assert bad_stream.json()["error"]["code"] == "INVALID_SOURCE_PATH"

        # Tampered DB file_path pointing at producer private key blocked by directory containment
        ctx = app.state.ctx
        priv_path = tmp_path / "keys" / "producer_ed25519.pem"
        ctx.db.save_derived_crop(
            {
                "crop_id": "crop_evil_escape",
                "frame_id": 1,
                "created_at": "2027-01-01T00:00:00Z",
                "file_path": str(priv_path),
                "x": 0,
                "y": 0,
                "width": 10,
                "height": 10,
                "crop_hash": "a" * 64,
                "label": "evil",
            }
        )
        crop_escape_res = client.get("/api/crops/crop_evil_escape/image", headers=host_hdr)
        assert crop_escape_res.status_code == 403
        assert crop_escape_res.json()["error"]["code"] == "INVALID_FILE_PATH"


def test_phase5_malformed_requests_oversized_payloads_and_headers(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "phase5_limits.db",
        keys_dir=tmp_path / "keys",
        uploads_dir=tmp_path / "uploads",
    )

    with TestClient(app) as client:
        # Security headers present on responses
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.headers.get("X-Content-Type-Options") == "nosniff"
        assert health.headers.get("X-Frame-Options") == "SAMEORIGIN"
        assert health.headers.get("Referrer-Policy") == "no-referrer"
        assert health.headers.get("X-Request-ID")

        # Malformed JSON returns 400 VALIDATION_ERROR cleanly
        bad_json = client.post(
            "/api/stream/start",
            content=b"{not-valid-json",
            headers={"Content-Type": "application/json"},
        )
        assert bad_json.status_code == 400
        assert bad_json.json()["error"]["code"] == "VALIDATION_ERROR"

        # Declared oversized non-upload Content-Length rejected with 413
        oversized_hdr = client.post(
            "/api/verify",
            content=b"{}",
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(MAX_JSON_BODY_BYTES + 1024),
            },
        )
        assert oversized_hdr.status_code == 413
        assert oversized_hdr.json()["error"]["code"] == "REQUEST_BODY_TOO_LARGE"

        # Device frame ingest rejects executable/markup bytes & oversized decoded frame blobs
        p = client.post("/api/devices/pairing-session", json={"device_name": "SecCam"}).json()
        pair = client.post(
            f"/api/devices/pairing-session/{p['token']}/pair",
            json={"device_name": "SecCam", "device_type": "mobile_camera"},
        ).json()
        dev_id = pair["device_id"]
        cam_hdr = {"Authorization": f"Bearer {pair['reconnect_token']}"}

        script_b64 = base64.b64encode(b"<script>alert(1)</script>").decode("ascii")
        res_markup = client.post(
            f"/api/devices/{dev_id}/frames",
            json={"image_base64": script_b64, "client_seq": 1},
            headers=cam_hdr,
        )
        assert res_markup.status_code == 400

        too_big_b64 = base64.b64encode(b"\xff\xd8" + b"\x00" * (8 * 1024 * 1024 + 64)).decode("ascii")
        res_huge = client.post(
            f"/api/devices/{dev_id}/frames",
            json={"image_base64": too_big_b64, "client_seq": 2},
            headers=cam_hdr,
        )
        assert res_huge.status_code == 413


def test_phase5_signature_failure_and_tampered_evidence_telemetry(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "phase5_crypto.db",
        keys_dir=tmp_path / "keys",
        uploads_dir=tmp_path / "uploads",
    )

    with TestClient(app) as client:
        ctx = app.state.ctx
        jpg = _make_jpeg("CRYPTO")
        for i in range(16):
            ctx.db.append_frame_with_checkpoint(
                frame_bytes=jpg,
                timestamp=f"2027-01-01T00:00:{i:02d}Z",
                session_id="sec_test_sess",
            )

        # Clean verification succeeds
        ok_cp = client.post("/api/checkpoints/verify").json()
        assert ok_cp["is_valid"] is True
        assert ok_cp["all_signatures_valid"] is True

        # Rotate keypair; old checkpoints must still verify using archived public key identity
        rotated = ctx.signer.rotate_keypair(reason="Phase 5 rotation test")
        assert rotated["key_version"] == 2
        after_rotate = client.post("/api/checkpoints/verify").json()
        assert after_rotate["is_valid"] is True

        # Tamper a stored Ed25519 signature directly in SQLite -> verifier must catch & record incident
        with ctx.db._connect() as conn:
            conn.execute(
                "UPDATE signed_checkpoints SET signature_hex = ? WHERE checkpoint_number = 1",
                ("0" * 128,),
            )
            conn.commit()

        bad_cp = client.post("/api/checkpoints/verify").json()
        assert bad_cp["is_valid"] is False
        assert bad_cp["all_signatures_valid"] is False
        assert len(bad_cp["violations"]) >= 1

        # Independent helper also rejects forged checkpoint signature
        cp_row = ctx.db.get_checkpoints()[0]
        pub_id = ctx.signer.get_public_identity()
        valid_sig, _reason = verify_checkpoint_signature_with_public_key(
            cp_row,
            pub_id["public_key_pem"],
            trusted_keys=pub_id.get("trusted_keys"),
        )
        assert valid_sig is False

        # Trigger a SQLite error cleanly and verify database_errors telemetry increments
        try:
            with ctx.db._connect() as conn:
                conn.execute("SELECT * FROM nonexistent_table_probe")
        except sqlite3.Error:
            pass

        health = client.get("/api/system/health").json()
        assert health["observability"]["counters"]["verification_failures"] >= 1
        assert health["observability"]["counters"]["database_errors"] >= 1


def test_phase5_concurrent_ingest_online_backup_and_quick_check(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "phase5_backup.db",
        keys_dir=tmp_path / "keys",
        uploads_dir=tmp_path / "uploads",
    )

    with TestClient(app) as client:
        p = client.post("/api/devices/pairing-session", json={"device_name": "ConcurrentCam"}).json()
        pair = client.post(
            f"/api/devices/pairing-session/{p['token']}/pair",
            json={"device_name": "ConcurrentCam", "device_type": "mobile_camera"},
        ).json()
        dev_id = pair["device_id"]
        cam_hdr = {"Authorization": f"Bearer {pair['reconnect_token']}"}
        b64 = base64.b64encode(_make_jpeg("CONC")).decode("ascii")

        def _send_seq(seq: int) -> int:
            r = client.post(
                f"/api/devices/{dev_id}/frames",
                json={"image_base64": b64, "client_seq": seq, "fps": 5.0},
                headers=cam_hdr,
            )
            return r.status_code

        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(_send_seq, i) for i in range(1, 9)]
            bkp_res = client.post("/api/system/backup?label=phase5_live")
            codes = [f.result() for f in futs]

        assert all(code in (200, 409) for code in codes)
        assert bkp_res.status_code == 200
        bkp = bkp_res.json()["backup"]
        assert bkp["quick_check"] == "ok"
        assert len(bkp["sha256"]) == 64

        listed = client.get("/api/system/backups").json()
        assert listed["total"] >= 1
        assert "path" not in listed["backups"][0]

        bkp_file = app.state.ctx.backups_dir / bkp["filename"]
        assert bkp_file.is_file()
        conn = sqlite3.connect(str(bkp_file))
        try:
            assert conn.execute("PRAGMA quick_check(1)").fetchone()[0].lower() == "ok"
        finally:
            conn.close()


def test_phase5_interrupted_stream_rate_limit_and_log_redaction(tmp_path: Path) -> None:
    # 1. Secret redaction unit check across log records & raw strings
    priv_sample = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEIA==\n-----END PRIVATE KEY-----"
    raw_msg = (
        f"Leak attempt token=rec_abc123XYZ Authorization: Bearer fshost_secret9999 "
        f"obs=fsobs_token8888 inv=obsinv_7777 data:image/jpeg;base64,{'A'*80} {priv_sample}"
    )
    redacted = redact_text(raw_msg)
    for secret_frag in ("rec_abc123XYZ", "fshost_secret9999", "fsobs_token8888", "obsinv_7777", "MC4CAQAw", "AAAA" * 12):
        assert secret_frag not in redacted

    filt = SecretRedactingFilter()
    rec = logging.LogRecord(
        name="sakshya.test",
        level=logging.WARNING,
        pathname=__file__,
        lineno=1,
        msg="Token leaked: %s %s",
        args=("Bearer fshost_topsecret99", {"reconnect_token": "rec_secretval"}),
        exc_info=None,
    )
    assert filt.filter(rec) is True
    formatted = rec.getMessage()
    assert "fshost_topsecret99" not in formatted
    assert "rec_secretval" not in formatted

    # 2. Strict rate limiting triggers 429 with Retry-After and records telemetry
    app = create_app(
        db_path=tmp_path / "phase5_rl.db",
        keys_dir=tmp_path / "keys",
        uploads_dir=tmp_path / "uploads",
        rate_limits={"auth": (3, 60), "read": (200, 60), "admin": (20, 60), "upload": (20, 60), "ingest": (100, 60)},
        rate_limit_enabled=True,
    )
    with TestClient(app) as client:
        for _ in range(3):
            r = client.get("/api/auth/status")
            assert r.status_code == 200
        blocked = client.get("/api/auth/status")
        assert blocked.status_code == 429
        assert blocked.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
        assert int(blocked.headers["Retry-After"]) >= 1

        # 3. Interrupted stream & WS rejection record telemetry cleanly
        try:
            with client.websocket_connect("/ws/live?ticket=wst_invalid_token"):
                pass
        except Exception:
            pass

        health = client.get("/api/system/health").json()
        assert health["observability"]["counters"]["rate_limit_blocks"] >= 1
        assert health["observability"]["counters"]["auth_failures"] >= 1
