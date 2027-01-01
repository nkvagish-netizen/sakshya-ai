"""Phase 1 Unified Forensic Workflow integration test suite.

Covers:
1. Valid video upload + unified persistent investigation creation & metadata.
2. Content magic-byte validation (reject spoofed .mp4/.avi/.mov/.webm extensions).
3. Duplicate upload check & reuse/reject policies.
4. Real 8-stage pipeline completion + baseline creation & checkpoint creation.
5. Honest 5-state verification classification: VERIFIED, MODIFIED, MISSING, UNVERIFIABLE, PROCESSING ERROR.
6. Non-destructive Frame Explorer/Replay link navigation fields (frame index, timestamp, frame_hash, previous_hash, chain_hash, checkpoints, media_timestamp_ms).
7. Investigation persistence & full recovery across backend restart (simulating page refresh).
8. Observer RBAC read-only enforcement across new investigation endpoints.
"""

from __future__ import annotations

import sys
import time
from pathlib import Path

import cv2
import numpy as np
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[2] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import create_app


def _make_sample_avi(dest: Path, *, frames: int = 34, fps: float = 10.0, alter_idx: int | None = None) -> Path:
    fourcc = cv2.VideoWriter_fourcc(*"MJPG")
    writer = cv2.VideoWriter(str(dest), fourcc, fps, (320, 240))
    assert writer.isOpened()
    try:
        for i in range(frames):
            img = np.zeros((240, 320, 3), dtype=np.uint8)
            img[:, :] = (25 + (i * 4) % 80, 50, 75 + (i * 3) % 80)
            cv2.circle(img, (40 + (i * 8) % 240, 120), 22, (0, 230, 255), -1)
            if alter_idx is not None and i == alter_idx:
                cv2.rectangle(img, (10, 10), (300, 220), (0, 0, 255), -1)
            else:
                cv2.putText(img, f"INV #{i + 1:03d}", (20, 40), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (255, 255, 255), 2)
            writer.write(img)
    finally:
        writer.release()
    return dest


def _wait_job(client: TestClient, job_id: str, timeout: float = 20.0) -> dict:
    deadline = time.time() + timeout
    while time.time() < deadline:
        res = client.get(f"/api/videos/jobs/{job_id}")
        assert res.status_code == 200
        body = res.json()
        if body["status"] in ("COMPLETED", "ERROR", "CANCELLED"):
            return body
        time.sleep(0.05)
    raise TimeoutError(f"Job {job_id} timed out")


def test_phase1_unified_investigation_validation_states_and_persistence(tmp_path: Path) -> None:
    db_path = tmp_path / "phase1_unified.db"
    keys_dir = tmp_path / "keys"
    uploads_dir = tmp_path / "uploads"

    orig_video = _make_sample_avi(tmp_path / "evidence_original.avi", frames=34, fps=10.0)
    modified_video = _make_sample_avi(tmp_path / "evidence_modified.avi", frames=34, fps=10.0, alter_idx=6)

    app = create_app(db_path=db_path, keys_dir=keys_dir, uploads_dir=uploads_dir)
    with TestClient(app) as client:
        # 1. Magic-byte validation: NEVER trust extension alone
        spoofed_mp4 = tmp_path / "spoofed.mp4"
        spoofed_mp4.write_bytes(b"<!DOCTYPE html><html>not a valid mp4 container</html>")
        with open(spoofed_mp4, "rb") as f:
            r_spoof = client.post("/api/videos/upload", files={"file": ("spoofed.mp4", f, "video/mp4")})
        assert r_spoof.status_code == 400
        assert r_spoof.json()["error"]["code"] == "INVALID_VIDEO_CONTENT"

        spoofed_avi = tmp_path / "fake.avi"
        spoofed_avi.write_bytes(b"\xff\xd8\xff\xe0" + b"JPEG_MASQUERADING_AS_AVI" * 4)
        with open(spoofed_avi, "rb") as f:
            r_avi = client.post("/api/videos/upload", files={"file": ("fake.avi", f, "video/x-msvideo")})
        assert r_avi.status_code == 400
        assert r_avi.json()["error"]["code"] == "INVALID_VIDEO_CONTENT"

        # Corrupt MP4 header passing ftyp signature check but unreadable stream -> rejected cleanly
        corrupt_mp4 = tmp_path / "corrupt.mp4"
        corrupt_mp4.write_bytes(b"\x00\x00\x00\x18ftypisom" + b"\xff" * 64)
        with open(corrupt_mp4, "rb") as f:
            r_corrupt = client.post("/api/videos/upload", files={"file": ("corrupt.mp4", f, "video/mp4")})
        assert r_corrupt.status_code == 400
        assert r_corrupt.json()["error"]["code"] == "INVALID_VIDEO_FILE"

        # 2. Valid upload creates persistent Investigation record with metadata
        with open(orig_video, "rb") as f:
            r_up = client.post("/api/videos/upload", files={"file": ("evidence_original.avi", f, "video/x-msvideo")})
        assert r_up.status_code == 200, r_up.text
        up_data = r_up.json()
        upload_id = up_data["upload_id"]
        inv_id = up_data["investigation_id"]
        assert inv_id.startswith("inv_")
        assert len(up_data["file_sha256"]) == 64
        assert up_data["is_duplicate"] is False

        # 3. Duplicate upload detection & reuse/reject policy
        r_dup_chk = client.post(
            "/api/videos/check-duplicate",
            json={
                "filename": "evidence_original.avi",
                "file_size_bytes": up_data["file_size_bytes"],
                "file_sha256": up_data["file_sha256"],
            },
        )
        assert r_dup_chk.status_code == 200
        assert r_dup_chk.json()["is_duplicate"] is True

        with open(orig_video, "rb") as f:
            r_reuse = client.post(
                "/api/videos/upload?duplicate_policy=reuse",
                files={"file": ("evidence_original.avi", f, "video/x-msvideo")},
            )
        assert r_reuse.status_code == 200
        assert r_reuse.json()["reused_existing"] is True
        assert r_reuse.json()["upload_id"] == upload_id

        with open(orig_video, "rb") as f:
            r_reject = client.post(
                "/api/videos/upload?duplicate_policy=reject",
                files={"file": ("evidence_original.avi", f, "video/x-msvideo")},
            )
        assert r_reject.status_code == 409
        assert r_reject.json()["error"]["code"] == "DUPLICATE_VIDEO"

        # 4. Unreferenced inspection -> MUST be UNVERIFIABLE (never MODIFIED)
        r_insp = client.post(
            f"/api/videos/{upload_id}/analyze",
            json={"mode": "inspect_unreferenced", "investigation_id": inv_id, "extract_fps": 5.0, "max_frames": 20},
        )
        assert r_insp.status_code == 200
        job_insp = _wait_job(client, r_insp.json()["job_id"])
        assert job_insp["status"] == "COMPLETED"
        assert job_insp["result"]["verification_status"] == "UNVERIFIABLE"
        p_ids = [s["id"] for s in job_insp["pipeline_stages"]]
        assert p_ids == [
            "file_validation",
            "metadata_extraction",
            "frame_extraction",
            "frame_fingerprinting",
            "hash_chain_generation",
            "checkpoint_creation",
            "integrity_verification",
            "analysis_completion",
        ]

        # 5. Baseline creation -> VERIFIED + 8 completed stages + Ed25519 checkpoint + complete Frame Explorer metadata
        r_base = client.post(
            f"/api/videos/{upload_id}/analyze",
            json={"mode": "create_baseline", "investigation_id": inv_id, "extract_fps": 5.0, "max_frames": 20},
        )
        assert r_base.status_code == 200
        job_base = _wait_job(client, r_base.json()["job_id"])
        assert job_base["status"] == "COMPLETED"
        res_base = job_base["result"]
        assert res_base["verification_status"] == "VERIFIED"
        assert res_base["investigation_id"] == inv_id
        assert all(s["status"] == "done" for s in job_base["pipeline_stages"])
        ref_id = res_base["reference_id"]

        inv_detail = client.get(f"/api/investigations/{inv_id}").json()
        assert inv_detail["verification_status"] == "VERIFIED"
        assert inv_detail["frame_count"] >= 16
        assert inv_detail["checkpoints_count"] >= 1
        assert len(inv_detail["evidence_records"]) >= 16
        sample_rec = inv_detail["evidence_records"][1]
        for field in ("frame_id", "timestamp", "frame_hash", "previous_hash", "chain_hash"):
            assert sample_rec.get(field)
        f_state = inv_detail["frame_states"][str(sample_rec["frame_id"])]
        assert f_state["result_state"] == "VERIFIED"

        # 6. Tampered candidate upload -> MODIFIED (not UNVERIFIABLE)
        with open(modified_video, "rb") as f:
            r_mod_up = client.post("/api/videos/upload", files={"file": ("evidence_modified.avi", f, "video/x-msvideo")})
        assert r_mod_up.status_code == 200
        mod_upload_id = r_mod_up.json()["upload_id"]
        mod_inv_id = r_mod_up.json()["investigation_id"]

        r_mod_job = client.post(
            f"/api/videos/{mod_upload_id}/analyze",
            json={"mode": "verify_reference", "reference_id": ref_id, "investigation_id": mod_inv_id},
        )
        assert r_mod_job.status_code == 200
        mod_done = _wait_job(client, r_mod_job.json()["job_id"])
        assert mod_done["result"]["verification_status"] == "MODIFIED"
        assert mod_done["result"]["first_affected_frame"] is not None

        # Clean up candidate sim overlay before testing MISSING state on original investigation
        client.post("/api/tamper/reset", json={"clear_all": False})

        # 7. Missing frame detection -> verification_status == MISSING cleanly
        r_del_sim = client.post(
            "/api/tamper/simulate",
            json={"tamper_type": "delete_frames", "target_frame_id": 5, "upload_id": upload_id},
        )
        assert r_del_sim.status_code == 200
        r_reverify = client.post(f"/api/investigations/{inv_id}/verify")
        assert r_reverify.status_code == 200
        missing_detail = r_reverify.json()
        assert missing_detail["verification_status"] == "MISSING"
        assert missing_detail["failure_reason"]
        assert missing_detail["frame_states"]["5"]["result_state"] == "MISSING"

        # Reset sim restores VERIFIED cleanly
        client.post("/api/tamper/reset", json={"clear_all": False})
        assert client.post(f"/api/investigations/{inv_id}/verify").json()["verification_status"] == "VERIFIED"

        # 8. Observer RBAC checks on new investigation routes
        obs_sess = client.post("/api/auth/observer-session", json={"label": "Phase1 Observer"}).json()
        obs_ex = client.post("/api/auth/observer/exchange", json={"invite_code": obs_sess["invite_code"]}).json()
        obs_hdr = {"Authorization": f"Bearer {obs_ex['session_token']}"}
        assert client.get("/api/investigations", headers=obs_hdr).status_code == 200
        assert client.get(f"/api/investigations/{inv_id}", headers=obs_hdr).status_code == 200
        assert client.post(f"/api/investigations/{inv_id}/verify", headers=obs_hdr).status_code == 403
        assert client.delete(f"/api/investigations/{inv_id}", headers=obs_hdr).status_code == 403

    # 9. Page refresh / server restart recovery
    app2 = create_app(db_path=db_path, keys_dir=keys_dir, uploads_dir=uploads_dir)
    with TestClient(app2) as client2:
        listed = client2.get("/api/investigations").json()
        assert listed["total"] >= 2
        recovered = client2.get(f"/api/investigations/{inv_id}").json()
        assert recovered["investigation_id"] == inv_id
        assert recovered["filename"] == "evidence_original.avi"
        assert recovered["verification_status"] == "VERIFIED"
        assert recovered["frame_count"] >= 16
        assert recovered["checkpoints_count"] >= 1
        assert recovered["video_stream_url"] == f"/api/videos/{upload_id}/stream"

        scoped_cps = client2.get(f"/api/checkpoints?investigation_id={inv_id}").json()
        assert scoped_cps["total_checkpoints"] >= 1
        assert scoped_cps["all_signatures_valid"] is True

        scoped_rep = client2.get(f"/api/reports/export?investigation_id={inv_id}").json()
        assert scoped_rep["investigation_id"] == inv_id
        assert scoped_rep["verification_status"] == "VERIFIED"
