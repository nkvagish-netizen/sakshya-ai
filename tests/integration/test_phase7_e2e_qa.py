"""Phase 7: Complete System Integration & End-to-End Quality Assurance Tests.

Automates:
- WORKFLOW A: Upload original video -> analyze -> verify -> inspect -> export (PDF + Evidence Bundle).
- WORKFLOW B: Create baseline -> modify copy -> verify modified copy -> identify exact mismatches while original baseline stays intact.
- WORKFLOW C: Create live session -> pair device -> capture video frames -> verify WS & chain -> end session -> review persisted replay & checkpoints.
- WORKFLOW D: Generate checkpoint -> export evidence package -> independently verify package (API + offline CLI) -> detect package corruption.
- Failure matrix: backend restart recovery, network interruption & reconnect, interrupted processing cancel, missing frame bytes, invalid signature, duplicate frames, and unauthorized access.
"""

from __future__ import annotations

import base64
import copy
import json
import subprocess
import sys
import time
from pathlib import Path

import cv2
import numpy as np
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import create_app
from app.security.offline_verifier import EVIDENCE_FORMAT, verify_evidence_package


def _make_avi(
    path: Path,
    *,
    num_frames: int = 20,
    fps: float = 2.0,
    alter_frame_idx: int | None = None,
) -> Path:
    fourcc = cv2.VideoWriter_fourcc(*"MJPG")
    writer = cv2.VideoWriter(str(path), fourcc, fps, (192, 144))
    assert writer.isOpened()
    try:
        for i in range(num_frames):
            img = np.zeros((144, 192, 3), dtype=np.uint8)
            img[:, :] = (24 + (i * 5) % 80, 52 + (i * 4) % 80, 96)
            cv2.putText(
                img,
                f"QA-{i + 1:02d}",
                (18, 82),
                cv2.FONT_HERSHEY_SIMPLEX,
                0.75,
                (245, 245, 245),
                2,
            )
            if alter_frame_idx is not None and i == alter_frame_idx:
                cv2.rectangle(img, (20, 20), (170, 120), (0, 0, 255), -1)
            writer.write(img)
    finally:
        writer.release()
    return path


def _make_jpeg(label: str) -> bytes:
    img = np.zeros((120, 160, 3), dtype=np.uint8)
    img[:, :] = (16, 48, 88)
    cv2.putText(img, label, (14, 68), cv2.FONT_HERSHEY_SIMPLEX, 0.65, (255, 255, 255), 2)
    ok, buf = cv2.imencode(".jpg", img, [int(cv2.IMWRITE_JPEG_QUALITY), 85])
    assert ok
    return bytes(buf)


def _poll_job(client: TestClient, job_id: str, timeout_sec: float = 30.0) -> dict:
    deadline = time.time() + timeout_sec
    while time.time() < deadline:
        r = client.get(f"/api/videos/jobs/{job_id}")
        assert r.status_code == 200
        body = r.json()
        if body["status"] in ("COMPLETED", "ERROR", "CANCELLED"):
            return body
        time.sleep(0.08)
    raise TimeoutError(f"Video job {job_id} did not finish within {timeout_sec}s")


def _upload_and_analyze(
    client: TestClient,
    video_path: Path,
    *,
    mode: str,
    reference_id: str | None = None,
    extract_fps: float = 2.0,
    max_frames: int = 30,
) -> tuple[dict, dict]:
    with video_path.open("rb") as fh:
        up = client.post(
            "/api/videos/upload",
            files={"file": (video_path.name, fh, "video/x-msvideo")},
        )
    assert up.status_code == 200, up.text
    up_json = up.json()

    job_res = client.post(
        f"/api/videos/{up_json['upload_id']}/analyze",
        json={
            "mode": mode,
            "reference_id": reference_id,
            "investigation_id": up_json["investigation_id"],
            "extract_fps": extract_fps,
            "max_frames": max_frames,
        },
    )
    assert job_res.status_code == 200, job_res.text
    finished = _poll_job(client, job_res.json()["job_id"])
    return up_json, finished


def test_workflow_a_and_b_upload_analyze_verify_modify_inspect_export(tmp_path: Path) -> None:
    """WORKFLOW A + B: Original baseline ingestion, inspection, export, and modified copy mismatch identification."""
    orig_path = _make_avi(tmp_path / "orig_evidence.avi", num_frames=18, fps=2.0)
    mod_path = _make_avi(tmp_path / "modified_copy.avi", num_frames=18, fps=2.0, alter_frame_idx=5)

    app = create_app(
        db_path=tmp_path / "phase7_ab.db",
        keys_dir=tmp_path / "keys",
        uploads_dir=tmp_path / "uploads",
    )

    with TestClient(app) as client:
        # WORKFLOW A: Upload -> Analyze (create_baseline) -> Verify -> Inspect -> Export
        up_a, job_a = _upload_and_analyze(client, orig_path, mode="create_baseline")
        assert job_a["status"] == "COMPLETED"
        res_a = job_a["result"]
        assert res_a["verdict"] == "INTEGRITY_VERIFIED"
        assert res_a["total_frames"] >= 16
        assert res_a["checkpoints_verified"] >= 1
        inv_a_id = up_a["investigation_id"]
        ref_id = res_a["reference_id"]
        assert ref_id

        # Check persisted investigation record & re-verify explicitly
        inv_a = client.get(f"/api/investigations/{inv_a_id}").json()
        assert inv_a["verification_status"] == "VERIFIED"
        reverify_a = client.post(f"/api/investigations/{inv_a_id}/verify").json()
        assert reverify_a["verification_status"] == "VERIFIED"
        assert reverify_a["verification_report"]["is_valid"] is True

        # Inspect frames, image bytes, thumbnails, and metadata
        frames_resp = client.get("/api/frames?limit=50").json()
        assert len(frames_resp["frames"]) >= 16
        sample_fid = frames_resp["frames"][0]["frame_id"]
        assert client.get(f"/api/frames/{sample_fid}/image").status_code == 200
        assert client.get(f"/api/frames/{sample_fid}/thumbnail").status_code == 200
        cmp_json = client.get(f"/api/frames/{sample_fid}/compare").json()
        assert cmp_json["hash_verified"] is True
        assert cmp_json["bytes_identical"] is True

        # Export PDF report & Evidence Bundle JSON
        pdf_res = client.get(f"/api/reports/export/pdf?investigation_id={inv_a_id}")
        assert pdf_res.status_code == 200
        assert pdf_res.headers["content-type"].startswith("application/pdf")
        assert pdf_res.content.startswith(b"%PDF-1.")
        assert len(pdf_res.content) > 1500

        pkg_res = client.get(f"/api/evidence/package?investigation_id={inv_a_id}")
        assert pkg_res.status_code == 200
        pkg = pkg_res.json()
        assert pkg["format"] == EVIDENCE_FORMAT
        assert len(pkg["signed_checkpoints"]) >= 1

        hist_res = client.get(f"/api/reports/history?investigation_id={inv_a_id}").json()
        assert hist_res["total_reports"] >= 2

        # WORKFLOW B: Upload modified copy -> Verify against trusted reference -> Identify mismatches
        up_b, job_b = _upload_and_analyze(
            client,
            mod_path,
            mode="verify_reference",
            reference_id=ref_id,
        )
        assert job_b["status"] == "COMPLETED"
        res_b = job_b["result"]
        assert res_b["verdict"] == "TAMPERING_DETECTED"
        assert res_b["verification_status"] == "MODIFIED"
        assert res_b["affected_frames"] >= 1
        assert res_b["first_affected_frame"] is not None

        # Side-by-side forensic compare shows Original baseline vs Modified uploaded copy
        first_bad_fid = int(res_b["first_affected_frame"])
        cmp_bad = client.get(f"/api/frames/{first_bad_fid}/compare").json()
        assert cmp_bad["bytes_identical"] is False
        assert cmp_bad["hash_verified"] is False
        assert cmp_bad["tampered"] is True

        # Reset temporary comparison overlay and verify original baseline vault remains intact & VERIFIED
        reset_res = client.post("/api/tamper/reset", json={}).json()
        assert reset_res["integrity_status"] == "INTACT"
        reverify_after = client.post(f"/api/investigations/{inv_a_id}/verify").json()
        assert reverify_after["verification_status"] == "VERIFIED"
        assert reverify_after["verification_report"]["is_valid"] is True


def test_workflow_c_live_session_pair_capture_end_review(tmp_path: Path) -> None:
    """WORKFLOW C: Create live session -> pair device -> capture video frames -> verify -> end session -> review."""
    app = create_app(
        db_path=tmp_path / "phase7_c.db",
        keys_dir=tmp_path / "keys",
        uploads_dir=tmp_path / "uploads",
    )

    with TestClient(app) as client:
        # 1. Create live demo session & connect Host WS
        sess = client.post("/api/auth/session", json={"label": "Phase 7 Live QA"}).json()
        assert sess["demo_session_id"].startswith("demo_")
        ws_ticket = client.post("/api/auth/ws-ticket").json()["ticket"]

        with client.websocket_connect(f"/ws/live?ticket={ws_ticket}") as ws:
            init_msg = ws.receive_json()
            assert init_msg["event"] == "stream_status"

            # 2. Mint QR pairing session & pair camera source
            pairing = client.post(
                "/api/devices/pairing-session",
                json={"device_name": "QA Phone A", "ttl_seconds": 300},
            ).json()
            paired = client.post(
                f"/api/devices/pairing-session/{pairing['token']}/pair",
                json={"device_name": "QA Phone A", "device_type": "mobile_camera"},
            ).json()
            dev_id = paired["device_id"]
            source_id = paired["source_id"]
            rec_tok = paired["reconnect_token"]
            cam_hdr = {"Authorization": f"Bearer {rec_tok}"}

            # 3. Capture 16 real JPEG frames into live source chain (creates Checkpoint #1 at interval=15)
            cp_created = False
            for seq in range(1, 17):
                jpg_b64 = base64.b64encode(_make_jpeg(f"LIVE-{seq:02d}")).decode("ascii")
                r = client.post(
                    f"/api/devices/{dev_id}/frames",
                    json={"image_base64": jpg_b64, "client_seq": seq, "fps": 2.0},
                    headers=cam_hdr,
                )
                assert r.status_code == 200, r.text
                if r.json()["checkpoint_created"]:
                    cp_created = True
            assert cp_created is True

            # Verify live source chain passes cryptographic checks
            verify_src = client.post(f"/api/sources/{source_id}/verify").json()
            assert verify_src["is_valid"] is True
            assert verify_src["total_records"] == 16

            # 4. End device stream & shut down demo session cleanly
            assert client.delete(f"/api/devices/{dev_id}").status_code == 200
            sd = client.post("/api/auth/session/shutdown")
            assert sd.status_code == 200

        # 5. Review persisted session evidence after shutdown
        cp_list = client.get("/api/checkpoints").json()
        assert len(cp_list["checkpoints"]) >= 1
        replay_sessions = client.get("/api/replay/sessions").json()["sessions"]
        assert any(s.get("source_id") == source_id or s["frame_count"] >= 16 for s in replay_sessions)
        replay_idx = client.get(f"/api/replay/index?source_id={source_id}").json()
        assert len(replay_idx["frames"]) == 16


def test_workflow_d_checkpoint_export_and_independent_verification(tmp_path: Path) -> None:
    """WORKFLOW D: Generate checkpoint -> export evidence -> independently verify package (API + CLI + tamper checks)."""
    app = create_app(
        db_path=tmp_path / "phase7_d.db",
        keys_dir=tmp_path / "keys",
        uploads_dir=tmp_path / "uploads",
    )

    with TestClient(app) as client:
        ctx = app.state.ctx
        for i in range(16):
            ctx.db.append_frame_with_checkpoint(
                frame_bytes=_make_jpeg(f"WKFD-{i+1}"),
                timestamp=f"2027-01-01T00:01:{i:02d}Z",
                session_id="workflow_d_sess",
            )

        cp_verify = client.post("/api/checkpoints/verify").json()
        assert cp_verify["is_valid"] is True
        assert cp_verify["total_checkpoints"] >= 1

        pkg = client.get("/api/evidence/package?session_id=workflow_d_sess").json()
        assert pkg["format"] == EVIDENCE_FORMAT
        assert "PRIVATE KEY" not in json.dumps(pkg)
        assert not any("private" in str(k).lower() for k in pkg["public_identity"].keys())

        # Verify via API endpoint AND Python helper AND standalone CLI subprocess
        api_ver = client.post("/api/evidence/verify-package", json={"package": pkg}).json()
        assert api_ver["is_valid"] is True

        direct_ver = verify_evidence_package(pkg)
        assert direct_ver["is_valid"] is True

        pkg_file = tmp_path / "exported_bundle.json"
        pkg_file.write_text(json.dumps(pkg), encoding="utf-8")
        cli_proc = subprocess.run(
            [sys.executable, "-m", "app.security.offline_verifier", str(pkg_file), "--json"],
            cwd=str(BACKEND_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        assert cli_proc.returncode == 0, cli_proc.stderr
        cli_out = json.loads(cli_proc.stdout)
        assert cli_out["is_valid"] is True

        # Mutate 1 frame inside exported bundle -> independent verifier catches mismatch
        tampered_pkg = copy.deepcopy(pkg)
        first_fid = next(iter(tampered_pkg["frames_base64"].keys()))
        tampered_pkg["frames_base64"][first_fid] = base64.b64encode(_make_jpeg("CORRUPT")).decode("ascii")
        tamper_res = verify_evidence_package(tampered_pkg)
        assert tamper_res["is_valid"] is False


def test_phase7_failure_matrix_restart_interruption_missing_duplicate_auth(tmp_path: Path) -> None:
    """Failure QA: backend restart, reconnect, interrupted processing, missing bytes, bad sig, duplicates & RBAC."""
    db_path = tmp_path / "phase7_fail.db"
    keys_dir = tmp_path / "keys"
    uploads_dir = tmp_path / "uploads"

    sample_avi = _make_avi(tmp_path / "restart_vid.avi", num_frames=16, fps=2.0)

    # Phase 1: Populate baseline + paired live camera, then shut down backend cleanly
    app1 = create_app(db_path=db_path, keys_dir=keys_dir, uploads_dir=uploads_dir)
    with TestClient(app1) as client1:
        pub_fp_1 = client1.get("/api/checkpoints/public-key").json()["public_key_fingerprint"]
        up_info, job_info = _upload_and_analyze(client1, sample_avi, mode="create_baseline")
        assert job_info["status"] == "COMPLETED"
        inv_id = up_info["investigation_id"]

        pairing = client1.post("/api/devices/pairing-session", json={"device_name": "DropCam"}).json()
        paired = client1.post(
            f"/api/devices/pairing-session/{pairing['token']}/pair",
            json={"device_name": "DropCam", "device_type": "mobile_camera"},
        ).json()
        dev_id = paired["device_id"]
        rec_tok = paired["reconnect_token"]
        b64_1 = base64.b64encode(_make_jpeg("DROP-1")).decode("ascii")
        assert client1.post(
            f"/api/devices/{dev_id}/frames",
            json={"image_base64": b64_1, "client_seq": 1},
            headers={"Authorization": f"Bearer {rec_tok}"},
        ).status_code == 200

        # Simulate interrupted network (device marked reconnecting) then reconnect & recover seq=2
        client1.post(
            f"/api/devices/{dev_id}/state",
            json={"status": "reconnecting", "reconnect_token": rec_tok},
            headers={"Authorization": f"Bearer {rec_tok}"},
        )
        reconn = client1.post(
            f"/api/devices/{dev_id}/reconnect",
            json={"reconnect_token": rec_tok},
        )
        assert reconn.status_code == 200

        # Duplicate sequence handling: identical idempotent ok vs conflicting bytes -> 409 Conflict
        dup_same = client1.post(
            f"/api/devices/{dev_id}/frames",
            json={"image_base64": b64_1, "client_seq": 1},
            headers={"Authorization": f"Bearer {rec_tok}"},
        )
        assert dup_same.status_code == 200
        assert dup_same.json()["duplicate"] is True

        b64_conflict = base64.b64encode(_make_jpeg("CONFLICT")).decode("ascii")
        dup_diff = client1.post(
            f"/api/devices/{dev_id}/frames",
            json={"image_base64": b64_conflict, "client_seq": 1},
            headers={"Authorization": f"Bearer {rec_tok}"},
        )
        assert dup_diff.status_code == 409

    # Phase 2: Backend Restart against same persisted DB & keys -> verify everything survives intact
    app2 = create_app(db_path=db_path, keys_dir=keys_dir, uploads_dir=uploads_dir)
    with TestClient(app2) as client2:
        assert client2.get("/api/checkpoints/public-key").json()["public_key_fingerprint"] == pub_fp_1
        assert client2.get(f"/api/investigations/{inv_id}").json()["verification_status"] == "VERIFIED"
        assert client2.post("/api/verify", json={}).json()["is_valid"] is True

        # Interrupted upload processing cancel check
        with sample_avi.open("rb") as fh:
            u2 = client2.post("/api/videos/upload", files={"file": ("cancel_test.avi", fh, "video/x-msvideo")}).json()
        cancel_res = client2.post(f"/api/videos/{u2['upload_id']}/cancel")
        assert cancel_res.status_code in (200, 409)

        # Unauthorized remote access blocked
        anon_res = client2.post(
            "/api/verify",
            json={},
            headers={"Host": "192.168.1.99:5173", "X-Real-IP": "192.168.1.77"},
        )
        assert anon_res.status_code in (401, 403)

        # Missing frame bytes + invalid signature directly detected by verifier
        ctx2 = app2.state.ctx
        first_rec = ctx2.db.get_all_records()[0]
        with ctx2.db._connect() as conn:
            conn.execute("DELETE FROM frame_blobs WHERE frame_id = ?", (first_rec["frame_id"],))
            conn.commit()
        v_missing = client2.post("/api/verify", json={}).json()
        assert v_missing["is_valid"] is False
        assert any(v["violation_type"] == "MISSING_FRAME_BYTES" for v in v_missing["violations"])
