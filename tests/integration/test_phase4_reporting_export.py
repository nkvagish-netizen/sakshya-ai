"""Phase 4: Forensic Evidence Reporting, PDF Generation, Manifest & Audit Trail Tests."""

from __future__ import annotations

import base64
import copy
import json
import re
import sys
import time
import zlib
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


def _make_avi_video(path: Path, frame_count: int = 16, fps: float = 2.0) -> None:
    fourcc = cv2.VideoWriter_fourcc(*"MJPG")
    writer = cv2.VideoWriter(str(path), fourcc, fps, (160, 120))
    assert writer.isOpened()
    try:
        for i in range(frame_count):
            img = np.zeros((120, 160, 3), dtype=np.uint8)
            img[:, :] = ((i * 19) % 200 + 25, 85, (i * 31) % 200 + 20)
            cv2.putText(img, f"RPT{i:02d}", (16, 72), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (255, 255, 255), 2)
            writer.write(img)
    finally:
        writer.release()


def _extract_pdf_text_streams(pdf_bytes: bytes) -> str:
    """Decompress FlateDecode PDF content streams for structural & content assertions."""
    chunks: list[str] = []
    for m in re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", pdf_bytes, flags=re.DOTALL):
        try:
            chunks.append(zlib.decompress(m.group(1)).decode("latin-1", errors="replace"))
        except Exception:
            pass
    return "\n".join(chunks)


def _upload_and_analyze(
    client: TestClient,
    headers: dict[str, str],
    avi_path: Path,
    *,
    mode: str = "create_baseline",
) -> tuple[str, str]:
    with avi_path.open("rb") as fh:
        up = client.post(
            "/api/videos/upload",
            files={"file": (avi_path.name, fh, "video/x-msvideo")},
            headers=headers,
        )
    assert up.status_code == 200, up.text
    up_json = up.json()
    upload_id = up_json["upload_id"]
    inv_id = up_json["investigation_id"]

    job_resp = client.post(
        f"/api/videos/{upload_id}/analyze",
        json={
            "mode": mode,
            "investigation_id": inv_id,
            "extract_fps": 2.0,
            "max_frames": 30,
        },
        headers=headers,
    )
    assert job_resp.status_code == 200, job_resp.text
    job_id = job_resp.json()["job_id"]

    job_state = None
    for _ in range(60):
        poll = client.get(f"/api/videos/jobs/{job_id}", headers=headers)
        assert poll.status_code == 200
        job_state = poll.json()
        if job_state["status"] in ("COMPLETED", "FAILED"):
            break
        time.sleep(0.1)
    assert job_state is not None and job_state["status"] == "COMPLETED"
    return inv_id, upload_id


def test_phase4_pdf_report_evidence_package_manifest_audit_and_tamper_checks(tmp_path: Path) -> None:
    vid_baseline = tmp_path / "phase4_baseline.avi"
    vid_inspect = tmp_path / "phase4_inspect.avi"
    _make_avi_video(vid_baseline, frame_count=16, fps=2.0)
    _make_avi_video(vid_inspect, frame_count=4, fps=2.0)

    app = create_app(
        db_path=tmp_path / "phase4.db",
        keys_dir=tmp_path / "keys",
        uploads_dir=tmp_path / "uploads",
    )

    with TestClient(app) as client:
        host_token = client.post("/api/auth/host/bootstrap").json()["host_token"]
        host_hdr = {"Authorization": f"Bearer {host_token}"}

        # Empty state returns Honest INCOMPLETE_EVIDENCE classification
        empty_rep = client.get("/api/reports/export", headers=host_hdr)
        assert empty_rep.status_code == 200
        assert empty_rep.json()["evidence_summary"]["code"] == "INCOMPLETE_EVIDENCE"

        # 1. Create verified investigation baseline (>= 16 frames -> Checkpoint #1)
        inv_id, _ = _upload_and_analyze(client, host_hdr, vid_baseline, mode="create_baseline")
        ver_resp = client.post(f"/api/investigations/{inv_id}/verify", headers=host_hdr)
        assert ver_resp.status_code == 200
        assert ver_resp.json()["verification_status"] == "VERIFIED"

        # 2. Fetch structured JSON forensic report & assert all required fields
        rep_resp = client.get(f"/api/reports/export?investigation_id={inv_id}", headers=host_hdr)
        assert rep_resp.status_code == 200
        rep = rep_resp.json()
        assert "PRIVATE" not in rep_resp.text
        assert rep["product"] == "SAKSHYA"
        assert rep["investigation_id"] == inv_id
        assert rep["report_id"].startswith("rep_")
        assert rep["exported_at"]
        assert rep["source_metadata"]["original_filename"] == "phase4_baseline.avi"
        assert rep["source_metadata"]["file_size_bytes"] > 0
        assert len(rep["source_metadata"]["original_file_sha256"]) == 64
        assert rep["source_metadata"]["frame_count"] >= 16
        assert rep["fingerprint_methodology"]["chain_protocol"] == "FS1-LINK"
        assert rep["hash_chain_summary"]["total_records"] >= 16
        assert rep["checkpoint_summary"]["total_checkpoints"] >= 1
        assert rep["checkpoint_summary"]["ed25519_signature_status"] == "VERIFIED"
        assert rep["evidence_summary"]["code"] == "VERIFIED_AGAINST_REFERENCE"
        assert "establishes" in rep["evidence_summary"]
        assert "does_not_establish" in rep["evidence_summary"]
        assert len(rep["frame_evidence"]) >= 16
        assert rep["frame_evidence"][0]["frame_fingerprint"]
        assert rep["original_vs_derived"]["original_source"]["immutable"] is True
        assert len(rep["scope_and_limitations"]) >= 4

        # 3. Generate and inspect real binary multi-page PDF 1.4
        pdf_resp = client.get(f"/api/reports/export/pdf?investigation_id={inv_id}", headers=host_hdr)
        assert pdf_resp.status_code == 200
        assert pdf_resp.headers["content-type"].startswith("application/pdf")
        assert pdf_resp.headers["x-sakshya-report-id"].startswith("rep_")
        pdf_bytes = pdf_resp.content
        assert pdf_bytes.startswith(b"%PDF-1.4")
        assert b"%%EOF" in pdf_bytes[-32:]
        assert b"PRIVATE" not in pdf_bytes

        pdf_text = _extract_pdf_text_streams(pdf_bytes)
        for required_marker in (
            "SAKSHYA",
            inv_id,
            "phase4_baseline.avi",
            "VERIFIED AGAINST RECORDED REFERENCE",
            "FS1-LINK",
            "Ed25519",
            "PER-FRAME CRYPTOGRAPHIC EVIDENCE LEDGER",
            "VERIFICATION SCOPE & CRYPTOGRAPHIC LIMITATIONS",
            "Page 1 of",
        ):
            assert required_marker in pdf_text, f"Missing marker in PDF stream: {required_marker}"

        # 4. Export verification packages (default without original media vs explicit include_original_media=true)
        pkg_no_media = client.get(
            f"/api/evidence/package?investigation_id={inv_id}&include_original_media=false",
            headers=host_hdr,
        ).json()
        assert pkg_no_media["format"] == EVIDENCE_FORMAT
        assert pkg_no_media["original_media_included"] is False
        assert pkg_no_media["original_media"] is None
        assert "manifest" in pkg_no_media
        assert pkg_no_media["manifest"]["manifest_digest"]
        assert "chain_records.json" in pkg_no_media["manifest"]["files"]
        assert all(verify_evidence_package(pkg_no_media)["checks"].values())

        pkg_with_media = client.get(
            f"/api/evidence/package?investigation_id={inv_id}&include_original_media=true",
            headers=host_hdr,
        ).json()
        assert pkg_with_media["original_media_included"] is True
        assert pkg_with_media["original_media"] is not None
        assert (
            f"original_media/{pkg_with_media['original_media']['filename']}"
            in pkg_with_media["manifest"]["files"]
        )
        ver_with_media = client.post(
            "/api/evidence/verify-package",
            json={"package": pkg_with_media},
            headers=host_hdr,
        )
        assert ver_with_media.status_code == 200
        assert ver_with_media.json()["is_valid"] is True
        assert all(ver_with_media.json()["checks"].values())

        # 5. Malformed, incomplete, and modified evidence packages fail cleanly
        # Modified chain record after manifest generation
        mod_chain = copy.deepcopy(pkg_with_media)
        mod_chain["chain_records"][0]["timestamp"] = "2099-01-01T00:00:00.000Z"
        r_mod_chain = verify_evidence_package(mod_chain)
        assert r_mod_chain["is_valid"] is False
        assert r_mod_chain["checks"]["manifest_valid"] is False
        assert r_mod_chain["checks"]["chain_linkage_valid"] is False

        # Modified embedded original media bytes
        mod_media = copy.deepcopy(pkg_with_media)
        orig_raw = base64.b64decode(mod_media["original_media"]["data_base64"])
        mod_media["original_media"]["data_base64"] = base64.b64encode(orig_raw + b"\x00").decode("ascii")
        r_mod_media = verify_evidence_package(mod_media)
        assert r_mod_media["is_valid"] is False
        assert r_mod_media["checks"]["manifest_valid"] is False

        # Modified manifest digest directly
        mod_dig = copy.deepcopy(pkg_with_media)
        mod_dig["manifest"]["manifest_digest"] = "0" * 64
        r_mod_dig = verify_evidence_package(mod_dig)
        assert r_mod_dig["is_valid"] is False
        assert r_mod_dig["checks"]["manifest_valid"] is False

        # Malformed root / records / manifest / base64
        assert verify_evidence_package(["not-a-dict"])["is_valid"] is False  # type: ignore[arg-type]
        bad_recs = copy.deepcopy(pkg_no_media)
        bad_recs["chain_records"] = ["corrupted-entry"]
        bad_recs["record_count"] = 1
        assert verify_evidence_package(bad_recs)["error_code"] == "MALFORMED_EVIDENCE_PACKAGE"

        bad_cnt = copy.deepcopy(pkg_no_media)
        bad_cnt["record_count"] = "not-an-int"
        assert verify_evidence_package(bad_cnt)["error_code"] == "MALFORMED_EVIDENCE_PACKAGE"

        bad_b64 = copy.deepcopy(pkg_no_media)
        bad_b64["frames_base64"]["1"] = "!!!corrupt-base64!!!"
        r_b64 = verify_evidence_package(bad_b64)
        assert r_b64["is_valid"] is False
        assert r_b64["checks"]["frame_fingerprints_valid"] is False

        # Incomplete package (missing frames without external dir)
        inc_pkg = copy.deepcopy(pkg_no_media)
        inc_pkg["frames_included"] = False
        inc_pkg["frames_base64"] = {}
        r_inc = verify_evidence_package(inc_pkg)
        assert r_inc["is_valid"] is False
        assert r_inc["result_state"] == "UNVERIFIABLE"

        # 6. Inspect-only upload -> VERIFICATION_UNAVAILABLE summary
        inv_inspect, _ = _upload_and_analyze(client, host_hdr, vid_inspect, mode="inspect_unreferenced")
        rep_insp = client.get(f"/api/reports/export?investigation_id={inv_inspect}", headers=host_hdr).json()
        assert rep_insp["evidence_summary"]["code"] == "VERIFICATION_UNAVAILABLE"

        # 7. Verify report history & custody audit log recorded all lifecycle stages cleanly
        hist = client.get(f"/api/reports/history?investigation_id={inv_id}", headers=host_hdr).json()
        assert hist["total_reports"] >= 4  # JSON + PDF + 2 bundles
        formats = {r["format"] for r in hist["reports"]}
        assert {"json", "pdf", "evidence_bundle"}.issubset(formats)

        ev_types = {e["event_type"] for e in hist["audit_events"]}
        assert {
            "EVIDENCE_CREATED",
            "ANALYSIS_COMPLETED",
            "VERIFICATION_EVENT",
            "REPORT_EXPORTED",
            "PACKAGE_EXPORTED",
        }.issubset(ev_types)

        # 8. Observer can download PDF & read history, cannot POST verify-package
        obs_inv = client.post("/api/auth/observer-session", json={"label": "Report Obs"}, headers=host_hdr).json()
        obs_tok = client.post(
            "/api/auth/observer/exchange",
            json={"invite_code": obs_inv["invite_code"]},
        ).json()["session_token"]
        obs_hdr = {"Authorization": f"Bearer {obs_tok}"}
        assert client.get(f"/api/reports/export/pdf?investigation_id={inv_id}", headers=obs_hdr).status_code == 200
        assert client.get(f"/api/reports/history?investigation_id={inv_id}", headers=obs_hdr).status_code == 200
        assert client.post("/api/evidence/verify-package", json={"package": pkg_no_media}, headers=obs_hdr).status_code == 403
