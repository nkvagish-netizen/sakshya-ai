"""Phase 2: Advanced Cryptographic Evidence Engine & 10 Tampering Scenarios Tests."""

from __future__ import annotations

import base64
import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import cv2
import numpy as np
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parents[2]
BACKEND_DIR = REPO_ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.main import create_app
from app.security.offline_verifier import (
    EVIDENCE_FORMAT,
    EVIDENCE_FORMAT_VERSION,
    build_evidence_package,
    verify_evidence_package,
)
from app.security.signing import (
    ProducerSigner,
    serialize_checkpoint_payload,
    verify_checkpoint_signature_with_public_key,
)
from app.security.verification import verify_chain
from app.services.hashing import (
    GENESIS_HASH,
    build_chain_record,
    compute_dhash,
    compute_frame_hash,
    compute_fs1_chain_hash,
    describe_frame_fingerprint_spec,
    serialize_fs1_link,
)


def _make_jpeg_bytes(frame_idx: int) -> bytes:
    img = np.zeros((120, 160, 3), dtype=np.uint8)
    img[:, :] = ((frame_idx * 17) % 200 + 20, 60, (frame_idx * 29) % 200 + 20)
    cv2.putText(img, f"F{frame_idx:03d}", (18, 72), cv2.FONT_HERSHEY_SIMPLEX, 0.8, (255, 255, 255), 2)
    ok, buf = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, 85])
    assert ok
    return bytes(buf)


def _make_avi_video(path: Path, frame_count: int = 16, fps: float = 2.0) -> None:
    fourcc = cv2.VideoWriter_fourcc(*"MJPG")
    writer = cv2.VideoWriter(str(path), fourcc, fps, (160, 120))
    assert writer.isOpened()
    try:
        for i in range(frame_count):
            img = np.zeros((120, 160, 3), dtype=np.uint8)
            img[:, :] = ((i * 23) % 200 + 20, 70, 140)
            cv2.putText(img, f"VID{i:02d}", (14, 70), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (255, 255, 255), 2)
            writer.write(img)
    finally:
        writer.release()


def _flip_hex(hex_str: str) -> str:
    return ("0" if hex_str[0] != "0" else "f") + hex_str[1:]


def _build_signed_package(tmp_path: Path, num_frames: int = 15) -> tuple[dict[str, Any], ProducerSigner]:
    signer = ProducerSigner(tmp_path / "keys")
    records: list[dict[str, Any]] = []
    frames: dict[int, bytes] = {}
    prev_hash = GENESIS_HASH
    sess_id = "sess_phase2_test"

    for i in range(num_frames):
        fid = i + 1
        raw = _make_jpeg_bytes(fid)
        ts = f"2026-12-01T12:00:{i:02d}.000Z"
        rec = build_chain_record(
            sequence_index=i,
            frame_id=fid,
            timestamp=ts,
            frame_bytes=raw,
            previous_hash=prev_hash,
            session_id=sess_id,
        )
        records.append(rec)
        frames[fid] = raw
        prev_hash = rec["chain_hash"]

    checkpoints: list[dict[str, Any]] = []
    if num_frames >= 15:
        cp = signer.sign_checkpoint(
            checkpoint_number=1,
            session_id=sess_id,
            start_frame_id=1,
            end_frame_id=15,
            chain_head=records[14]["chain_hash"],
        )
        checkpoints.append(cp)

    pkg = build_evidence_package(
        chain_records=records,
        checkpoints=checkpoints,
        public_identity=signer.get_public_identity(),
        frame_bytes_loader=frames.get,
        include_frames=True,
        session_id=sess_id,
        checkpoint_interval=15,
    )
    return pkg, signer


# ---------------------------------------------------------------------------
# 1. Deterministic Frame Fingerprinting & FS1-LINK Canonical Serialization
# ---------------------------------------------------------------------------


def test_deterministic_fingerprinting_and_strict_fs1_serialization() -> None:
    spec = describe_frame_fingerprint_spec()
    assert spec["frame_hash"]["algorithm"] == "SHA-256"
    assert spec["chain_protocol"] == "FS1-LINK"
    assert GENESIS_HASH in spec["genesis_rule"]

    raw_a = _make_jpeg_bytes(1)
    raw_b = _make_jpeg_bytes(2)
    h1 = compute_frame_hash(raw_a)
    h2 = compute_frame_hash(raw_a)
    h_diff = compute_frame_hash(raw_b)
    assert h1 == h2
    assert h1 != h_diff
    assert len(h1) == 64

    d1 = compute_dhash(raw_a)
    d2 = compute_dhash(raw_a)
    assert d1 == d2
    assert len(d1) == 16

    p1 = serialize_fs1_link(GENESIS_HASH, h1, d1, 1, "2026-12-01T12:00:00.000Z")
    p2 = serialize_fs1_link(GENESIS_HASH, h1, d1, 1, "2026-12-01T12:00:00.000Z")
    assert p1 == p2
    assert compute_fs1_chain_hash(GENESIS_HASH, h1, d1, 1, "2026-12-01T12:00:00.000Z") == compute_fs1_chain_hash(
        GENESIS_HASH, h1, d1, 1, "2026-12-01T12:00:00.000Z"
    )

    # Reject delimiter injection, newlines, bad hex digests, invalid seq
    with pytest.raises(ValueError):
        serialize_fs1_link(GENESIS_HASH, h1, d1, 1, "2026-12-01|injected")
    with pytest.raises(ValueError):
        serialize_fs1_link(GENESIS_HASH, h1, d1, 1, "2026-12-01\nnewline")
    with pytest.raises(ValueError):
        serialize_fs1_link("NOT_HEX", h1, d1, 1, "2026-12-01T12:00:00.000Z")
    with pytest.raises(ValueError):
        serialize_fs1_link(GENESIS_HASH, h1, "short", 1, "2026-12-01T12:00:00.000Z")
    with pytest.raises(ValueError):
        serialize_fs1_link(GENESIS_HASH, h1, d1, 0, "2026-12-01T12:00:00.000Z")


# ---------------------------------------------------------------------------
# 2. Ed25519 Key IDs, Key Versioning, Rotation & Encrypted Keystore
# ---------------------------------------------------------------------------


def test_ed25519_key_version_rotation_encryption_and_no_private_exposure(tmp_path: Path) -> None:
    keys_dir = tmp_path / "enc_keys"
    signer = ProducerSigner(keys_dir, passphrase="strong-phase2-secret")
    id_v1 = signer.get_public_identity()

    assert id_v1["key_version"] == 1
    assert id_v1["key_id"] == id_v1["public_key_fingerprint"][:16]
    assert "PRIVATE" not in json.dumps(id_v1)
    assert "ENCRYPTED PRIVATE KEY" in (keys_dir / "producer_ed25519.pem").read_text(encoding="utf-8")

    # Wrong/missing passphrase cannot unlock encrypted keystore
    with pytest.raises((TypeError, ValueError)):
        ProducerSigner(keys_dir, passphrase=None)

    cp1 = signer.sign_checkpoint(
        checkpoint_number=1,
        session_id="sess_rot",
        start_frame_id=1,
        end_frame_id=15,
        chain_head="a" * 64,
    )
    assert cp1["key_version"] == 1
    assert cp1["key_id"] == id_v1["key_id"]

    # Rotate to key version 2
    id_v2 = signer.rotate_keypair(reason="Routine rotation")
    assert id_v2["key_version"] == 2
    assert id_v2["key_id"] != id_v1["key_id"]
    assert len(id_v2["trusted_keys"]) == 2
    statuses = {k["key_version"]: k["status"] for k in id_v2["trusted_keys"]}
    assert statuses[1] == "retired_verify_only"
    assert statuses[2] == "active"

    cp2 = signer.sign_checkpoint(
        checkpoint_number=2,
        session_id="sess_rot",
        start_frame_id=16,
        end_frame_id=30,
        chain_head="b" * 64,
    )
    assert cp2["key_version"] == 2
    assert cp2["key_id"] == id_v2["key_id"]

    # Both v1 and v2 verify using trusted_keys registry
    ok1, _ = verify_checkpoint_signature_with_public_key(
        cp1, id_v2["public_key_pem"], trusted_keys=id_v2["trusted_keys"]
    )
    ok2, _ = verify_checkpoint_signature_with_public_key(
        cp2, id_v2["public_key_pem"], trusted_keys=id_v2["trusted_keys"]
    )
    assert ok1 is True
    assert ok2 is True

    # Reject checkpoint delimiter smuggling
    with pytest.raises(ValueError):
        serialize_checkpoint_payload(
            checkpoint_number=1,
            session_id="bad|session",
            start_frame_id=1,
            end_frame_id=15,
            chain_head="a" * 64,
            created_at="2026-12-01T00:00:00.000Z",
        )


# ---------------------------------------------------------------------------
# 3. Independent Evidence Verifier + All 10 Tampering Scenarios
# ---------------------------------------------------------------------------


def test_offline_verifier_baseline_passes(tmp_path: Path) -> None:
    pkg, _ = _build_signed_package(tmp_path, num_frames=15)
    assert pkg["format"] == EVIDENCE_FORMAT
    assert pkg["format_version"] == EVIDENCE_FORMAT_VERSION
    assert "PRIVATE" not in json.dumps(pkg)

    res = verify_evidence_package(pkg)
    assert res["is_valid"] is True
    assert res["status"] == "INTACT"
    assert all(res["checks"].values())
    assert res["checkpoints_verified"] == 1
    assert res["violations"] == []


def test_tamper_scenario_1_modified_frame(tmp_path: Path) -> None:
    pkg, _ = _build_signed_package(tmp_path, num_frames=15)
    tampered = copy.deepcopy(pkg)
    orig_bytes = base64.b64decode(tampered["frames_base64"]["4"])
    tampered["frames_base64"]["4"] = base64.b64encode(orig_bytes[:-4] + b"\x00\x00\xff\xd9").decode("ascii")

    res = verify_evidence_package(tampered)
    assert res["is_valid"] is False
    assert res["checks"]["frame_fingerprints_valid"] is False
    vtypes = {v["violation_type"] for v in res["violations"]}
    assert "FRAME_HASH_MISMATCH" in vtypes


def test_tamper_scenario_2_deleted_frame(tmp_path: Path) -> None:
    pkg, _ = _build_signed_package(tmp_path, num_frames=15)
    tampered = copy.deepcopy(pkg)
    tampered["chain_records"] = [r for r in tampered["chain_records"] if r["frame_id"] != 7]
    tampered["record_count"] = len(tampered["chain_records"])

    res = verify_evidence_package(tampered)
    assert res["is_valid"] is False
    assert res["checks"]["record_ordering_valid"] is False
    vtypes = {v["violation_type"] for v in res["violations"]}
    assert "DELETED_RECORD" in vtypes


def test_tamper_scenario_3_inserted_frame(tmp_path: Path) -> None:
    pkg, _ = _build_signed_package(tmp_path, num_frames=15)
    tampered = copy.deepcopy(pkg)
    fake_bytes = _make_jpeg_bytes(999)
    fake_rec = build_chain_record(
        sequence_index=5,
        frame_id=999,
        timestamp="2026-12-01T12:00:55.000Z",
        frame_bytes=fake_bytes,
        previous_hash=tampered["chain_records"][4]["chain_hash"],
        session_id=tampered["session_id"],
        source_type="injected_fake",
    )
    tampered["chain_records"].insert(5, fake_rec)
    tampered["frames_base64"]["999"] = base64.b64encode(fake_bytes).decode("ascii")
    tampered["record_count"] = len(tampered["chain_records"])

    res = verify_evidence_package(tampered)
    assert res["is_valid"] is False
    assert res["checks"]["record_ordering_valid"] is False
    vtypes = {v["violation_type"] for v in res["violations"]}
    assert "INSERTED_FAKE_FRAME" in vtypes


def test_tamper_scenario_4_reordered_frames(tmp_path: Path) -> None:
    pkg, _ = _build_signed_package(tmp_path, num_frames=15)
    tampered = copy.deepcopy(pkg)
    recs = tampered["chain_records"]
    recs[3], recs[4] = recs[4], recs[3]

    res = verify_evidence_package(tampered)
    assert res["is_valid"] is False
    assert res["checks"]["record_ordering_valid"] is False
    vtypes = {v["violation_type"] for v in res["violations"]}
    assert "REORDERED_RECORD" in vtypes


def test_tamper_scenario_5_duplicated_frame(tmp_path: Path) -> None:
    pkg, _ = _build_signed_package(tmp_path, num_frames=15)
    tampered = copy.deepcopy(pkg)
    dup = copy.deepcopy(tampered["chain_records"][5])
    tampered["chain_records"].insert(6, dup)
    tampered["record_count"] = len(tampered["chain_records"])

    res = verify_evidence_package(tampered)
    assert res["is_valid"] is False
    assert res["checks"]["record_ordering_valid"] is False
    vtypes = {v["violation_type"] for v in res["violations"]}
    assert "REORDERED_RECORD" in vtypes
    assert any("Duplicate frame_id" in v["message"] for v in res["violations"])


def test_tamper_scenario_6_altered_chain_record(tmp_path: Path) -> None:
    pkg, _ = _build_signed_package(tmp_path, num_frames=15)
    tampered = copy.deepcopy(pkg)
    tampered["chain_records"][2]["chain_hash"] = _flip_hex(tampered["chain_records"][2]["chain_hash"])

    res = verify_evidence_package(tampered)
    assert res["is_valid"] is False
    assert res["checks"]["chain_linkage_valid"] is False
    vtypes = {v["violation_type"] for v in res["violations"]}
    assert "CHAIN_HASH_MISMATCH" in vtypes
    assert "BROKEN_PREVIOUS_LINK" in vtypes


def test_tamper_scenario_7_modified_checkpoint(tmp_path: Path) -> None:
    pkg, _ = _build_signed_package(tmp_path, num_frames=15)
    tampered = copy.deepcopy(pkg)
    tampered["signed_checkpoints"][0]["chain_head"] = _flip_hex(tampered["signed_checkpoints"][0]["chain_head"])

    res = verify_evidence_package(tampered)
    assert res["is_valid"] is False
    assert res["checks"]["checkpoints_valid"] is False
    vtypes = {v["violation_type"] for v in res["violations"]}
    assert "CHECKPOINT_SIGNATURE_INVALID" in vtypes or "SMART_CHAIN_FORGERY" in vtypes


def test_tamper_scenario_8_invalid_signature(tmp_path: Path) -> None:
    pkg, _ = _build_signed_package(tmp_path, num_frames=15)
    tampered = copy.deepcopy(pkg)
    tampered["signed_checkpoints"][0]["signature_hex"] = _flip_hex(
        tampered["signed_checkpoints"][0]["signature_hex"]
    )

    res = verify_evidence_package(tampered)
    assert res["is_valid"] is False
    assert res["checks"]["checkpoints_valid"] is False
    assert any(v["violation_type"] == "CHECKPOINT_SIGNATURE_INVALID" for v in res["violations"])


def test_tamper_scenario_9_incorrect_public_key(tmp_path: Path) -> None:
    pkg, _ = _build_signed_package(tmp_path, num_frames=15)
    wrong_priv = Ed25519PrivateKey.generate()
    wrong_pem = wrong_priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    res = verify_evidence_package(pkg, override_public_key_pem=wrong_pem)
    assert res["is_valid"] is False
    assert res["checks"]["checkpoints_valid"] is False
    assert any(v["violation_type"] == "CHECKPOINT_SIGNATURE_INVALID" for v in res["violations"])


def test_tamper_scenario_10_incomplete_evidence_package(tmp_path: Path) -> None:
    pkg, _ = _build_signed_package(tmp_path, num_frames=15)

    # 10a: Missing frames payload without external dir
    no_frames = copy.deepcopy(pkg)
    no_frames["frames_included"] = False
    no_frames["frames_base64"] = {}
    res_no_frames = verify_evidence_package(no_frames)
    assert res_no_frames["is_valid"] is False
    assert res_no_frames["result_state"] == "UNVERIFIABLE"
    assert res_no_frames["checks"]["completeness_valid"] is False

    # 10b: Missing public key
    no_key = copy.deepcopy(pkg)
    no_key.pop("public_identity", None)
    res_no_key = verify_evidence_package(no_key)
    assert res_no_key["is_valid"] is False
    assert res_no_key["error_code"] == "INCOMPLETE_EVIDENCE_PACKAGE"

    # 10c: Truncated records mismatching record_count
    truncated = copy.deepcopy(pkg)
    truncated["chain_records"] = truncated["chain_records"][:10]
    res_trunc = verify_evidence_package(truncated)
    assert res_trunc["is_valid"] is False
    assert res_trunc["error_code"] == "INCOMPLETE_EVIDENCE_PACKAGE"

    # 10d: Wrong bundle format identifier
    bad_fmt = copy.deepcopy(pkg)
    bad_fmt["format"] = "UNTRUSTED-FORMAT"
    res_fmt = verify_evidence_package(bad_fmt)
    assert res_fmt["is_valid"] is False
    assert res_fmt["error_code"] == "INVALID_EVIDENCE_FORMAT"


# ---------------------------------------------------------------------------
# 4. Standalone CLI Verifier Execution (--public-key and --frames-dir)
# ---------------------------------------------------------------------------


def test_standalone_offline_verifier_cli(tmp_path: Path) -> None:
    pkg, _ = _build_signed_package(tmp_path, num_frames=15)
    bundle_path = tmp_path / "bundle.json"
    bundle_path.write_text(json.dumps(pkg), encoding="utf-8")

    # Pass case via CLI subprocess
    ok_proc = subprocess.run(
        [sys.executable, "-m", "app.security.offline_verifier", str(bundle_path), "--json"],
        cwd=str(BACKEND_DIR),
        capture_output=True,
        text=True,
        check=False,
    )
    assert ok_proc.returncode == 0
    ok_out = json.loads(ok_proc.stdout)
    assert ok_out["is_valid"] is True

    # External frames directory support when frames are stripped from JSON
    ext_dir = tmp_path / "frames"
    ext_dir.mkdir()
    for fid_str, b64 in pkg["frames_base64"].items():
        (ext_dir / f"frame_{int(fid_str):06d}.jpg").write_bytes(base64.b64decode(b64))
    slim_pkg = copy.deepcopy(pkg)
    slim_pkg["frames_included"] = False
    slim_pkg["frames_base64"] = {}
    slim_path = tmp_path / "slim_bundle.json"
    slim_path.write_text(json.dumps(slim_pkg), encoding="utf-8")

    ext_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "app.security.offline_verifier",
            str(slim_path),
            "--frames-dir",
            str(ext_dir),
            "--json",
        ],
        cwd=str(BACKEND_DIR),
        capture_output=True,
        text=True,
        check=False,
    )
    assert ext_proc.returncode == 0

    # Fail case when frame file tampered
    (ext_dir / "frame_000005.jpg").write_bytes(b"corrupted-bytes")
    fail_proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "app.security.offline_verifier",
            str(slim_path),
            "--frames-dir",
            str(ext_dir),
            "--json",
        ],
        cwd=str(BACKEND_DIR),
        capture_output=True,
        text=True,
        check=False,
    )
    assert fail_proc.returncode == 2
    fail_out = json.loads(fail_proc.stdout)
    assert fail_out["is_valid"] is False
    assert fail_out["checks"]["frame_fingerprints_valid"] is False


# ---------------------------------------------------------------------------
# 5. End-to-End FastAPI Checkpoints History, Evidence Export/Verify & RBAC
# ---------------------------------------------------------------------------


def test_api_checkpoint_history_evidence_export_verify_and_rbac(tmp_path: Path) -> None:
    import time

    avi_path = tmp_path / "phase2_16frames.avi"
    _make_avi_video(avi_path, frame_count=16, fps=2.0)

    app = create_app(
        db_path=tmp_path / "p2.db",
        keys_dir=tmp_path / "keys",
        uploads_dir=tmp_path / "uploads",
    )

    with TestClient(app) as client:
        host_token = client.post("/api/auth/host/bootstrap").json()["host_token"]
        host_hdr = {"Authorization": f"Bearer {host_token}"}

        # Upload video & run baseline analysis to seal >= 16 frames + Checkpoint #1
        with avi_path.open("rb") as fh:
            up = client.post(
                "/api/videos/upload",
                files={"file": ("phase2_16frames.avi", fh, "video/x-msvideo")},
                headers=host_hdr,
            )
        assert up.status_code == 200
        up_json = up.json()
        upload_id = up_json["upload_id"]
        inv_id = up_json["investigation_id"]

        job_resp = client.post(
            f"/api/videos/{upload_id}/analyze",
            json={
                "mode": "create_baseline",
                "investigation_id": inv_id,
                "extract_fps": 2.0,
                "max_frames": 25,
            },
            headers=host_hdr,
        )
        assert job_resp.status_code == 200
        job_id = job_resp.json()["job_id"]

        job_state = None
        for _ in range(50):
            poll = client.get(f"/api/videos/jobs/{job_id}", headers=host_hdr)
            assert poll.status_code == 200
            job_state = poll.json()
            if job_state["status"] in ("COMPLETED", "FAILED"):
                break
            time.sleep(0.1)
        assert job_state is not None and job_state["status"] == "COMPLETED"

        # Verify checkpoints & confirm audit history persistence
        cp_ver = client.post("/api/checkpoints/verify", headers=host_hdr)
        assert cp_ver.status_code == 200
        cp_body = cp_ver.json()
        assert cp_body["is_valid"] is True
        assert cp_body["key_version"] == 1
        assert cp_body["total_checkpoints"] >= 1
        assert cp_body["verification_run"]["verification_id"].startswith("cpv_")

        hist = client.get("/api/checkpoints/history", headers=host_hdr)
        assert hist.status_code == 200
        assert hist.json()["total"] >= 1
        assert "PRIVATE" not in hist.text

        # Export portable evidence package
        exp = client.get(f"/api/evidence/package?investigation_id={inv_id}", headers=host_hdr)
        assert exp.status_code == 200
        bundle = exp.json()
        assert bundle["format"] == EVIDENCE_FORMAT
        assert bundle["record_count"] >= 16
        assert bundle["checkpoint_count"] >= 1
        assert "PRIVATE" not in exp.text

        # Host independently verifies exported package via POST /api/evidence/verify-package
        ver_pkg = client.post("/api/evidence/verify-package", json={"package": bundle}, headers=host_hdr)
        assert ver_pkg.status_code == 200
        ver_body = ver_pkg.json()
        assert ver_body["is_valid"] is True
        assert all(ver_body["checks"].values())

        # Observer role: allowed to export/read history, forbidden from POST verify-package
        inv_resp = client.post(
            "/api/auth/observer-session",
            json={"label": "Phase 2 Observer"},
            headers=host_hdr,
        )
        assert inv_resp.status_code == 200
        invite_code = inv_resp.json()["invite_code"]
        exch_resp = client.post(
            "/api/auth/observer/exchange",
            json={"invite_code": invite_code},
        )
        assert exch_resp.status_code == 200
        obs_sess = exch_resp.json()["session_token"]
        obs_hdr = {"Authorization": f"Bearer {obs_sess}"}

        assert client.get("/api/checkpoints/history", headers=obs_hdr).status_code == 200
        assert client.get(f"/api/evidence/package?investigation_id={inv_id}", headers=obs_hdr).status_code == 200
        assert client.post("/api/evidence/verify-package", json={"package": bundle}, headers=obs_hdr).status_code == 403
