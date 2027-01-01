"""Phase 3: Live Multi-Device Evidence Lab — 4-Device Registration, WebRTC, Concurrency & Session Replay Tests."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import sys
from datetime import datetime, timedelta, timezone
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


def _make_jpeg_bytes(label: str, color: tuple[int, int, int] = (40, 120, 180)) -> bytes:
    img = np.zeros((160, 240, 3), dtype=np.uint8)
    img[:, :] = color
    cv2.putText(img, label, (14, 92), cv2.FONT_HERSHEY_SIMPLEX, 0.7, (255, 255, 255), 2)
    ok, buf = cv2.imencode(".jpg", img, [cv2.IMWRITE_JPEG_QUALITY, 85])
    assert ok
    return bytes(buf)


def test_phase3_four_device_pairing_concurrency_signaling_and_session_history(tmp_path: Path) -> None:
    app = create_app(
        db_path=tmp_path / "phase3_lab.db",
        keys_dir=tmp_path / "keys",
        uploads_dir=tmp_path / "uploads",
    )

    with TestClient(app) as client:
        boot = client.post("/api/auth/host/bootstrap")
        assert boot.status_code == 200
        host_token = boot.json()["host_token"]
        host_hdr = {"Authorization": f"Bearer {host_token}"}

        # 1. Start a named live multi-device session
        sess_res = client.post(
            "/api/auth/session",
            json={"label": "Phase 3 Multi-Device Lab"},
            headers=host_hdr,
        )
        assert sess_res.status_code == 200
        demo_session_id = sess_res.json()["demo_session_id"]

        # 2. Verify expired pairing token rejection & non-reusable pairing tokens
        exp_pair = client.post(
            "/api/devices/pairing-session",
            json={"device_name": "Expired Cam", "ttl_seconds": 60},
            headers=host_hdr,
        ).json()
        with app.state.ctx.db._connect() as conn:
            past = (datetime.now(timezone.utc) - timedelta(seconds=120)).isoformat()
            conn.execute("UPDATE pairing_sessions SET expires_at = ? WHERE token = ?", (past, exp_pair["token"]))
        assert client.post(f"/api/devices/pairing-session/{exp_pair['token']}/pair", json={}).status_code == 400
        client.delete(f"/api/devices/{exp_pair['device_id']}?purge=true", headers=host_hdr)

        # 3. Pair up to 4 concurrent devices (2 mobile cameras + 2 browser clients sharing ambiguous display names)
        configs = [
            {"device_name": "Identical Label", "device_type": "mobile_camera", "facing": "environment"},
            {"device_name": "Identical Label", "device_type": "mobile_camera", "facing": "user"},
            {"device_name": "Browser Client A", "device_type": "browser_camera", "facing": "user"},
            {"device_name": "Browser Client B", "device_type": "browser_camera", "facing": "environment"},
        ]
        paired_devs = []
        for cfg in configs:
            ps = client.post(
                "/api/devices/pairing-session",
                json={"device_name": cfg["device_name"], "device_type": cfg["device_type"], "ttl_seconds": 300},
                headers=host_hdr,
            )
            assert ps.status_code == 200, ps.text
            ps_json = ps.json()
            assert ps_json["parent_session_id"] == demo_session_id

            comp = client.post(
                f"/api/devices/pairing-session/{ps_json['token']}/pair",
                json={"device_name": cfg["device_name"], "camera_facing": cfg["facing"]},
            )
            assert comp.status_code == 200, comp.text
            comp_json = comp.json()
            assert comp_json["origin_assurance"] == "LIVE_CAPTURE_SESSION_BOUND"
            paired_devs.append(comp_json)

            # Single-use token must reject second claim attempt
            replay_claim = client.post(
                f"/api/devices/pairing-session/{ps_json['token']}/pair",
                json={"device_name": "Hijack"},
            )
            assert replay_claim.status_code == 400

        # Identical display names still resolve to 4 unique cryptographic identities
        assert len({d["device_id"] for d in paired_devs}) == 4
        assert len({d["source_id"] for d in paired_devs}) == 4
        assert len({d["session_id"] for d in paired_devs}) == 4

        # 5th concurrent active camera must hit the 4-device limit cleanly
        fifth = client.post(
            "/api/devices/pairing-session",
            json={"device_name": "Fifth Cam", "device_type": "mobile_camera"},
            headers=host_hdr,
        )
        assert fifth.status_code == 409

        # Cross-device token isolation (cannot use dev0 token on dev1 even with same display name)
        cross = client.post(
            f"/api/devices/{paired_devs[1]['device_id']}/frames",
            headers={"Authorization": f"Bearer {paired_devs[0]['reconnect_token']}"},
            json={
                "image_base64": base64.b64encode(_make_jpeg_bytes("CROSS")).decode("ascii"),
                "session_id": paired_devs[1]["session_id"],
                "client_seq": 1,
            },
        )
        assert cross.status_code == 403

        # 4. WebRTC Signaling relay test (Camera Sender <-> Host & Observer Receivers)
        obs_inv = client.post(
            "/api/auth/observer-session",
            json={"label": "Laptop 2 Observer"},
            headers=host_hdr,
        ).json()
        obs_tok = client.post(
            "/api/auth/observer/exchange",
            json={"invite_code": obs_inv["invite_code"]},
        ).json()["session_token"]
        # Clear TestClient cookie jar so camera/host requests emulate distinct browser clients
        client.cookies.clear()
        host_ticket = client.post("/api/auth/ws-ticket", headers=host_hdr).json()["ticket"]
        obs_ticket = client.post(
            "/api/auth/ws-ticket",
            headers={"Authorization": f"Bearer {obs_tok}"},
        ).json()["ticket"]

        ch0 = paired_devs[0]["channel_id"]
        with (
            client.websocket_connect(f"/ws/signaling/{ch0}?role=sender&token={paired_devs[0]['reconnect_token']}&peer_id=cam1") as ws_cam,
            client.websocket_connect(f"/ws/signaling/{ch0}?role=receiver&ticket={host_ticket}&peer_id=host1") as ws_host,
            client.websocket_connect(f"/ws/signaling/{ch0}?role=receiver&ticket={obs_ticket}&peer_id=obs1") as ws_obs,
        ):
            assert ws_cam.receive_json()["type"] == "welcome"
            assert ws_host.receive_json()["type"] == "welcome"
            # Consume viewer_joined notifications and relay an SDP offer from cam1 -> host1
            ws_cam.send_json({"type": "offer", "to_peer_id": "host1", "sdp": {"type": "offer", "sdp": "v=0"}})
            relayed = None
            for _ in range(5):
                m = ws_host.receive_json()
                if m.get("type") == "offer":
                    relayed = m
                    break
            assert relayed is not None
            assert relayed["from_peer_id"] == "cam1"
            assert ws_obs is not None

        # 5. Concurrent ingestion across all 4 cameras (4 frames each = 16 frames -> mints Checkpoint #1)
        def _send_frames_for_dev(dev_idx: int) -> None:
            dev = paired_devs[dev_idx]
            for seq in range(1, 5):
                raw = _make_jpeg_bytes(f"D{dev_idx}-S{seq}", color=(30 + dev_idx * 40, 90, 150))
                client_hash = hashlib.sha256(raw).hexdigest()
                resp = client.post(
                    f"/api/devices/{dev['device_id']}/frames",
                    headers={"Authorization": f"Bearer {dev['reconnect_token']}"},
                    json={
                        "image_base64": base64.b64encode(raw).decode("ascii"),
                        "session_id": dev["session_id"],
                        "reconnect_token": dev["reconnect_token"],
                        "client_seq": seq,
                        "client_frame_hash": client_hash,
                        "fps": 1.0,
                    },
                )
                assert resp.status_code == 200, resp.text
                body = resp.json()
                assert body["origin_assurance"] == "LIVE_CAPTURE_SESSION_BOUND"
                assert body["frame_hash"] == client_hash

        with ThreadPoolExecutor(max_workers=4) as pool:
            list(pool.map(_send_frames_for_dev, range(4)))

        # Client-side SHA-256 mismatch is caught & logged cleanly as incident
        bad_raw = _make_jpeg_bytes("TAMPER_TRANSIT")
        bad_ingest = client.post(
            f"/api/devices/{paired_devs[0]['device_id']}/frames",
            headers={"Authorization": f"Bearer {paired_devs[0]['reconnect_token']}"},
            json={
                "image_base64": base64.b64encode(bad_raw).decode("ascii"),
                "session_id": paired_devs[0]["session_id"],
                "client_seq": 99,
                "client_frame_hash": "0" * 64,
            },
        )
        assert bad_ingest.status_code == 400

        # 6. Camera permission denial, network drop/reconnect, and latency heartbeat
        d2 = paired_devs[2]
        perm_resp = client.post(
            f"/api/devices/{d2['device_id']}/state",
            headers={"Authorization": f"Bearer {d2['reconnect_token']}"},
            json={
                "status": "permission_denied",
                "reconnect_token": d2["reconnect_token"],
                "last_error": "Camera permission blocked by user",
            },
        )
        assert perm_resp.status_code == 200
        assert perm_resp.json()["device"]["status"] == "permission_denied"

        rec_resp = client.post(
            f"/api/devices/{d2['device_id']}/reconnect",
            json={"reconnect_token": d2["reconnect_token"]},
        )
        assert rec_resp.status_code == 200
        assert rec_resp.json()["status"] == "connected"

        hb_resp = client.post(
            f"/api/devices/{d2['device_id']}/heartbeat",
            headers={"Authorization": f"Bearer {d2['reconnect_token']}"},
            json={"fps": 1.0, "frame_count": 4, "latency_ms": 18.5, "reconnect_token": d2["reconnect_token"]},
        )
        assert hb_resp.status_code == 200
        devs_list = client.get("/api/devices", headers=host_hdr).json()["devices"]
        d2_item = next(x for x in devs_list if x["device_id"] == d2["device_id"])
        assert d2_item["metadata"].get("latency_ms") == 18.5

        # 7. Verify checkpoints & per-source chains
        cp_list = client.get("/api/checkpoints", headers=host_hdr).json()
        assert cp_list["total_checkpoints"] >= 1
        assert cp_list["all_signatures_valid"] is True

        for dev in paired_devs:
            ver_src = client.post(f"/api/sources/{dev['source_id']}/verify", headers=host_hdr)
            assert ver_src.status_code == 200
            assert ver_src.json()["is_valid"] is True

        # 8. End live session, rotate new session, inspect history, replay & verify exported evidence
        shut = client.post("/api/auth/session/shutdown", headers=host_hdr)
        assert shut.status_code == 200
        assert shut.json()["status"] == "shutdown"

        rot = client.post(
            "/api/auth/session",
            json={"label": "Next Investigation Session"},
            headers=host_hdr,
        )
        assert rot.status_code == 200

        sessions_hist = client.get("/api/auth/sessions", headers=host_hdr).json()["sessions"]
        closed_sess = next(s for s in sessions_hist if s["session_id"] == demo_session_id)
        assert closed_sess["status"] == "shutdown"
        assert closed_sess["ended_at"] is not None
        assert closed_sess["device_count"] == 4
        assert closed_sess["total_frames"] == 16
        assert closed_sess["checkpoint_count"] >= 1

        # Recorded frame replay index works for each live source
        replay_idx = client.get(
            f"/api/replay/index?source_id={paired_devs[0]['source_id']}",
            headers=host_hdr,
        )
        assert replay_idx.status_code == 200
        assert replay_idx.json()["pagination"]["total"] == 4

        # Export & independently verify entire ended multi-device live session bundle
        pkg_resp = client.get(
            f"/api/evidence/package?session_id={demo_session_id}",
            headers=host_hdr,
        )
        assert pkg_resp.status_code == 200
        bundle = pkg_resp.json()
        assert bundle["format"] == EVIDENCE_FORMAT
        assert bundle["record_count"] == 16
        assert bundle["checkpoint_count"] >= 1
        assert "PRIVATE" not in json.dumps(bundle)

        offline_res = verify_evidence_package(bundle)
        assert offline_res["is_valid"] is True
        assert all(offline_res["checks"].values())
