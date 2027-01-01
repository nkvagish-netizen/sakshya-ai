# SAKSHYA AI (साक्ष्य) — System Architecture

> **Every Frame Has a Story. Every Story Deserves Proof.**

---

## 1. High-Level Topology

```text
+-----------------------------------------------------------------------------------+
|                                CLIENT TIERS                                       |
|                                                                                   |
|  [Laptop 1: Host]           [Laptop 2: Observer]       [Phone 1 & Phone 2]        |
|  React SPA (Host RBAC)      Read-Only Observer UI      Mobile Camera Capture UI   |
|  https://localhost:5173     ?role=observer (HttpOnly)  /pair?token= (QR Claim)    |
+-------------+------------------------+---------------------------+----------------+
              |                        |                           |
              |   HTTPS + WSS Proxy (Vite :5173 Dev / Nginx :80/:443 Prod)
              v                        v                           v
+-----------------------------------------------------------------------------------+
|                        FASTAPI BACKEND (backend/app/main.py)                      |
|  • Single-Worker Uvicorn (127.0.0.1:8000 loopback or internal Docker bridge)      |
|  • Security Middleware: Size Caps (413), Sliding-Window Rate Limits (429),        |
|    Strict CORS Allowlist, Security Headers, SecretRedactingFilter Logs            |
+-------+-------------------------+----------------------------+--------------------+
        |                         |                            |
        v                         v                            v
+------------------+   +-----------------------+   +-------------------------------+
| Ingestion &      |   | Cryptographic Engine  |   | Real-Time Sync & WebRTC Hub   |
| Video Pipeline   |   |                       |   |                               |
| • Streaming MP4/ |   | • SHA-256 frame bytes |   | • WebSocket /ws/live (wst_*)  |
|   MOV/AVI/MKV    |   | • 64-bit dHash        |   | • WebRTC Signaling Relay      |
| • Magic Bytes +  |   | • FS1-LINK Ordering   |   |   /ws/signaling/{channel_id}  |
|   MIME Screen    |   | • ProducerSigner      |   | • Heartbeat Reaper Loop       |
| • Atomic .part   |   |   (Ed25519 keys,      |   | • Isolated Per-Source Chains  |
| • Single-Pass    |   |    version rotation)  |   |   (source_chains table)       |
|   OpenCV Decode  |   | • Offline Verifier    |   |                               |
+--------+---------+   +-----------+-----------+   +---------------+---------------+
         |                         |                               |
         +-------------------------+-------------------------------+
                                   |
                                   v
+-----------------------------------------------------------------------------------+
|               PERSISTENT VAULT & FILESYSTEM STORAGE (VIDEOINTEGRITY_DATA_DIR)     |
|                                                                                   |
|  SQLite Vault (WAL Mode, RLock-serialized)         Local Subdirectories           |
|  • Production: chain_records, frame_blobs,         • keys/     (Ed25519 PEM)      |
|    frame_thumbnails, signed_checkpoints,           • uploads/  (Streamed videos)  |
|    source_chains, investigations,                  • crops/    (Derived JPEG ROI) |
|    trusted_references, incidents, auth_tokens      • backups/  (Verified .sqlite3)|
|  • Isolated Simulation Overlay: sim_chain_records,                                |
|    sim_frame_blobs, sim_signed_checkpoints (NEVER alters production vault)        |
+-----------------------------------------------------------------------------------+
```

---

## 2. Backend Module Layout (`backend/app/`)

- **`main.py`**: Constructs `AppContext` (`ProducerSigner`, `IntegrityDatabase`, `WebSocketManager`, `VideoCaptureManager`, `VideoUploadManager`, `RuntimeTelemetry`, `SlidingWindowRateLimiter`), mounts security middleware & redaction handlers, starts lifecycle reaper loop (`cleanup_sessions`), and registers all modular routers.
- **`config.py`**: Loads typed runtime settings, storage directories, body/frame limits, auth TTLs, and CORS origin allowlists from environment variables.
- **`security/`**:
  - `auth.py`: Server-enforced RBAC (`HOST`, `OBSERVER`, `CAMERA_SOURCE`, `ANONYMOUS`), constant-time SHA-256 token verification, WebSocket single-use tickets (`wst_*`), and loopback host verification.
  - `signing.py`: `ProducerSigner` Ed25519 key generation, optional PKCS8 passphrase encryption (`FRAMESEAL_KEYSTORE_PASSPHRASE`), key version rotation (`trusted_keys`), and deterministic `FS1-CHECKPOINT|...` signing.
  - `verification.py`: Independent `verify_chain(...)`, `verify_checkpoints(...)`, and honest 5-state classification (`VERIFIED`, `MODIFIED`, `MISSING`, `UNVERIFIABLE`, `PROCESSING ERROR`).
  - `offline_verifier.py`: Portable `SAKSHYA-EVIDENCE-BUNDLE` generator and standalone verifier CLI (`python -m app.security.offline_verifier`).
  - `hardening.py`: `SecretRedactingFilter`, `sanitize_filename`, `ensure_within_directory`, `validate_upload_mime_type`, `validate_frame_payload_bytes`, `SlidingWindowRateLimiter`, and `RuntimeTelemetry`.
- **`database/db.py`**: Synchronized SQLite repository with WAL journaling, atomic online `sqlite3.Connection.backup()`, `PRAGMA quick_check(1)`, and structural isolation between production tables and `sim_*` simulation overlays.
- **`services/`**: `hashing.py` (SHA-256, `dHash`, `FS1-LINK` serialization), `video_upload.py` (streaming upload registration & 8-stage single-pass OpenCV analysis pipeline), `video_capture.py` (webcam/file/synthetic capture thread), `ws_manager.py`, `pdf_report.py` (ISO PDF 1.4 forensic report generator), `network.py`, and `security_integration.py`.
- **`routes/`**: `auth.py`, `stream.py`, `chain.py`, `verify.py`, `checkpoints.py`, `tamper.py`, `upload.py`, `investigations.py`, `forensics.py`, `devices.py`, `sources.py`, `signaling.py`, `ws.py`.

---

## 3. Frontend Architecture (`frontend/src/`)

- **`App.jsx` & Routing**: Lazy-loads (`React.lazy` + `<Suspense>`) all 12 workspace views plus `LandingPage` and `?token=` `MobileCameraView`; synchronizes `?tab=` and `?role=observer&obs=` invite exchange flows cleanly.
- **`hooks/useVideoIntegrity.js`**: Single centralized hydration and WebSocket reconciliation store connected to `/api/system/health`, `/api/stream/status`, `/api/chain`, `/api/checkpoints`, `/api/investigations`, and `/ws/live` with bounded exponential reconnect backoff.
- **`services/`**:
  - `api.js`: Fetch/XHR multipart streaming client managing session-scoped Bearer credentials (`authStorage`) and normalized `ApiError` objects.
  - `socket.js`: Ticket-authenticated WebSocket listener (`/api/auth/ws-ticket` -> `/ws/live`) with duplicate event throttling and state callbacks.
  - `webrtc.js`: Peer-to-peer WebRTC signaling over `/ws/signaling/{channel_id}` using host candidates + STUN servers.
- **`components/`**:
  - **Landing (`LandingPage.jsx`, `landing/*`):** Three.js 3-shape morphing WebGL particle canvas (`ParticleCanvas`), GSAP ScrollTrigger choreography, Light/Dark theme synchronization, and live workflow stage preview.
  - **Workspace (`workspace/*`, `HashChainExplorer.jsx`, `ui/*`):** Unified `CommandSurface` and `DashboardPrimitives` tokens across `OverviewView`, `LiveMonitorView`, `MultiDeviceWallView`, `VideoAnalysisView`, `FrameExplorerView`, `ForensicReplayView`, `Interactive3DHashChain`, `CheckpointsView`, `AttackLabView`, `IncidentForensicsView`, `ReportsView`, `OperationalHealthPanel`, and `SettingsView`.

---

## 4. Related Documents

- [Cryptographic Design Specification](CRYPTOGRAPHIC_DESIGN.md)
- [Threat Model & Risk Register](THREAT_MODEL.md)
- [Security & RBAC Architecture](SECURITY.md)
- [API Reference](API_REFERENCE.md)
- [Deployment Guide](DEPLOYMENT.md)
