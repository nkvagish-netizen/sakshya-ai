# SAKSHYA AI — Complete Architecture & Implementation Audit (Phase 0)

> **Audit Scope:** Read-only principal architecture, codebase, security, reliability, and cryptography audit of `C:\VideoIntegrity\VideoIntegrity` (`https://github.com/nkvagish-netizen/sakshya-ai`).  
> **Strict Non-Modification Rule:** Zero application source files, dependencies, schemas, or cryptographic routines were modified during this audit.  
> **Verification Evidence Baseline:** Direct code inspection across backend, frontend, scripts, config, and docs; `frontend` production Vite build (`npm run build` -> `3308 modules`, exit `0`); `tests/` automated `pytest` suite (`43 passed, 0 failed` across 13 unit/integration files). Live 4-device physical Wi-Fi streaming and visual WebGL/responsive browser rendering via Chrome DevTools remain unexecuted in this environment and are labeled honestly below.

---

## 1. Executive Architecture Summary

SAKSHYA AI (rebranded from **FrameSeal 2.0**, internal legacy config/DB identifiers `FRAMESEAL_*` / `fs_*` intentionally preserved for compatibility) is a full-stack cryptographic video integrity and digital forensics platform:

- **Backend (`backend/app/`):** FastAPI + Uvicorn + SQLite (WAL mode) + OpenCV (`opencv-python-headless`) + `cryptography` (Ed25519). Exposes 55 REST endpoints across 10 route modules (`auth.py`, `chain.py`, `checkpoints.py`, `devices.py`, `forensics.py`, `sources.py`, `stream.py`, `tamper.py`, `upload.py`, `verify.py`) plus 2 WebSocket endpoints (`ws.py` `/ws/live`, `signaling.py` `/ws/signaling/{channel_id}`).
- **Frontend (`frontend/src/`):** React 18 + Vite 5 SPA using Tailwind CSS, Framer Motion, GSAP (`ScrollTrigger`), Three.js / React Three Fiber (`@react-three/fiber`, `@react-three/drei`), Recharts, Lucide icons, and `qrcode`. Navigation uses React state synced with URL search/path params (`?tab=`, `?token=`, `?obs=`, `/pair?token=`) rather than `react-router-dom`.
- **Cryptographic Model:** Raw encoded JPEG frame bytes are fingerprinted with **SHA-256** and a **64-bit OpenCV grayscale difference hash (`dHash`)**, linked sequentially via deterministic **`FS1-LINK`** payloads, and anchored every `CHECKPOINT_INTERVAL` frames (default `15`) using a local **Ed25519** signing key (`ProducerSigner`).
- **Multi-Device & Simulation Model:** Supports WebRTC (`webrtc.js` + `/ws/signaling/{channel_id}`) for live phone camera viewing by Laptop 1 (Host) and Laptop 2 (read-only Observer), paired with HTTPS HTTP frame sealing (`/api/devices/{device_id}/frames`) and an isolated SQLite simulation sandbox (`sim_chain_records`, `sim_frame_blobs`, `sim_signed_checkpoints`) for 7 tamper scenarios.

---

## 2. Complete Repository Inventory

### 2.1 Backend (`backend/app/` — 27 Python files)
| Layer | File | Lines | Primary Responsibility |
| --- | --- | --- | --- |
| Entrypoint & Config | `backend/app/config.py` | 57 | Branding (`PRODUCT_NAME="SAKSHYA"`), `GENESIS_HASH`, `CHAIN_PROTOCOL="FS1-LINK"`, paths, TTLs, `STRICT_HOST_AUTH` |
| | `backend/app/main.py` | 288 | FastAPI lifespan, background device reaper, structured `APIError` handlers, `/health`, router wiring |
| | `backend/requirements.txt` | 10 | FastAPI, Uvicorn, Pydantic, OpenCV-headless, NumPy, WebSockets, `cryptography>=43`, `httpx`, `pytest` |
| Persistence | `backend/app/database/db.py` | 3485 | SQLite schema (18 tables), forward column migrations, vault CRUD, simulation cloning, RBAC token store |
| Models | `backend/app/models/schemas.py` | 574 | Pydantic request/response schemas, `TamperType`, `ViolationType`, `VerificationVerdict`, `AssessmentCategory` |
| Security & Crypto | `backend/app/security/auth.py` | 405 | Role resolution (`HOST`, `OBSERVER`, `CAMERA_SOURCE`, `ANONYMOUS`), trusted loopback validation, RBAC guards |
| | `backend/app/security/signing.py` | 214 | `ProducerSigner` (Ed25519 PKCS8 keypair mgmt), `serialize_checkpoint_payload`, `verify_checkpoint_signature` |
| | `backend/app/security/verification.py` | 881 | Full/subrange SHA-256 + `FS1-LINK` + `dHash` + replay + Ed25519 verification (`verify_chain`, `verify_source_chain`) |
| | `backend/app/security/tamper.py` | 693 | Isolated 7-vector + legacy 5-mode attack engine (`TamperSimulator`, `run_isolated_simulation`) |
| Services | `backend/app/services/hashing.py` | 230 | `compute_frame_hash`, `compute_dhash`, `serialize_fs1_link`, `compute_fs1_chain_hash`, `canonical_json` |
| | `backend/app/services/video_capture.py` | 613 | OpenCV/synthetic continuous capture loop with real-time sealing & checkpoint creation |
| | `backend/app/services/video_upload.py` | 1534 | Async video upload jobs, reference verification, baseline creation, authenticity/heuristics assessment |
| | `backend/app/services/network.py` | 358 | LAN IPv4 discovery, dev Root CA + LAN-SAN X.509 certificate provisioning (`certs/`) |
| | `backend/app/services/security_integration.py` | 153 | `importlib` dynamic bridge invoking `security.verification` & `security.tamper` |
| | `backend/app/services/ws_manager.py` | 151 | Active `/ws/live` registry, role-aware disconnect, thread-safe broadcast envelopes |
| REST & WS Routes | `backend/app/routes/auth.py` | 420 | Host bootstrap/lock, demo session start/shutdown, observer invites/exchange/revoke, WS tickets, `/api/system/health` |
| | `backend/app/routes/chain.py` | 79 | `/api/frames`, `/api/chain` |
| | `backend/app/routes/checkpoints.py` | 114 | `/api/checkpoints`, `/api/checkpoints/public-key`, `/api/checkpoints/verify` |
| | `backend/app/routes/devices.py` | 630 | Pairing QR session create/claim, reconnect, state/commands, heartbeats, frame ingestion, cleanup |
| | `backend/app/routes/forensics.py` | 611 | Original vs received image/thumbnail/compare, non-destructive crops, incidents, `/api/reports/export`, replay index |
| | `backend/app/routes/signaling.py` | 352 | `/ws/signaling/{channel_id}` targeted multi-viewer WebRTC relay with role checks |
| | `backend/app/routes/sources.py` | 98 | `/api/sources`, `/api/sources/{source_id}/chain`, `/api/sources/{source_id}/verify` |
| | `backend/app/routes/stream.py` | 52 | `/api/stream/start`, `/api/stream/stop`, `/api/stream/status` |
| | `backend/app/routes/tamper.py` | 664 | `/api/tamper/simulate`, `/api/tamper/reset` + forensic diff builder |
| | `backend/app/routes/upload.py` | 280 | Chunked upload (`/api/videos/upload`), HTTP Range streaming, analyze/extract/progress/cancel, history |
| | `backend/app/routes/verify.py` | 199 | `/api/verify`, incident persistence, `tamper_alert` construction |
| | `backend/app/routes/ws.py` | 53 | `/ws/live` subscription with initial `stream_status` & `integrity_update` hydration |

### 2.2 Frontend (`frontend/src/` — 39 Source Files)
- **App Core & Services:** `main.jsx` (13), `App.jsx` (840), `context/ThemeContext.jsx` (73), `hooks/useVideoIntegrity.js` (1001), `services/api.js` (779), `services/socket.js` (398), `services/webrtc.js` (517), `styles/index.css` (481).
- **Landing Experience (`components/LandingPage.jsx` + `landing/`):** `LandingPage.jsx` (1319), `ParticleCanvas.jsx` (517), `particleShapes.js` (419), `particleShaders.js` (242), `LandingHeader.jsx` (367), `CinematicLoader.jsx` (223), `CustomCursor.jsx` (141).
- **Workspace Modules (`components/workspace/`):** `WorkspaceShell.jsx` (702), `OverviewView.jsx` (930), `LiveMonitorView.jsx` (1375), `MultiDeviceWallView.jsx` (3077), `VideoAnalysisView.jsx` (1352), `FrameExplorerView.jsx` (1262), `ForensicReplayView.jsx` (1237), `Interactive3DHashChain.jsx` (1323), `CheckpointsView.jsx` (655), `AttackLabView.jsx` (1582), `AttackSimulationVisualizer.jsx` (991), `IncidentForensicsView.jsx` (1061), `ReportsView.jsx` (108), `SettingsView.jsx` (158), `OperationalHealthPanel.jsx` (273).
- **Shared, Modals & Mobile (`components/`):** `HashChainExplorer.jsx` (100 lines wrapper), `MetricsCharts.jsx`, `ActivityLogs.jsx`, `VerificationPanel.jsx`, `ToastContainer.jsx`, `ThemeToggle.jsx`, `FrameDetailModal.jsx` (235), `ui/CommandSurface.jsx` (291), `ui/DashboardPrimitives.jsx`, `ui/CryptographicEvidenceInspector.jsx`, `ui/MaskedText.jsx` (150), `devices/DevicePairingModal.jsx` (673), `mobile/MobileCameraView.jsx` (1012), plus **unused legacy component** `CyberDigitalGlobe.jsx` (467 lines).

### 2.3 Tests, Scripts & Documentation
- **Tests (`tests/`):** `conftest.py` (57), `tests/unit/` (3 files, 26 tests), `tests/integration/` (10 files, 17 tests), plus ad-hoc script `tests/e2e_live_phase1_check.py` (82) and untracked/stray test media `tests/tmp_live/live_sample.avi`.
- **Scripts:** `scripts/start_demo.ps1`, `scripts/check_demo_network.ps1`, `scripts/generate_https_certs.py` (65).
- **Documentation & Environment:** `README.md` (108), `docs/API_CONTRACT.md` (928), `docs/DEVELOPMENT_GUIDE.md` (339), `docs/FOUR_DEVICE_DEMO.md` (80), `docs/MOBILE_HTTPS_SETUP.md` (78), `docs/SECURITY.md` (56), `docs/TROUBLESHOOTING.md` (53), plus unused root template `JULES_REPORT.md` (39). **Missing:** `.env.example`, `Dockerfile`, `docker-compose.yml`, `.github/workflows` CI.

---

## 3. Frontend Audit

| Component / Module | Real Backend Data vs Static/Mock | Loading / Error / Empty States | Observed Gaps, Fragilities & Dead Code |
| --- | --- | --- | --- |
| `App.jsx` & `useVideoIntegrity.js` | Real RBAC bootstrap (`getAuthStatus`, `bootstrapHostSession`, `exchangeObserverInvite`), real REST hydration, real `/ws/live` subscriptions (`WS_EVENTS`) with WS ticket acquisition (`createWsTicket`). | Yes — explicit auth-error modal/banners, backend `unavailable` vs `connected` status, observer lock state. | `useVideoIntegrity.js` hard-caps initial chain hydration at `api.getChain({ limit: 500, offset: 0 })`; larger live/upload runs truncate in Overview/3D Chain views unless explicitly paginated. Uses React query/state sync rather than typed router URLs. |
| `LandingPage.jsx` & `landing/*` | Consumes real `backendStatus`, `streamState`, `telemetry` for Hero system status (`AWAITING CAPTURE`, `CONNECTING`, `INTEGRITY VERIFIED`, `COMPROMISED`, `UNAVAILABLE`) and workspace entry links. | Failsafe timeout on `CinematicLoader.jsx`; 2D/WebGL safety guards in `ParticleCanvas.jsx`. | Chrome DevTools headless visual QA could not execute in this environment (`DevToolsActivePort` absent); real GPU frame-time under 60k particles + `ScrollTrigger` needs manual browser confirmation. Old `CyberDigitalGlobe.jsx` (467 lines) is dead code no longer imported anywhere. |
| `WorkspaceShell.jsx` & `OverviewView.jsx` | Real KPI counts (`total_frames`, `sources.length`, `checkpoints.length`, `incidents.length`), `MetricsCharts.jsx`, `ActivityLogs.jsx`, `OperationalHealthPanel.jsx`. | Clear `Awaiting Evidence` / `Verification Unavailable` / `Compromised` / `Integrity Verified` states without fake data. | `OperationalHealthPanel.jsx` relies strictly on real `/api/system/health` counters; cleanly avoids fake CPU/RAM gauges. |
| `LiveMonitorView.jsx` | Real stream start/stop, WebRTC remote feed OR latest backend frame thumbnail, real `chainHead`, checkpoint progress, and capped live timeline (`MAX_TIMELINE_EVENTS = 28`). | Explicit `LIVE`, `CONNECTING`, `IDLE`, `INTERRUPTED` states and compromised incident banner linking to Forensics/Replay. | Relies on polling/WS frame events for local OpenCV capture preview rather than WebRTC loopback when laptop webcam is used (`<img src>` refresh vs native `<video>`). |
| `MultiDeviceWallView.jsx` & `DevicePairingModal.jsx` | Real QR pairing tokens, `/api/auth/observer-session`, real WebRTC peer channels (`/ws/signaling/:channelId`), per-source chains (`/api/sources`), remote `sendDeviceCommand`, `startDemoSession`, `shutdownDemoSession`. | Clear distinction between `AWAITING QR SCAN`, `ONLINE` (idle), `LINKING VIDEO`, `STREAMING`, `RECONNECTING`, `INTERRUPTED`, `DISCONNECTED`. | Very large monolithic view (3,077 lines in one React file) increasing render complexity & maintenance risk. Guided 4-device demo steps and dual-phone + Laptop-2 WebRTC flows have single-process automated simulation coverage but have **not yet been verified across 4 physical LAN devices**. |
| `MobileCameraView.jsx` | Real token claim (`/api/devices/pairing-session/{token}/pair`), `reconnectDevice`, `getUserMedia`, `WebRTCConnection` sender (`replaceTrack` cam switch), periodic HTTP canvas JPEG snapshot ingestion (`ingestDeviceFrame`), Screen Wake Lock. | Handles HTTPS secure-context failures, camera permission denials, in-use camera errors, exponential reconnects. | Uses Base64 JSON POST (`/api/devices/{id}/frames`) at capture FPS — higher payload overhead (~33% Base64 inflation) than binary multipart or WebRTC DataChannel. |
| `VideoAnalysisView.jsx` | Real `XHR` chunked `uploadVideoFile` with progress + `AbortController`, real 3-mode backend jobs (`verify_reference`, `create_baseline`, `inspect_unreferenced`), honest verdicts (`INTEGRITY_VERIFIED`, `TAMPERING_DETECTED`, `AUTHENTICITY_UNVERIFIED`). | Full progress stages (`upload`..`complete`), error display, cancellation (`cancelExtraction`). | **Destructive UX surprise:** `Mode 1 (create_baseline)` offers `reset_existing` defaulting/clearing global vault via `clear_all` in backend (`video_upload.py:511`), potentially wiping an ongoing live session's evidence if triggered carelessly. |
| `FrameExplorerView.jsx` & `FrameDetailModal.jsx` | Real thumbnails (`/thumbnail`), lossless originals (`/image?view=original`), `compareFrame` side-by-side bytes/dHash comparison, non-destructive `createFrameCrop`. | Search, source filter, frame number range filter, integrity filter, copyable hashes. | **Auth Bug under Strict Host Mode:** `<img>` tags rely on ambient browser navigation requests without `Authorization: Bearer fshost_...`. When `FRAMESEAL_STRICT_HOST_AUTH=1` (or `/api/auth/host/lock`), Host image previews return `401 AUTH_REQUIRED`! Also `FrameDetailModal.jsx` renders an icon cleanly and computes display-only `fs1LinkPayload` string (no verification claim). |
| `ForensicReplayView.jsx` | Real `/api/replay/sessions`, `/api/replay/index`, `/api/videos/{id}/stream` (HTTP Range), synchronized scrubbed frames, checkpoint/incident jump markers. | Handles codec playback fallback vs frame-by-frame scrubber when browser cannot decode container (e.g. `.avi`). | Same Strict Host Auth `<img>`/`<video>` cookie gap as `FrameExplorerView`. Very large view (`1,237` lines). |
| `HashChainExplorer.jsx`, `Interactive3DHashChain.jsx` & `CheckpointsView.jsx` | Real chain nodes (`limit=500`), interactive Three.js `@react-three/fiber` WebGL 3D graph + 2D fallback (`VisualizerErrorBoundary`), real Ed25519 checkpoint list & `verifyCheckpoints()`. | Empty states, WebGL error boundary fallback, explicit cryptographic disclaimer on physical scene limits. | No server-driven pagination/windowing UI inside `Interactive3DHashChain` when total chain frames exceed `500`. |
| `AttackLabView.jsx`, `AttackSimulationVisualizer.jsx` & `IncidentForensicsView.jsx` | Real 7-scenario simulation (`simulateTamper`) + isolated forensic diff (`_build_forensic_diff`), `resetTamper` + post-reset verification, incident filtering & deep links to Replay/Explorer. | `READY`, `SIMULATION RUNNING`, `ATTACK DETECTED`, `VERIFICATION FAILED`, `SIMULATION COMPLETED`, `RESETTING`, `RECOVERED` states; 2D fallback on WebGL failure. | `AttackLabView.jsx` (`1,582` lines) + `AttackSimulationVisualizer.jsx` (`991` lines): heavily stateful; because simulation uses a global singleton `sim_*` DB slot, simultaneous tests/tabs overwrite each other's active simulation state. |
| `ReportsView.jsx` & `SettingsView.jsx` | `ReportsView` fetches `/api/reports/export` (JSON download + `VerificationPanel`); `SettingsView` edits local REST/WS URLs, probes `/health`, clears demo vault. | Loading/disabled observer states cleanly handled. | **`ReportsView.jsx` (108 lines) is minimal:** JSON export only — no PDF/HTML printable executive report, no CSV incident/chain export, no offline-verifiable ZIP bundle (frames + chain JSON + public key + verifier script), and the exported report itself is unsigned. **`SettingsView.jsx` (158 lines) lacks runtime controls** for checkpoint interval, host strict-lock toggle UI (`setHostAuthLock` API exists in `api.js:704` with zero UI calling it!), or TURN ICE server config. |

---

## 4. Backend Architecture, Reliability & Security Audit

### 4.1 Authorization & RBAC Matrix
Implemented cleanly in `backend/app/security/auth.py` and `backend/app/routes/auth.py`:
- **`HOST`:** Trusted loopback (`is_trusted_loopback` verifies socket client IP, `Host` header, `X-Real-IP`, `X-Forwarded-For`, `X-Forwarded-Host`) unless `FRAMESEAL_STRICT_HOST_AUTH=1` / `/api/auth/host/lock`, OR explicit `fshost_*` Bearer / `FRAMESEAL_HOST_SECRET` env secret.
- **`OBSERVER`:** `HttpOnly` cookie (`fs_observer_session`) or `fsobs_*` Bearer scoped to active `demo_session_id`. Blocked from all mutating endpoints (`require_host`), pairing token probing (`require_pairing_access`), camera ingest (`authorize_camera_or_host`), and WebRTC sender signaling.
- **`CAMERA_SOURCE`:** Scoped by `rec_*` reconnect token (`device_id`, `session_id`, `channel_id`) checked via constant-time hash lookup. Cannot read chain records, trigger verification, or ingest into another `device_id`.
- **Single-use WS Tickets:** `/api/auth/ws-ticket` issues short-lived (`WS_TICKET_TTL_SEC=45`) hashed one-time tickets so long-lived tokens are not placed into browser WebSocket URLs for `/ws/live` or receiver signaling.

### 4.2 Verified Backend Security & Reliability Findings

| Severity | Area | Finding & Exact Code Location | Impact |
| --- | --- | --- | --- |
| **HIGH** | Strict Host Auth Media Breakage | `backend/app/routes/auth.py:69-111` (`bootstrap_host_session`) returns `host_token` JSON only without setting an `HttpOnly` host cookie; `auth.py:217-225` (`resolve_http_principal`) checks cookie only for `fs_observer_session`. Meanwhile `FrameExplorerView`, `ForensicReplayView`, `VideoAnalysisView` use raw `<img src>` / `<video src>` hitting `require_observer_or_host` endpoints (`forensics.py:30`, `upload.py:130`). | Enabling `FRAMESEAL_STRICT_HOST_AUTH=1` or `/api/auth/host/lock` breaks Host frame thumbnails, full-resolution image comparisons, crop previews, and video Range streaming with HTTP `401`. Also note `frontend/src/services/api.js` stores `host_token` in `sessionStorage` (`authStorage`), readable to any XSS script. |
| **HIGH** | Client-Controlled Ingestion Timestamp & Unvalidated Image Magic Bytes | `backend/app/database/db.py:1444` (`append_device_frame`) uses `now = timestamp or utc_now_iso()` verbatim inside `serialize_fs1_link`, letting a paired phone backdate or forward-date sealed frame timestamps or inject `|` delimiter characters. Further, `devices.py:433` (`/api/devices/{device_id}/frames`) does not validate JPEG SOI/EOI magic headers or impose an explicit decoded frame byte ceiling, and `hashing.py:55` falls back silently to SHA-256 fallback dHash on non-image payloads. | Compromises audit timeline trustworthiness on remote capture and permits forged/delimiter-broken `FS1-LINK` timestamp fields or oversized base64 memory spikes. |
| **HIGH** | Destructive Upload Baseline Clear | `backend/app/services/video_upload.py:511`: `Mode 1 (create_baseline)` with `reset_existing=True` calls `self._db.clear_all(preserve_history=True)`, purging active live camera / mobile chain records and blobs from the shared tables. | Uploading & sealing a video file with reset enabled silently erases live multi-device session evidence. |
| **HIGH** | Single-Slot Global Simulation Tables | `backend/app/database/db.py:177-207`: `sim_chain_records`, `sim_frame_blobs`, `sim_signed_checkpoints` store a single un-scoped simulation snapshot globally across all sessions/sources. | Concurrent attack simulations or multi-session labs collide and overwrite each other's tampered records. |
| **MEDIUM** | SQLite Connection Churn & Write-on-Read | `backend/app/database/db.py:90-91`: `_connect()` creates a new SQLite connection on every call with `PRAGMA foreign_keys = OFF` (`db.py:91`). `verify_observer_token` updates `last_seen_at` inside GET requests. | Higher latency under 2-camera live ingestion + dual dashboard polling; zero DB-level FK enforcement against orphan blobs/checkpoints. |
| **MEDIUM** | Unbounded Single-Process State | `VideoUploadManager._jobs` (`video_upload.py:182`), `signaling._channels` (`signaling.py:19`), `WebSocketManager._connections` (`ws_manager.py:19`). | Job history grows unbounded in RAM and vanishes on restart; scaling beyond `workers=1` splits signaling channels and WS broadcasts. |
| **MEDIUM** | No Explicit Rate Limiting or Upload Content Sniffing | `upload.py:29` validates filename suffix (`ALLOWED_VIDEO_EXTENSIONS`) and streams up to 2 GiB safely, but performs no container magic-byte inspection before OpenCV opens the file and no disk quota eviction for `data/uploads/`. All REST endpoints (incl. pairing claim & upload) lack request rate limiting. | Repeated pairing brute-force probes or large uploads can exhaust local disk/I/O. |
| **MEDIUM** | NAT / Symmetric Firewall Traversal Gap | `frontend/src/services/webrtc.js:13-18` configures only Google public STUN servers (`stun:stun.l.google.com:19302`, `stun1.l.google.com:19302`). | Mobile-to-Laptop WebRTC works on standard home/hotspot LAN Wi-Fi but will fail on AP-isolated campus networks or cross-NAT deployments without a configured TURN relay. |
| **LOW** | Documentation Drift & Orphan Files | `docs/API_CONTRACT.md` & `docs/DEVELOPMENT_GUIDE.md` describe pre-v2 file paths (`api/routes_*.py`, `services/storage.py`) and claim "no Ed25519 / pure SHA-256"; `JULES_REPORT.md` (empty 0% template), `CyberDigitalGlobe.jsx` (unused), `tests/tmp_live/live_sample.avi` remain in repo. | Confuses new contributors and mixes legacy `FrameSeal` terminology with `SAKSHYA`. |

---

## 5. Cryptographic Correctness Audit

### 5.1 What Is Solid & Verified
1. **Raw Byte Fidelity (`hashing.py:27-35`):** `compute_frame_hash(frame_bytes)` hashes the exact persisted encoded JPEG bytes (`SHA-256`) before storage — never decoded pixels. `verification.py` re-hashes stored bytes verbatim against `frame_hash`.
2. **Perceptual Integrity Attribution (`hashing.py:38-62`):** `compute_dhash` deterministically resizes grayscale pixels to `9x8` (`cv2.INTER_AREA`) and compares horizontal gradients (`64-bit` hex). `verification.py` detects subtle visual modifications alongside cryptographic mismatch.
3. **Deterministic Chain Linkage (`hashing.py:74-110`):** `FS1-LINK|{prev_chain_hash}|{frame_hash}|{dhash}|{seq}|{timestamp}` enforces strict sequential order from `GENESIS_HASH` (`"0" * 64`). Reordering, insertion, deletion, or frame/metadata edits trigger deterministic linkage failures (`REORDERED_RECORD`, `INSERTED_FAKE_FRAME`, `DELETED_RECORD`, `BROKEN_PREVIOUS_LINK`, `CHAIN_HASH_MISMATCH`).
4. **Ed25519 Signed Checkpoints (`signing.py:34-214`):** `ProducerSigner` signs `FS1-CHECKPOINT|{checkpoint_number}|{session_id}|{start_frame_id}|{end_frame_id}|{chain_head}|{created_at}` using Ed25519. Public verification (`verify_checkpoints`) loads only the public SPKI PEM (`signing.py:185`), detecting smart history rewrites (`SMART_CHAIN_FORGERY`) and tampered signatures (`CHECKPOINT_SIGNATURE_INVALID`).
5. **Immutable Vault Separation:** `tamper.py` clones records into isolated `sim_*` tables; production `frame_blobs`, `chain_records`, and `signed_checkpoints` remain intact on reset (`test_phase4_attack_simulation_lab.py`).

### 5.2 Cryptographic Limitations & Gaps Identified
1. **Multi-Source Checkpoint Verification Gap (Important):**
   - `backend/app/routes/sources.py:69-78` calls `security_integration.run_source_verification(src_recs, ctx.db.read_frame_bytes, genesis_hash=GENESIS_HASH)` **without passing `checkpoints` or `public_key_pem`**.
   - Furthermore, `signed_checkpoints` & `sim_signed_checkpoints` (`db.py:165-207`) lack a `source_id` column and only sign global interleaved `frame_id` chain heads rather than independent `source_chains.chain_head` sequences! Therefore, per-source verification cannot independently validate Ed25519 checkpoint continuity per camera.
2. **Loose Format & Delimiter Validation in Serialization:**
   - `hashing.py:82-98` (`serialize_fs1_link`) checks `len == 64` and `len == 16`, but does **not** enforce lowercase hex (`^[0-9a-f]{64}$`) or reject `|` inside `timestamp`.
   - `signing.py:34-43` (`serialize_checkpoint_payload`) does **not** reject `|` inside `session_id` or `created_at`.
3. **Unencrypted On-Disk Signing Key (`signing.py:72-95`):**
   - `producer_ed25519_private.pem` is written to `backend/data/keys/` using `serialization.NoEncryption()` (`signing.py:86`). `os.chmod(priv_path, 0o600)` has limited effect under Windows NTFS ACLs. No key rotation, revocation list, passphrase protection, or HSM/KMS integration exists.
4. **Unsigned Evidence & Report Exports (`forensics.py:273-320`):**
   - `/api/reports/export` returns unsigned plain JSON. Without signing the exported bundle manifest (`ExportedAt + ReportHash + ProducerPublicKey`), third-party recipients cannot cryptographically prove an exported JSON report came unedited from the producer unless they manually re-verify raw frame files and stored checkpoint signatures.
5. **Pre-Capture Epistemic Boundary (Honesty Preserved):**
   - As documented in SAKSHYA UI & `/api/reports/export`, post-capture SHA-256 + Ed25519 proofs establish integrity **from ingestion onward**; they do **not** detect pre-ingestion staging, physical optical spoofing, or pre-sealed AI/deepfake media.

---

## 6. Feature Verification Matrix

| Feature Area | Classification | Primary Evidence (File Paths & Tests) | Notes / Gaps |
| --- | --- | --- | --- |
| SHA-256 + dHash + `FS1-LINK` Chaining | **COMPLETE AND VERIFIED** | `hashing.py`, `verification.py`, `test_crypto_vectors.py` (3 tests), `test_verification.py` (17 tests) | Passes all 20 deterministic unit crypto/verifier tests. Delimiter/hex regex hardening still advisable. |
| Ed25519 Checkpoints & Public Key Verify | **COMPLETE AND VERIFIED** | `signing.py`, `checkpoints.py`, `verification.py`, `test_frameseal_full.py` | Verified global chain checkpoints; per-source checkpoints & encrypted key storage not yet implemented. |
| Isolated 7-Scenario Attack Lab & Recovery | **COMPLETE AND VERIFIED** | `tamper.py`, `routes/tamper.py`, `AttackLabView.jsx`, `test_tamper.py` (6), `test_phase4_attack_simulation_lab.py` (2) | Verified production vault immutability. Single global simulation slot prevents parallel labs. |
| Guided Video Upload, Analysis & Replay API | **COMPLETE AND VERIFIED** | `routes/upload.py`, `video_upload.py`, `forensics.py`, `test_phase1_verification_engine.py`, `test_phase5_forensic_replay.py` | Streaming upload up to 2 GiB + Range streaming verified. Mode 1 global `clear_all` reset & job TTL eviction need fixing. |
| Server-Side RBAC (Host / Observer / Camera) | **COMPLETE AND VERIFIED** | `security/auth.py`, `routes/auth.py`, `ws.py`, `signaling.py`, `test_phase9_security_rbac.py` | Verified HTTP mutation blocks, session isolation, revocation, WS ticket exchange. Missing Host cookie under strict lock breaks `<img>`/`<video>`. |
| Per-Source Chain Ingestion & Seq Tracking | **PARTIALLY IMPLEMENTED** | `db.py` (`source_chains`, `append_device_frame`), `routes/sources.py`, `test_phase3_multisource_integrity.py` | Per-source sequencing verified, but `sources.py` skips Ed25519 checkpoints (`signed_checkpoints` lacks `source_id`) and trusts client `timestamp`. |
| Forensic Reports & Evidence Export | **PARTIALLY IMPLEMENTED** | `routes/forensics.py:273`, `ReportsView.jsx` | JSON export + limitations work; lacks PDF/HTML report, CSV export, offline ZIP evidence bundle + standalone verifier CLI, and signed export envelope. |
| 3D Particle Landing Page (`SAKSHYA`) | **IMPLEMENTED BUT NEEDS TESTING** | `LandingPage.jsx`, `landing/*.jsx`, `npm run build` (`3308 modules`) | Compiles cleanly with real backend status hydration; live headless Chrome WebGL/scroll/FPS QA was unavailable here. |
| Forensic Command Centre & All 12 Workspace Views | **IMPLEMENTED BUT NEEDS TESTING** | `WorkspaceShell.jsx`, `OverviewView.jsx`, `HashChainExplorer.jsx`, `FrameExplorerView.jsx`, etc. | Builds cleanly and binds real `api.js` / `ws` state; responsive (`320px`–`1920px`) & Light/Dark visual regression QA in Chrome DevTools pending. |
| Four-Device Live Demo (Laptop Host + Observer + 2 Phones WebRTC) | **IMPLEMENTED BUT NEEDS TESTING** | `MultiDeviceWallView.jsx`, `MobileCameraView.jsx`, `webrtc.js`, `test_phase2_mobile_qr_pairing.py`, `scripts/start_demo.ps1` | Backend multi-viewer signaling, pairing & RBAC pass automated tests; **physical 4-device Wi-Fi WebRTC + mobile Safari/Chrome camera permissions unverified live**. |
| System Configuration & Runtime Policy UI | **PARTIALLY IMPLEMENTED** | `SettingsView.jsx` (158 lines) | Only edits REST/WS URLs and wipes vault; backend exposes `setHostAuthLock` & config constants without UI settings controls. |
| External Timestamping, TURN Relay & Deployment Packaging | **MISSING** | Checked `backend/`, `frontend/`, repo root (`Dockerfile=False`, `.env.example=False`, `.github=False`, `webrtc.js` STUN-only) | No RFC-3161/external ledger anchoring, no COTURN/TURN relay config, no Container/CI/CD pipeline, no database migration tool (Alembic). |
| Unused / Legacy Scaffold Artifacts | **BROKEN / DEAD** *(unused)* | `CyberDigitalGlobe.jsx` (467 lines), `JULES_REPORT.md`, `tests/tmp_live/live_sample.avi` | Dead unreferenced files / placeholder artifact in repo; docs `API_CONTRACT.md` & `DEVELOPMENT_GUIDE.md` are stale relative to SAKSHYA v2. |

---

## 7. Automated Test Coverage Summary

Latest observed full test run (`pytest tests -v`): **43 passed, 0 failed (`62.52s`)**.

- **Unit Tests (`tests/unit/` — 26 tests):**
  - `test_crypto_vectors.py` (3): Golden Genesis/chained vectors & shared hashing reuse.
  - `test_verification.py` (17): Byte tampering, hash tamper, deletion, insertion, reordering, duplicate ID, bad previous link, timestamp tampering, subrange verification.
  - `test_tamper.py` (6): Isolated simulation across modes & reset immutability.
- **Integration Tests (`tests/integration/` — 17 tests across 10 files):**
  - Covers FastAPI upload/extract/verify/baseline lifecycle (`test_phase1`), two-phone pairing & session isolation (`test_phase2`), multi-source independent chains (`test_phase3`), 7-attack sandbox & vault immutability (`test_phase4`, `test_frameseal_full`), forensic replay & pagination (`test_phase5`), guided workflow & security API (`test_guided`, `test_security_api`), multidevice E2E (`test_frameseal_2`), and strict server-side RBAC/revocation (`test_phase9`).
- **Missing Test Coverage:**
  - Zero automated Playwright/Vitest/React component unit or browser E2E tests (`frontend/package.json` has `dev`, `build`, `preview` only — no `test` script).
  - No automated soak/load test for simultaneous dual 1080p streams or large-video upload cancellation edge cases.
  - No automated test covering `STRICT_HOST_AUTH=1` image/video `<img>`/`<video>` element cookie authentication.
