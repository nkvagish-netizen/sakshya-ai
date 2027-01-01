# SAKSHYA AI (साक्ष्य) — Final System Integration & Quality Assurance Report

> **Project:** SAKSHYA AI — Cryptographic Video Integrity & Digital Forensics Platform  
> **Report Date:** 2027-01-01  
> **Verification Status:** Automated Backend, Cryptography, Security, End-to-End Integration, Frontend Lint/SSR Tests, and Production Build **PASSED** (`0` failures). Live interactive desktop/mobile browser hardware validation remains **Pending Host Setup / Field Test**.

---

## 1. Executive Test Summary

| Suite | Command | Total | Passed | Failed | Skipped | Duration |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Backend Unit & Integration Suite** | `backend\.venv\Scripts\python.exe -m pytest tests -v` | **71** | **71** | **0** | **0** | `141.20s` |
| **Frontend Static Linter & Security Scan** | `npm run lint` (`frontend/scripts/lint.mjs`) | **43 files** | **43** | **0** | **0** | `< 2s` |
| **Frontend Integration & SSR Suite** | `npm run test` (`frontend/tests/frontend.test.mjs`) | **6** | **6** | **0** | **0** | `23.65s` |
| **Frontend Production Build** | `npm run build` (`vite build`) | **3308 modules** | **Built** | **0** | **—** | `33.02s` |
| **Combined Automated Checks** | — | **77 test specs + lint + build** | **All Passed** | **0** | **0** | — |

---

## 2. End-to-End Workflow Results (`tests/integration/test_phase7_e2e_qa.py`)

| Workflow | Scope Tested | Actual Result | Verification Evidence |
| :--- | :--- | :---: | :--- |
| **Workflow A** | Upload original video (`POST /api/videos/upload`) → `create_baseline` analysis → inspect persisted investigation (`/api/investigations/{id}`) & explicit re-verification (`POST .../verify`) → inspect stored frames/thumbnails/compare diff → export PDF report (`/api/reports/export/pdf`) & portable evidence bundle (`/api/evidence/package`) + custody history | **PASSED** | `test_workflow_a_and_b_upload_analyze_verify_modify_inspect_export` (`test_phase7_e2e_qa.py`); generated valid `%PDF-1.` report (`> 1.5 KB`) and `SAKSHYA-EVIDENCE-BUNDLE` (`>= 1` signed checkpoint, `>= 16` verified frames). |
| **Workflow B** | Create trusted baseline → upload modified copy (`alter_frame_idx=5`) → run `verify_reference` against trusted `reference_id` → confirm `TAMPERING_DETECTED` (`MODIFIED`) & inspect side-by-side frame diff (`/api/frames/{fid}/compare` shows `bytes_identical=False`, `hash_verified=False`) → reset comparison overlay (`/api/tamper/reset`) → prove original baseline investigation remains `VERIFIED` | **PASSED** | `test_workflow_a_and_b_upload_analyze_verify_modify_inspect_export` (`test_phase7_e2e_qa.py`). Note: `verify_reference` intentionally populates the isolated `sim_*` comparison overlay on mismatch so side-by-side inspection displays uploaded vs. original bytes until reset. |
| **Workflow C** | Create live demo session (`POST /api/auth/session`) → connect `/ws/live` WebSocket → mint QR pairing & pair mobile camera (`POST /api/devices/pairing-session` + `/pair`) → capture `16` real JPEG frames creating Ed25519 Checkpoint #1 → verify isolated source chain (`POST /api/sources/{id}/verify`) → disconnect device & shut down demo session (`POST /api/auth/session/shutdown`) → review persisted replay sessions (`/api/replay/sessions`), index (`/api/replay/index`), and checkpoints (`/api/checkpoints`) | **PASSED** | `test_workflow_c_live_session_pair_capture_end_review` (`test_phase7_e2e_qa.py`). |
| **Workflow D** | Seal `16` frames with Ed25519 checkpoint → export evidence package (`/api/evidence/package`) asserting zero private key exposure → independently verify package via API (`POST /api/evidence/verify-package`), direct Python helper (`verify_evidence_package`), AND standalone CLI subprocess (`python -m app.security.offline_verifier`) → corrupt exported frame bytes → confirm independent verifier rejects tamper | **PASSED** | `test_workflow_d_checkpoint_export_and_independent_verification` (`test_phase7_e2e_qa.py`). |

---

## 3. Failure & Hardening Matrix Results

Covered across `tests/integration/test_phase7_e2e_qa.py`, `tests/integration/test_phase5_backend_hardening.py`, `tests/integration/test_phase9_security_rbac.py`, and `tests/unit/test_phase2_cryptography.py`:

| Scenario | Outcome | Verified Behavior |
| :--- | :---: | :--- |
| **Backend Restart Persistence** | **PASSED** | Shutting down FastAPI (`TestClient` context exit) and booting a fresh `create_app` instance against the same SQLite DB, keystore, and uploads dir preserves Ed25519 public key fingerprint, persisted investigations, checkpoints, and passes `POST /api/verify`. |
| **Network Interruption & Device Reconnect** | **PASSED** | Camera source transitioning to `reconnecting` recovers cleanly via `POST /api/devices/{id}/reconnect` with scoped `reconnect_token` while preserving strict monotonic sequence ordering. |
| **Duplicate & Conflicting Frames** | **PASSED** | Re-submitting identical `client_seq` bytes is idempotent (`200`, `duplicate: true`); submitting altered bytes under an existing `client_seq` returns `409 Conflict`. |
| **Interrupted Processing (`/cancel`)** | **PASSED** | Cancelling an active analysis/extraction job halts cleanly without corrupting committed production records; orphaned `.part` uploads are swept on startup (`VideoUploadManager.__init__`). |
| **Invalid Media, Empty File, Spoofed MIME** | **PASSED** | Disguised `text/html` MIME rejected with `415 UNSUPPORTED_MEDIA_TYPE`; non-video `MZ` / HTML content inside `.mp4`/`.avi` rejected with `400 INVALID_VIDEO_CONTENT`; `0`-byte upload rejected (`400`); path traversal filenames sanitized via `sanitize_filename`. |
| **Oversized Requests & Decoded Frame Limits** | **PASSED** | Non-upload payloads exceeding `MAX_JSON_BODY_BYTES` (`16 MiB`) rejected `413 REQUEST_BODY_TOO_LARGE`; decoded device frames exceeding `MAX_DEVICE_FRAME_BYTES` (`8 MiB`) rejected `413`; executable/script prefixes in frame stream rejected `400`. |
| **Missing Frame Bytes & Invalid Signatures** | **PASSED** | Deleting `frame_blobs` row yields `MISSING_FRAME_BYTES`; mutating `signed_checkpoints.signature_hex` fails Ed25519 verification (`CHECKPOINT_SIGNATURE_INVALID`) and increments `verification_failures` telemetry. |
| **Unauthorized Access, RBAC & Rate Limits** | **PASSED** | Anonymous remote hosts (`401`/`403`), read-only Observers blocked from backups/simulations/resets/signaling sender (`403`), cross-device camera injection blocked (`403`), crop/upload path escape blocked (`403`), and burst abuse returns `429 RATE_LIMIT_EXCEEDED` + `Retry-After`. |
| **Secret Redaction & Online SQLite Backups** | **PASSED** | `SecretRedactingFilter` strips PEM private keys and capability tokens (`fshost_*`, `fsobs_*`, `rec_*`, `obsinv_*`); concurrent `POST /api/system/backup` completes atomically and passes `PRAGMA quick_check(1)`. |

---

## 4. Frontend & Production Build Results

### Frontend Linter (`npm run lint`)
- **Result:** Passed across **43** `.js`/`.jsx` source files with **0** syntax errors, **0** forbidden patterns (`dangerouslySetInnerHTML`, `eval`, hardcoded private keys/tokens), complete `:root` / `.dark` token coverage, `.fs-skip-link`, and `@media (prefers-reduced-motion: reduce)`.

### Frontend Automated Tests (`npm run test`)
- **Result:** **6 passed, 0 failed, 0 skipped**:
  1. Design system Light (`#F6F8FC`/`#FFFFFF`) & Dark (`#0B0D12`/`#191E29`) token parity and WCAG AA contrast validation.
  2. Route-level `React.lazy(...)` + `<Suspense>` code splitting verified across all **12** navigation tab IDs (`overview`, `live`, `multidevice`, `upload`, `explorer`, `replay`, `chain`, `checkpoints`, `attack-lab`, `incidents`, `reports`, `settings`).
  3. SAKSHYA brand identity, skip links, `<main>` semantic landmarks, and honest post-ingestion verification disclosures.
  4. `services/api.js` bearer authentication header injection and `429 ApiError` error surfacing under mocked `fetch`.
  5. React Server-Side Rendering (`renderToStaticMarkup`) verification across `WorkspaceShell`, `OverviewView`, `VideoAnalysisView`, `FrameExplorerView`, `ForensicReplayView`, `HashChainExplorer`, `CheckpointsView`, `LiveMonitorView`, `MultiDeviceWallView`, and `ReportsView` (covering navigation, upload modes, status pills, speed controls, chain/checkpoint inspection, live device states, PDF/bundle export buttons, observer mode banner, and error states).
  6. Source tree scan confirming zero embedded private keys.

### Frontend Build (`npm run build`)
- **Result:** **Succeeded** in **33.02s** (`vite v6.4.6`, **3308** modules transformed).
- **Bundle Architecture Highlight:** Route-level lazy splitting produced a compact core entry bundle (`index`: `119.47 kB` / `33.47 kB` gzip) and lightweight mobile camera chunk (`MobileCameraView`: `25.65 kB` / `7.71 kB` gzip), deferring Recharts (`543.58 kB` / `155.62 kB` gzip), Three.js/R3F (`932.97 kB` / `250.48 kB` gzip), and individual workspace routes until accessed.

---

## 5. Browser Compatibility Matrix & Hardware / Protocol Limitations

### Architecture Compatibility Verification (Inspected in `MobileCameraView.jsx`, `webrtc.js`, `VideoAnalysisView.jsx`, and `docs/FOUR_DEVICE_DEMO.md`)

| Target Environment | Video Playback / UI | Camera Capture (`getUserMedia`) & WebRTC | Verified Mechanism & Notes |
| :--- | :--- | :--- | :--- |
| **Desktop Chrome / Edge (Windows/macOS)** | Supported (ES2022, Flexbox/Grid, HTML5 `<video>` Range streaming, WebGL 2D fallback) | Supported on `https://localhost:5173` and `http://localhost:5173` (loopback exempt) | Full interactive 3D hash chain & WebRTC peer support; 2D canvas SVG fallback when WebGL context is unavailable. |
| **Desktop Safari / Firefox** | Supported | Supported on `localhost` / trusted `https://` LAN origin | Video codec compatibility in HTML5 preview follows browser MP4/H.264/WebM support; OpenCV backend normalizes extracted frames to JPEG/SHA-256 regardless of client decoder quirks. |
| **Android Chrome (Mobile Camera / Observer)** | Supported (responsive `390px+`, collapsible drawer, touch targets `>= 40px`) | **Requires HTTPS (`https://<LAN_IP>:5173`)**; blocked on plain `http://` LAN IPs (`!window.isSecureContext`) | Requires trusting or proceeding past self-signed dev CA (`certs/frameseal-dev-ca.crt`). Supports `facingMode` (`user` / `environment`) camera switching and `navigator.wakeLock`. |
| **iOS Safari (Mobile Camera)** | Supported | **Requires HTTPS + Explicit Full CA Trust** | Dev CA must be installed via *Settings → VPN & Device Management* and enabled under *Certificate Trust Settings*. `navigator.wakeLock` availability depends on iOS Safari version and power-saving mode (UI degrades gracefully to `UNSUPPORTED` / `RELEASED`). |

### Documented Operational Limitations
1. **No TURN Relay Configured:** `webrtc.js` uses `stun:stun.l.google.com:19302` + `stun:stun1.l.google.com:19302`. Cross-subnet symmetric NATs, cellular carriers, or AP-isolated campus/hotel Wi-Fi prevent direct P2P WebRTC media transport without deploying a TURN server (though HTTP fallback frame ingestion remains functional over HTTPS).
2. **Self-Signed LAN CA:** Development HTTPS certificates minted by `scripts/generate_https_certs.py` require manual user acceptance/CA trust on remote phones and Laptop 2 observer browsers.
3. **Upload & Playback Codecs:** Server-side ingestion supports `.mp4`, `.mov`, `.avi`, `.mkv`, and `.webm` readable by OpenCV (`cv2.VideoCapture`). Browsers cannot preview proprietary/non-web codecs (e.g., raw MJPEG inside `.avi` in Chrome/Safari `<video>`), in which case SAKSHYA falls back cleanly to synchronized extracted vault thumbnails and server-served frame images in **Frame Explorer** and **Forensic Replay**.
4. **In-Memory Telemetry & Rate Limiter Scope:** `RuntimeTelemetry` and `SlidingWindowRateLimiter` assume single-worker FastAPI execution (`uvicorn app.main:app`) and reset on backend process restart (while forensic custody tables and SQLite vault backups persist on disk).
5. **Cryptographic Scope Honest Boundary:** SHA-256 frame fingerprints, `FS1-LINK` chains, and Ed25519 signed checkpoints detect post-capture or post-ingestion modifications relative to the trusted producer public key — they do **not** prove physical scene authenticity prior to ingestion, and SAKSHYA has **not** been independently audited or third-party security-certified.

---

## 6. Remaining Blockers for Final Field Validation

| Item | Status | Reason / Action Required |
| :--- | :---: | :--- |
| **Automated Headless Chrome DevTools Rendering Run** | Blocked by host config | `DevToolsActivePort` was absent (`chrome://inspect/#remote-debugging` not enabled on host Chrome during automated QA session); desktop/tablet/mobile SSR rendering and WCAG contrast ratios passed automated `node --test` verification instead. |
| **Physical 4-Device Wi-Fi Endurance Test** | Pending hardware execution | Requires running live simultaneous Laptop 1 (Host), Laptop 2 (Observer), Phone 1, and Phone 2 over shared Wi-Fi following [`docs/FOUR_DEVICE_DEMO.md`](FOUR_DEVICE_DEMO.md) (4-device session API, concurrency, RBAC, and WebRTC signaling were verified programmatically in `test_phase3_live_lab.py` and `test_phase9_security_rbac.py`). |
