# SAKSHYA AI (साक्ष्य) — Production Readiness & Release Report

> **Release Candidate Scope:** Complete Phases 1–8 Platform (`SHA-256` Frame Fingerprinting · `FS1-LINK` Hash Chaining · `Ed25519` Checkpoints · Multi-Device WebRTC/WS Operations · Forensic Investigation Suite · Security Hardening · Design Refinement · Container & Documentation Packaging)
>
> **Release Notice:** No Git commit, push, or GitHub tag has been published automatically.

---

## 1. Implemented Capabilities

1. **Unified Forensic Workflow & Video Pipeline (`Phase 1`):**
   - Chunked multipart uploads up to `2 GiB` (`.mp4`, `.mov`, `.avi`, `.mkv`, `.webm`), duplicate SHA-256/metadata checks, single-pass OpenCV 8-stage extraction (`create_baseline`, `verify_reference`, `inspect_unreferenced`), persistent `investigations` tracking, and honest 5-state classification (`VERIFIED`, `MODIFIED`, `MISSING`, `UNVERIFIABLE`, `PROCESSING ERROR`).
2. **Cryptographic Evidence Engine (`Phase 2`):**
   - Server-authoritative `SHA-256(raw_bytes)`, 64-bit perceptual `dHash`, strict canonical `FS1-LINK` serialization (`|`, `\n`, `\r` injection guards), periodic `Ed25519` signed checkpoints every `CHECKPOINT_INTERVAL` frames (`15` default), key rotation (`key_version`, retired `trusted_keys`), optional PKCS8 passphrase encryption (`FRAMESEAL_KEYSTORE_PASSPHRASE`), and standalone offline verifier CLI (`python -m app.security.offline_verifier`).
3. **Live Multi-Device Lab & Server-Enforced RBAC (`Phase 3` & `Security`):**
   - 4-device orchestration (`HOST`, read-only `OBSERVER` via single-use `obsinv_*` -> `fsobs_*` `HttpOnly` cookie + Bearer, `CAMERA_SOURCE` via single-use QR `pair_*` -> `rec_*`), WebSocket `/ws/live` (`wst_*` ticket), WebRTC `/ws/signaling/{channel_id}`, heartbeat timeout reaper, and isolated `source_chains`.
4. **Forensic Reporting & Evidence Package Export (`Phase 4`):**
   - Multi-page ISO PDF 1.4 forensic report generator (`GET /api/reports/export/pdf`), `SAKSHYA-EVIDENCE-BUNDLE` (`2.0.0`) with SHA-256 file manifest (`GET /api/evidence/package`), persisted `evidence_audit_events` custody history, and original vs. derived artifact separation (`CROPS_DIR`).
5. **Backend Hardening, Rate Limiting, Backups & Threat Model (`Phase 5`):**
   - Sanitized filenames (`sanitize_filename`), MIME screening (`415`), directory containment (`ensure_within_directory`), atomic `.part` swap + startup orphan cleanup, non-upload `MAX_JSON_BODY_BYTES` guard (`413`), decoded `8 MiB` frame cap, sliding-window rate limiting (`429`), HTTP security headers, `SecretRedactingFilter` log redaction, atomic WAL SQLite backups (`POST /api/system/backup` + `PRAGMA quick_check(1)`), and [`docs/THREAT_MODEL.md`](THREAT_MODEL.md).
6. **Frontend Refinement, Accessibility & Code Splitting (`Phase 6`):**
   - Synchronized Light/Dark/System WCAG AA design tokens, keyboard skip links, semantic navigation landmarks, route-level `React.lazy` + `<Suspense>` bundle splitting, landing-page live cryptographic workflow preview, investigation breakdown filters, ESBuild JSX/security lint script, and SSR/API integration test suite.
7. **Deployment & Release Packaging (`Phase 8`):**
   - Root [`.env.example`](../.env.example), [`.dockerignore`](../.dockerignore), [`backend/Dockerfile`](../backend/Dockerfile), [`frontend/Dockerfile`](../frontend/Dockerfile), [`frontend/nginx.conf`](../frontend/nginx.conf), [`docker-compose.yml`](../docker-compose.yml), [`CONTRIBUTING.md`](../CONTRIBUTING.md), GitHub issue/security templates, and full documentation set ([`ARCHITECTURE.md`](ARCHITECTURE.md), [`DEPLOYMENT.md`](DEPLOYMENT.md), [`API_REFERENCE.md`](API_REFERENCE.md)).

---

## 2. Verified Workflows & Automated Test Results

| Check | Outcome | Observed Result |
| :--- | :---: | :--- |
| **Backend Unit, Crypto, Security & E2E Tests** (`pytest tests -v`) | **PASSED** | **71 passed, 0 failed, 0 skipped** (`1 warning`, `141.20s`), covering Workflows A–D (`test_phase7_e2e_qa.py`), all 7 tamper scenarios, RBAC, offline bundle CLI, restart persistence, backups, rate limiting, and secret redaction. |
| **Backend Package Consistency** (`pip check`) | **PASSED** | `No broken requirements found.` |
| **Frontend Static Linter** (`npm run lint`) | **PASSED** | `43` `.js`/`.jsx` source files + design tokens verified with `0` errors. |
| **Frontend Integration & SSR Suite** (`npm run test`) | **PASSED** | **6 passed, 0 failed, 0 skipped**, verifying Light/Dark AA contrast, lazy-loaded 12-tab routes, `services/api.js` live fetch + `429 ApiError`, and React SSR rendering across all 10 core modules. |
| **Frontend Production Build** (`npm run build`) | **PASSED** | Vite `v6.4.6` transformed `3308` modules into split production chunks (`index` `33.47 kB` gzip; `MobileCameraView` `7.71 kB` gzip). |
| **Live Fresh-Storage Startup & E2E Smoke Check** | **PASSED** | Booted live Uvicorn (`127.0.0.1:8018`) + live Vite `dist/` preview (`127.0.0.1:4173`) against clean temp storage: UI `200 OK`, `/health` `ok`, `/api/system/health` (`wal`, `quick_check: ok`), AVI upload + 16-frame baseline seal + checkpoint (`checkpoints_verified: 1`), `POST /api/verify`, PDF export (`6984` bytes), offline CLI verify (`is_valid: true`), and SQLite backup (`quick_check: ok`). |
| **Docker Compose Syntax Validation** (`docker-compose config -q`) | **PASSED** | `DOCKER_COMPOSE_VALID` (`backend`, `frontend`, `dev-frontend`, `sakshya_data` persistent volume). |

---

## 3. Quick Deployment Summary

- **Local Four-Device Demo (Windows PowerShell):** Run `.\scripts\check_demo_network.ps1` and `.\scripts\start_demo.ps1 -TrustLocalCA` to start loopback FastAPI (`127.0.0.1:8000`) + HTTPS Vite reverse proxy (`:5173`). See [`docs/DEPLOYMENT.md`](DEPLOYMENT.md) and [`docs/FOUR_DEVICE_DEMO.md`](FOUR_DEVICE_DEMO.md).
- **Containerized Stack:** Copy `.env.example` to `.env`, set strong `FRAMESEAL_STRICT_HOST_AUTH=1` and `FRAMESEAL_HOST_SECRET` values, place behind an HTTPS TLS terminator for camera access, and launch with `docker compose up -d --build`.

---

## 4. Known Limitations & Remaining Risks

1. **No TURN Server Configured:** Cross-NAT mobile WebRTC streams require adding TURN credentials beyond included host + public STUN candidates.
2. **Self-Signed LAN Certificate Trust:** Local Wi-Fi devices do not trust `certs/frameseal-dev-ca.crt` automatically until installed/accepted on client browsers.
3. **Software Keystore Scope:** Producer Ed25519 keys reside in `KEYS_DIR` (encryptable via `FRAMESEAL_KEYSTORE_PASSPHRASE`); HSM/TPM signing and RFC-3161 TSA timestamping are future enhancements.
4. **Pre-Ingestion Scene Truthfulness:** Cryptographic proofs begin at SAKSHYA sealing/baseline ingestion; they never validate physical scene authenticity or pre-upload synthetic generation.
5. **Single-Worker Uvicorn Constraint:** WebSocket connections, real-time capture threads, and in-memory telemetry/rate-limiter state require running with `--workers 1`.
6. **External Audit Status:** SAKSHYA has **not** been independently audited or formally certified by a third party.

---

## 5. Pre-Release Remaining Validation Blockers

| Check Not Yet Executed | Status | Next Required Action |
| :--- | :---: | :--- |
| **Interactive Headless / Desktop Chrome Visual QA** | Pending host config | Enable Chrome remote debugging (`chrome://inspect/#remote-debugging`) and visually walk Landing Page + Workspace routes across Desktop (`1440px`), Tablet (`768px`), and Mobile (`390px`). |
| **Physical 4-Device Live Wi-Fi Hardware Run** | Pending field test | Execute the 16-step choreography in [`docs/FOUR_DEVICE_DEMO.md`](FOUR_DEVICE_DEMO.md) using physical Laptop 1, Laptop 2, Phone 1, and Phone 2. |
| **Full Container Image Build (`docker compose build`)** | Not executed | Run `docker compose build` on target Linux/Docker Desktop host (only `docker-compose config -q` validated YAML schema in this release pass). |
