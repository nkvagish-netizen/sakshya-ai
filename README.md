# SAKSHYA AI (साक्ष्य) — Cryptographic Video Integrity & Digital Forensics

> **Every Frame Has a Story. Every Story Deserves Proof.**
>
> Open-source digital forensics platform combining server-side **SHA-256 frame fingerprinting**, **FS1-LINK deterministic hash chaining**, **Ed25519 checkpoint signing**, isolated tamper simulation, synchronized multi-device WebRTC capture, and independently verifiable evidence exports.

[![License: MIT](https://img.shields.io/badge/License-MIT-cyan.svg)](LICENSE)

---

## Live Demo & Screenshots

- **Public Demo:** *Not hosted publicly — deploy locally via Windows PowerShell HTTPS or Docker Compose (placeholder: `https://demo.sakshya.example.com`).*
- **Visual Walkthrough:**
  - *Landing Page (3-Shape Morphing WebGL Particle Canvas & Cryptographic Pipeline Preview):* `https://localhost:5173/` *(add screenshots to `docs/assets/` before release tagging)*
  - *Forensic Command Centre Workspace (12 Integrated Modules):* `https://localhost:5173/?tab=overview`

---

## Verified Capabilities

- **Post-Capture Cryptographic Custody Engine:** Computes authoritative `SHA-256` digests of raw encoded frames, 64-bit `dHash` perceptual drift metrics, sequential `FS1-LINK` chains, and producer-signed `Ed25519` checkpoints every 15 frames (`key_id`, `key_version`, key rotation with `retired_verify_only` history, optional PKCS8 passphrase encryption).
- **Unified Video Investigation Pipeline:** Streams `.mp4`, `.mov`, `.avi`, `.mkv`, and `.webm` uploads in `1 MiB` chunks up to `2 GiB`, validates MIME headers (`415`) and magic bytes (`400`), executes an 8-stage single-pass OpenCV analysis job (`create_baseline`, `verify_reference`, `inspect_unreferenced`), and classifies integrity honestly across 5 states (`VERIFIED`, `MODIFIED`, `MISSING`, `UNVERIFIABLE`, `PROCESSING ERROR`).
- **Four-Device Live Capture & Read-Only Observer Sync:** Supports Laptop 1 Host, Laptop 2 Read-Only Observer (`obsinv_*` -> `fsobs_*` `HttpOnly` + Bearer), and Phone 1/Phone 2 WebRTC camera sources (`pair_*` QR -> `rec_*`), backed by isolated `source_chains` and `/ws/live` (`wst_*` ticket) synchronization.
- **Forensic Exploration & Isolated Attack Lab:** Provides synchronized playback scrubbing (**Forensic Replay**), side-by-side Original vs. Received diff inspection & non-destructive cropping (**Frame Explorer**), WebGL 3D + 2D **Hash Chain Explorer**, **Signed Checkpoints**, and 7 controlled attack simulations inside isolated `sim_*` tables without altering production evidence.
- **Portable Reports & Independent Offline Verifier:** Generates downloadable multi-page ISO PDF 1.4 reports (`GET /api/reports/export/pdf`) and `SAKSHYA-EVIDENCE-BUNDLE` (`2.0.0`) packages with SHA-256 manifests verifiable via API or standalone CLI (`python -m app.security.offline_verifier`) without trusting the UI or database.
- **Security Hardening & Reliability:** Non-upload `16 MiB` request cap (`413`), `8 MiB` decoded frame limit, sliding-window rate limiting (`429`), directory containment checks (`CROPS_DIR`, `UPLOADS_DIR`), `SecretRedactingFilter` log sanitization, atomic WAL SQLite backups (`POST /api/system/backup` + `PRAGMA quick_check`), and structured health observability (`/api/system/health`).

> **Epistemic Scope Notice:** Valid `SHA-256`, `FS1-LINK`, and `Ed25519` proofs establish integrity **from trusted sealing or baseline creation onward**. Cryptography never proves that an original physical scene filmed prior to ingestion was unstaged or authentic.

---

## Architecture Overview

```text
Clients (Host Laptop · Read-Only Observer · Mobile WebRTC Cameras)
   │  HTTPS + WSS Proxy (Vite :5173 Local Demo / Nginx :8080 Docker)
   ▼
FastAPI Single-Worker Server (backend/app/main.py)
   ├── RBAC & Hardening Middleware (Size Limits, Rate Limiter, Log Redaction, CORS)
   ├── Ingestion & Analysis Pipeline (Streaming MP4/AVI, OpenCV Decode, SHA-256, FS1-LINK)
   ├── Cryptographic Signer & Verifier (Ed25519 Checkpoints, Offline Bundle CLI)
   ├── Live WebSocket Hub (/ws/live) & WebRTC Signaling (/ws/signaling/{ch})
   └── SQLite Vault (WAL Mode, Production Tables + Isolated sim_* Simulation Overlay)
```

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the complete architecture diagram and module map.

---

## Quick Start

### Option 1 — Local Windows PowerShell (4-Device HTTPS LAN Demo)
**Prerequisites:** Python `3.11+`, Node.js `20+`, npm

1. **Copy env template (optional customization):**
   ```powershell
   copy .env.example .env
   ```
2. **Backend Setup (`backend/.venv`):**
   ```powershell
   cd C:\VideoIntegrity\VideoIntegrity\backend
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
3. **Frontend Setup:**
   ```powershell
   cd C:\VideoIntegrity\VideoIntegrity\frontend
   npm ci
   ```
4. **Generate HTTPS LAN Certificates & Launch Both Services:**
   ```powershell
   cd C:\VideoIntegrity\VideoIntegrity
   .\scripts\check_demo_network.ps1
   .\scripts\start_demo.ps1 -TrustLocalCA
   ```
   Open `https://localhost:5173` on Laptop 1. Refer to [`docs/FOUR_DEVICE_DEMO.md`](docs/FOUR_DEVICE_DEMO.md) and [`docs/MOBILE_HTTPS_SETUP.md`](docs/MOBILE_HTTPS_SETUP.md) for pairing phones and Laptop 2.

### Option 2 — Docker Compose (Production SPA + FastAPI Stack)
```powershell
cd C:\VideoIntegrity\VideoIntegrity
copy .env.example .env
# Edit .env and set FRAMESEAL_STRICT_HOST_AUTH=1 and FRAMESEAL_HOST_SECRET for shared deployments
docker compose up -d --build
```
- Web UI & Nginx Proxy: `http://localhost:8080`
- Backend Loopback Health Probe: `http://127.0.0.1:8000/health`
- Put Caddy or Nginx TLS (`https://`) in front before enabling remote mobile camera access (`getUserMedia()` requires a secure HTTPS context).

---

## Automated Verification & Builds

- **Backend & E2E Test Suite (`71 passed`):**
  ```powershell
  .\backend\.venv\Scripts\python.exe -m pytest tests -v
  ```
- **Frontend Lint, Component Tests & Production Build (`43 files linted`, `6 tests passed`, `vite build`):**
  ```powershell
  cd frontend
  npm run lint
  npm run test
  npm run build
  ```
- **Standalone Offline Evidence Verification CLI:**
  ```powershell
  cd backend
  .\.venv\Scripts\python.exe -m app.security.offline_verifier ..\exported_bundle.json --json
  ```

---

## Documentation Index

- [**System Architecture**](docs/ARCHITECTURE.md)
- [**Deployment & Operations Guide**](docs/DEPLOYMENT.md)
- [**REST & WebSocket API Reference**](docs/API_REFERENCE.md) & [**Core API Contract v1.0**](docs/API_CONTRACT.md)
- [**Cryptographic Architecture & Offline Verifier**](docs/CRYPTOGRAPHIC_DESIGN.md)
- [**Security Architecture & RBAC**](docs/SECURITY.md) & [**Threat Model**](docs/THREAT_MODEL.md)
- [**Four-Device Live Demo Choreography**](docs/FOUR_DEVICE_DEMO.md) & [**Mobile HTTPS Setup**](docs/MOBILE_HTTPS_SETUP.md)
- [**Troubleshooting Guide**](docs/TROUBLESHOOTING.md)
- [**Final QA Report**](docs/FINAL_QA_REPORT.md) & [**Release Readiness Report**](docs/RELEASE_REPORT.md)

---

## Known Limitations

- **No TURN Relay:** WebRTC uses local host candidates + public STUN; restrictive NATs / AP-isolated guest Wi-Fi networks require deploying a TURN server.
- **Self-Signed LAN Dev CA:** Remote phones and observer browsers must manually trust or accept `certs/frameseal-dev-ca.crt` for local Wi-Fi testing.
- **Software Key Storage:** Ed25519 signing keys reside on host disk (`KEYS_DIR`, optionally passphrase-encrypted via `FRAMESEAL_KEYSTORE_PASSPHRASE`); HSM/TPM sealing and RFC-3161 TSA timestamping are outside the current scope.
- **Not Independently Audited:** SAKSHYA has passed internal automated engineering, security hardening, and QA verification (`71` backend tests, `6` frontend tests), and has **not** undergone external third-party security certification.

---

## Contributing & License

- Contributions welcome — read [`CONTRIBUTING.md`](CONTRIBUTING.md) before opening a pull request.
- Security researchers: follow [`.github/ISSUE_TEMPLATE/security_disclosure.md`](.github/ISSUE_TEMPLATE/security_disclosure.md) and **never** post private keys or credentials in public issues.
- Licensed under the **MIT License** — see [`LICENSE`](LICENSE).
