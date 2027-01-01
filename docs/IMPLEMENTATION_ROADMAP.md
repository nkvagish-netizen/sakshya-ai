# SAKSHYA AI — File-by-File Implementation Roadmap

> **Purpose:** Actionable 8-phase engineering plan derived strictly from [`PROJECT_AUDIT.md`](./PROJECT_AUDIT.md). Preserves all existing `FS1-LINK` / Ed25519 cryptographic compatibility, tab identifiers, and working backend/frontend integrations while closing verified security, cryptographic, scalability, export, UI, testing, and deployment gaps.

---

## Recommended Execution Order

1. **Phase 5 (Security & Reliability Foundations — Critical First):** Fix Strict-Host cookie media access, server-authoritative ingest timestamps, magic-byte validation, and session-scoped isolation before expanding features. *(Can be interleaved early or run alongside Phase 1.)*
2. **Phase 1 (Unified Forensic Workflow):** Connect upload -> baseline/reference -> Explorer -> Replay -> Attack Lab seamlessly without destructive global vault wipes.
3. **Phase 2 (Advanced Cryptographic Verification):** Close per-source checkpoint gaps, harden serialization & signing key protection, and add offline/portable verification.
4. **Phase 3 (Live Multi-Device Evidence Lab):** Modularize the 3,077-line Multi-Device Wall, reduce Base64 ingest overhead, add configurable TURN relay support, and execute 4-device LAN validation.
5. **Phase 4 (Forensic Reporting & Evidence Export):** Deliver signed report envelopes, self-verifiable ZIP bundles, PDF/HTML executive briefs, and CSV ledger exports.
6. **Phase 6 (Premium UI/UX Refinement):** Remove dead code (`CyberDigitalGlobe.jsx`), expose runtime config in `SettingsView.jsx`, add pagination for >500-frame chains, and verify `320px`–`1920px` responsive fidelity.
7. **Phase 7 (Automated Testing & Integration):** Add frontend Vitest + Playwright E2E suites and backend security/load tests.
8. **Phase 8 (Deployment & Release):** Add `.env.example`, DB migrations, containerization, CI/CD, and remove drift in docs (`API_CONTRACT.md`, `DEVELOPMENT_GUIDE.md`, `JULES_REPORT.md`).

*(Below, phases follow the numbered sequence Phase 1 through Phase 8 requested in the planning brief.)*

---

## Phase 1: Unified Forensic Workflow

**Goal:** Ensure every investigation journey (live stream, mobile phone capture, uploaded video, isolated attack simulation) runs inside non-destructive session/source scopes with frictionless cross-module context passing.

- **Existing Files to Modify:**
  - `backend/app/database/db.py`: Scope simulation tables (`sim_chain_records`, `sim_frame_blobs`, `sim_signed_checkpoints`) by `simulation_id` or `session_id` instead of a single global overwrite slot; stop requiring destructive `clear_all()` for baseline creation.
  - `backend/app/services/video_upload.py`: Remove implicit global `self._db.clear_all(preserve_history=True)` on `create_baseline` (`reset_existing`) so live multi-device chains remain intact when analyzing an uploaded video in parallel.
  - `backend/app/routes/upload.py` & `backend/app/routes/forensics.py`: Ensure `/api/videos/{upload_id}/analyze`, `/api/replay/sessions`, and `/api/replay/index` accept and preserve unified `session_id` / `upload_id` / `reference_id` context cleanly.
  - `frontend/src/hooks/useVideoIntegrity.js`: Support cursor/page-based chain fetching beyond the `limit: 500` startup cap and track an explicit `activeInvestigationContext` (`session_id`, `source_id`, `upload_id`, `reference_id`).
  - `frontend/src/App.jsx`, `frontend/src/components/workspace/VideoAnalysisView.jsx`, `FrameExplorerView.jsx`, `ForensicReplayView.jsx`, `IncidentForensicsView.jsx`: Share active `investigationContext` smoothly when jumping via deep links (e.g., Video Analysis -> Replay at `first_affected_frame` -> Frame Explorer -> Incident Forensics -> Reports).
- **New Files Required:**
  - `frontend/src/context/InvestigationContext.jsx` *(lightweight shared context synchronized with `useVideoIntegrity.js` for active upload/source/frame selection without creating a duplicate API store)*.
- **Backend Changes:** Multi-session scoping for uploaded baselines and simulation snapshots; non-destructive isolation guarantees.
- **Frontend Changes:** Deep-linked session/source/frame pre-selection across Explorer, Replay, Attack Lab, and Incidents; remove unsafe default vault reset prompts on baseline creation.
- **API Changes:** Add optional `simulation_id` query/body field to `POST /api/tamper/simulate`, `POST /api/tamper/reset`; scope `POST /api/videos/{upload_id}/analyze` baseline writes by `session_id` without wiping sibling sessions.
- **Tests Required:** Extend `tests/integration/test_phase1_verification_engine.py` & `tests/integration/test_phase4_attack_simulation_lab.py` to assert concurrent upload baseline creation does not erase active live mobile capture records.
- **Dependencies Required:** None (uses existing FastAPI/SQLite/React stack).
- **Potential Risks:** Backward-compatible UI expecting single global `integrity_status` must gracefully aggregate or reflect the currently focused session/source.

---

## Phase 2: Advanced Cryptographic Verification

**Goal:** Eliminate per-source checkpoint blind spots, tighten deterministic serialization & input bounds, harden private key storage, and enable third-party independent offline verification.

- **Existing Files to Modify:**
  - `backend/app/database/db.py`: Add `source_id TEXT` column migration to `signed_checkpoints` and `sim_signed_checkpoints`; create per-source checkpoints in `append_device_frame`.
  - `backend/app/services/hashing.py`: Enforce strict lowercase 64-hex / 16-hex regex validation and reject `|` delimiter injection in `serialize_fs1_link` timestamps while keeping `legacy canonical_json` tests intact.
  - `backend/app/security/signing.py`: Reject `|` in `session_id`/`created_at` inside `serialize_checkpoint_payload`; add optional OS-protected / passphrase-encrypted PKCS8 private key support (`FRAMESEAL_SIGNING_KEY_PASSPHRASE`) and key-ID rotation metadata; retain existing raw public-key verification interface.
  - `backend/app/security/verification.py` & `backend/app/routes/sources.py`: Pass filtered per-source `checkpoints` and `public_key_pem` to `security_integration.run_source_verification` in `POST /api/sources/{source_id}/verify` (currently omitted at `sources.py:69-78`).
  - `backend/app/routes/devices.py`: Stamp authoritative server ingest UTC timestamp into `FS1-LINK` sealing (`append_device_frame`), preserving optional device `client_timestamp` as audit metadata; enforce JPEG magic bytes (`\xff\xd8`..`\xff\xd9`) rather than letting invalid non-image blobs hit `compute_dhash` fallback in production routes.
  - `frontend/src/components/workspace/CheckpointsView.jsx` & `HashChainExplorer.jsx`: Surface per-source Ed25519 checkpoint timelines, server vs client clock deltas, and independent signature verification explanations.
- **New Files Required:**
  - `backend/app/security/offline_verifier.py` (standalone CLI + pure-Python module verifying exported chains, JPEG files, `FS1-LINK` links, and Ed25519 signatures with zero DB dependency).
- **Backend Changes:** Per-source checkpoints, strict hex/delimiter checks, authoritative ingest timestamps, optional key encryption/rotation metadata.
- **Frontend Changes:** Per-source checkpoint filter & server-vs-device timestamp audit indicators in Cryptographic Command Centre.
- **API Changes:** `POST /api/checkpoints/verify` accepts optional `source_id`; `ChainRecord` & `CheckpointRecord` expose `source_id` and `client_timestamp` (backward-compatible nullable fields).
- **Tests Required:** Expand `tests/unit/test_crypto_vectors.py`, `tests/unit/test_verification.py`, and `tests/integration/test_phase3_multisource_integrity.py` for delimiter-injection rejection, forged client timestamps, and per-source checkpoint forgery detection (`SMART_CHAIN_FORGERY` per phone).
- **Dependencies Required:** None (`cryptography>=43` already in `backend/requirements.txt`).
- **Potential Risks:** Modifying `FS1-LINK` or `FS1-CHECKPOINT` string formats breaks historical DB records — format layout MUST stay identical while only adding strict validation against invalid characters/hex.

---

## Phase 3: Live Multi-Device Evidence Lab

**Goal:** Improve WebRTC traversal reliability, lower mobile ingest bandwidth overhead, decompose the 3,077-line Multi-Device Wall, and complete real 4-device LAN hardware verification.

- **Existing Files to Modify:**
  - `frontend/src/components/workspace/MultiDeviceWallView.jsx` (3,077 lines): Extract modular child components (`SessionControlBar.jsx`, `CameraWallGrid.jsx`, `ObserverAccessCard.jsx`, `DeviceActivityFeed.jsx`, `GuidedDemoChecklist.jsx`) to reduce render re-evaluations per frame event.
  - `frontend/src/components/mobile/MobileCameraView.jsx` (1,012 lines): Support multipart binary JPEG upload (`Blob`) alongside fallback Base64 JSON, adaptive quality/resolution under battery or slow Wi-Fi, and clearer network/TURN diagnostics.
  - `frontend/src/services/webrtc.js`: Replace hardcoded `RTC_CONFIG` STUN list with dynamic server-provided ICE servers (supporting optional `FRAMESEAL_TURN_URL`, `FRAMESEAL_TURN_USER`, `FRAMESEAL_TURN_CREDENTIAL` for constrained networks).
  - `backend/app/routes/devices.py` & `backend/app/config.py`: Add binary multipart `/api/devices/{device_id}/frames/raw` (or multipart handling on `/frames`) with strict max frame size enforcement; expose dynamic ICE server config via `/api/devices/network-info`.
  - `backend/app/routes/signaling.py`: Harden cleanup of stale peer entries and expose per-channel ICE telemetry cleanly.
- **New Files Required:**
  - `frontend/src/components/workspace/multidevice/SessionControlBar.jsx`
  - `frontend/src/components/workspace/multidevice/CameraWallGrid.jsx`
  - `frontend/src/components/workspace/multidevice/ObserverAccessCard.jsx`
  - `frontend/src/components/workspace/multidevice/DeviceActivityFeed.jsx`
- **Backend Changes:** Optional multipart binary frame ingestion, configurable ICE/TURN env surface, max payload byte cap on frame ingestion.
- **Frontend Changes:** Modularized Multi-Device Wall subcomponents, dynamic `RTCPeerConnection` ICE config loading, binary frame Blob capture on mobile.
- **API Changes:** `GET /api/devices/network-info` adds optional `ice_servers` array; optional binary image endpoint `/api/devices/{id}/frames/raw`.
- **Tests Required:** Extend `tests/integration/test_phase2_mobile_qr_pairing.py` & `test_frameseal_2_multidevice_webrtc.py` for binary ingestion, max-size `413` enforcement, and ICE config delivery; execute documented manual 4-device Wi-Fi soak test.
- **Dependencies Required:** Optional runtime `coturn` only for off-LAN / campus AP-isolated deployments (STUN works unmodified on open LANs).
- **Potential Risks:** Binary frame hashing path MUST hash exact uploaded JPEG bytes verbatim without OpenCV decode/re-encode.

---

## Phase 4: Forensic Reporting & Evidence Export

**Goal:** Upgrade the minimal 108-line `ReportsView.jsx` into an evidentiary export suite supporting signed reports, self-verifiable ZIP bundles, PDF/HTML briefs, and CSV forensic timelines.

- **Existing Files to Modify:**
  - `backend/app/routes/forensics.py`: Sign `/api/reports/export` payload envelope (`report_sha256` + Ed25519 signature by `ProducerSigner`); add query filters (`session_id`, `source_id`, `format=json|csv|html`) and new ZIP evidence bundle endpoint.
  - `backend/app/security/signing.py`: Add `sign_report_manifest()` / `verify_report_manifest()` helpers using `ProducerSigner`.
  - `frontend/src/services/api.js`: Add `downloadEvidenceBundleUrl()`, CSV/PDF/HTML export downloaders, and manifest signature status check.
  - `frontend/src/components/workspace/ReportsView.jsx`: Replace single JSON button with format selector (`Signed JSON`, `Portable Evidence Bundle .ZIP`, `Printable Forensic Report HTML/PDF`, `Incidents & Chain CSV`), scope picker (Global vs Source vs Upload Session), and live report signature verification badge.
- **New Files Required:**
  - `backend/app/services/evidence_export.py` (streaming ZIP builder packaging `manifest.json`, `manifest.sig`, `producer_public.pem`, `chain.json`, `checkpoints.json`, `incidents.json`, raw `frames/*.jpg`, and standalone `verify_bundle.py`).
  - `backend/app/services/report_renderer.py` (HTML / PDF forensic summary generator with trust boundary disclosures and chain/incident tables).
- **Backend Changes:** Report signing, streaming ZIP evidence export, CSV & PDF/HTML renderers.
- **Frontend Changes:** Multi-format forensic export workflow UI inside `ReportsView.jsx` preserving observer read-only access.
- **API Changes:** Extend `GET /api/reports/export?format=json|csv|html|pdf&session_id=&source_id=`; add `GET /api/reports/bundle` (ZIP stream) and `POST /api/reports/verify-manifest`.
- **Tests Required:** New integration test verifying ZIP bundle extraction + standalone `offline_verifier.py` pass on intact export and failure when any exported JPEG or JSON record is altered by 1 byte.
- **Dependencies Required:** Add `reportlab` or `weasyprint` (pure-Python `reportlab` preferred on Windows to avoid GTK native DLL friction) for PDF generation; Python stdlib `zipfile`/`csv` handle ZIP & CSV with zero extra deps.
- **Potential Risks:** Large frame vaults could produce multi-hundred-MB ZIP files; must stream temporary/chunked ZIP generation cleanly without exhausting RAM.

---

## Phase 5: Backend Reliability & Security

**Goal:** Resolve HIGH/MEDIUM security and concurrency gaps identified in the audit: Strict Host media cookies, upload content inspection, rate limiting, SQLite FK/connection management, and persistent job state.

- **Existing Files to Modify:**
  - `backend/app/routes/auth.py` & `backend/app/security/auth.py`: Set an `HttpOnly`, `SameSite=Lax`, `Secure` (on HTTPS) Host session cookie (`fs_host_session`) alongside JSON `host_token` on `/api/auth/host/bootstrap` and resolve it in `resolve_http_principal` so `<img>`/`<video>` tags succeed when `FRAMESEAL_STRICT_HOST_AUTH=1` / host lock is enabled. Validate CSRF `Origin`/`Referer` on cookie-authenticated mutations.
  - `backend/app/database/db.py`: Enable `PRAGMA foreign_keys = ON` cleanly after migrating orphaned rows safely; add persisted `upload_jobs` table (eliminating RAM-only `_jobs` loss across restarts); add context-managed connection pooling / batched `last_seen_at` debouncing (avoid writing DB on every GET poll); optimize `delete` cleanup & indexes.
  - `backend/app/routes/upload.py` & `backend/app/services/video_upload.py`: Add magic-byte container header check before OpenCV open, enforce configurable disk quota + TTL cleanup on `data/uploads/`, persist job status into `upload_jobs` with LRU/TTL eviction.
  - `backend/app/main.py`: Add middleware for structured request-ID logging and in-memory sliding-window rate limiting on `/api/auth/observer/exchange`, `/api/devices/pairing-session/*/pair`, `/api/videos/upload`, and `/api/devices/*/frames`.
  - `backend/app/config.py`: Centralize configurable limits (`MAX_FRAME_BYTES`, `MAX_UPLOAD_QUOTA_MB`, `RATE_LIMIT_RPM`, `UPLOAD_RETENTION_HOURS`).
- **New Files Required:**
  - `backend/app/middleware/rate_limit.py` (lightweight token-bucket limiter without external Redis requirement, extensible later).
- **Backend Changes:** Host `HttpOnly` cookie + CSRF header check, DB FK activation + persistent jobs, upload quota/magic-byte check, rate limiting, debounced observer heartbeats.
- **Frontend Changes:** Ensure `api.js` avoids placing sensitive host tokens in unencrypted storage if cookie session suffices; expose host lock status cleanly.
- **API Changes:** Preserve all existing endpoints; cookie header addition is backward-compatible with bearer callers; rate-limited calls return standard `APIError` (`429 RATE_LIMITED`).
- **Tests Required:** Expand `tests/integration/test_phase9_security_rbac.py` to test Host `<img>`/`<video>` fetches under `FRAMESEAL_STRICT_HOST_AUTH=1`, rate-limit `429` triggers, magic-byte upload rejection, and DB persistence across simulated context reload.
- **Dependencies Required:** Optional `slowapi` (or keep zero-dependency pure-Python async middleware in `rate_limit.py`).
- **Potential Risks:** Enabling `PRAGMA foreign_keys = ON` on existing local SQLite databases with historic dangling rows requires a pre-migration cleanup step to avoid `IntegrityError`.

---

## Phase 6: Premium UI/UX Refinement

**Goal:** Polish operational configurability, remove unused scaffolding, verify WebGL/responsive behavior (`320px`–`1920px`), and ensure consistent Light/Dark/System contrast across every screen.

- **Existing Files to Modify:**
  - `frontend/src/components/workspace/SettingsView.jsx`: Wire existing backend controls (`setHostAuthLock`, operational health diagnostics, checkpoint interval display, active RBAC session management, LAN/HTTPS CA download card) into the UI instead of leaving `SettingsView` as a basic URL input form.
  - `frontend/src/components/workspace/HashChainExplorer.jsx` & `Interactive3DHashChain.jsx`: Add backend pagination/windowing controls (Next/Prev range chunking for chains >500 frames) and keyboard shortcut navigation.
  - `frontend/src/components/LandingPage.jsx` & `landing/ParticleCanvas.jsx`: Run FPS/memory profiling, tune mobile particle budget, verify smooth scroll restore when navigating between Landing <-> Workspace.
  - `frontend/src/styles/index.css`: Audit focus-visible outlines, `320px` horizontal overflow prevention, and Light-theme contrast tokens (`--fs-cyan`, `--fs-amber`).
- **Deleted / Archived Files:**
  - Remove dead `frontend/src/components/CyberDigitalGlobe.jsx` (467 lines, unused), placeholder `JULES_REPORT.md`, and untracked `tests/tmp_live/live_sample.avi` (after git confirmation).
- **New Files Required:** None strictly required; optional `frontend/src/components/ui/PaginationBar.jsx` shared between Explorer, Chain Explorer, and Incident Forensics.
- **Backend Changes:** Optional read-only `GET /api/system/config` or exposing `strict_host_auth` & `checkpoint_interval` cleanly in `/api/system/health`.
- **Frontend Changes:** Richer `SettingsView`, chain pagination UI, dead-code removal, accessible focus & contrast polish.
- **API Changes:** None breaking.
- **Tests Required:** Visual responsive QA sweep (`320px`, `390px`, `768px`, `1024px`, `1440px`, `1920px`) across Dark & Light themes plus reduced-motion verification.
- **Dependencies Required:** None.
- **Potential Risks:** Modifying landing particle budgets or `ScrollTrigger` pins must not regress desktop 60k particle frame pacing or loader failsafe behavior.

---

## Phase 7: Automated Testing & Integration

**Goal:** Eliminate the frontend automated test zero-coverage gap, automate Chrome headless E2E verification, and stress-test multi-stream concurrency.

- **Existing Files to Modify:**
  - `frontend/package.json`: Add `"test"` (`vitest`) and `"test:e2e"` (`playwright`) dev scripts.
  - `tests/integration/test_phase9_security_rbac.py`: Add media cookie strict-mode assertions and WebSocket flood/close tests.
  - `tests/conftest.py`: Add reusable temporary isolated media/key fixtures and concurrent async client helpers.
- **New Files Required:**
  - `frontend/vitest.config.js` & component unit tests:
    - `frontend/src/services/__tests__/api.test.js`
    - `frontend/src/components/workspace/__tests__/OverviewView.test.jsx` (truthful status matrix & no fake verified claims)
    - `frontend/src/components/workspace/__tests__/ReportsView.test.jsx` & `VideoAnalysisView.test.jsx`
  - `tests/e2e/playwright.config.js` + `tests/e2e/test_sakshya_workflows.spec.js` (automated headless Chromium QA covering Landing -> Workspace navigation, Dark/Light toggle, Host/Observer tab sync, Upload -> Replay -> Attack Lab -> Reset flow, and zero console errors check across viewports).
  - `tests/integration/test_load_and_concurrency.py` (dual simultaneous 2+ FPS phone ingestion + concurrent attack verification + DB WAL contention test).
- **Backend Changes:** None beyond testability hooks in `conftest.py`.
- **Frontend Changes:** Add React Testing Library / Vitest test setup.
- **API Changes:** None.
- **Tests Required:** All new Vitest + Playwright + pytest load suites passing alongside existing 43 pytest cases.
- **Dependencies Required:** Frontend devDependencies: `vitest`, `@testing-library/react`, `@testing-library/jest-dom`, `jsdom`, `@playwright/test`.
- **Potential Risks:** WebGL shaders in headless Chromium without GPU require `--use-gl=angle` / SwiftShader flags or verifying `Canvas` 2D fallback gracefully activates without page errors.

---

## Phase 8: Deployment, Migration & Documentation

**Goal:** Package SAKSHYA AI cleanly for reproducible local/server deployment, bring technical docs in sync with the implemented codebase, and enforce CI gates before every push.

- **Existing Files to Modify:**
  - `README.md`: Keep SAKSHYA setup up to date alongside container & CI quickstart.
  - `docs/API_CONTRACT.md` & `docs/DEVELOPMENT_GUIDE.md`: Rewrite/update from stale v1.0.0 3-laptop hackathon spec (`routes_*.py`, "no Ed25519") to document actual SAKSHYA modules, `FS1-LINK` + Ed25519 protocol, RBAC tokens/cookies, WebRTC signaling, and 55 routes accurately.
  - `docs/SECURITY.md` & `docs/FOUR_DEVICE_DEMO.md`: Document TURN relay setup, encrypted key passphrase option, and strict-host mode configuration.
  - `.gitignore`: Verify certificate, `.db`, and build exclusions stay clean.
- **New Files Required:**
  - `.env.example` (documenting all `SAKSHYA_*` / legacy `FRAMESEAL_*` / `VIDEOINTEGRITY_*` variables without secrets).
  - `backend/Dockerfile` & `frontend/Dockerfile` (multi-stage Nginx or Vite preview + TLS reverse proxy config).
  - `docker-compose.yml` (optional single-command stack + optional `coturn` profile for remote demos).
  - `.github/workflows/ci.yml` (automated `pytest`, `npm run build`, `vitest`, and linting on every PR/push).
  - `backend/app/database/migrations.py` (versioned schema `schema_version` migrations replacing ad-hoc `_ensure_column` loops).
- **Backend Changes:** Explicit schema migration runner cleanly upgrading existing SQLite DBs without data loss.
- **Frontend Changes:** Production container Nginx reverse-proxy config forwarding `/api`, `/health`, `/ws` with HTTPS upgrade headers.
- **API Changes:** Optional `/health` `version` & `schema_version` metadata fields.
- **Tests Required:** Docker build smoke test (`docker compose up` health check), migration upgrade test from current SQLite schema, CI dry-run verification.
- **Dependencies Required:** Docker / Docker Compose runtime; GitHub Actions runners for CI.
- **Potential Risks:** Camera `getUserMedia` on mobile devices strictly requires browser-trusted HTTPS; containerized deployments over LAN must still mount valid SAN certificates or terminate TLS via reverse proxy / mkcert CA.
