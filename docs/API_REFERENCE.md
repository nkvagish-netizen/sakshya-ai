# SAKSHYA AI (साक्ष्य) — REST & WebSocket API Reference

> **Base URLs:** `http://127.0.0.1:8000` (backend) · Same-origin `/api/*` & `/ws/*` (via Vite or Nginx proxy)  
> **Role Enforcement (`backend/app/security/auth.py`):** All endpoints enforce role scope server-side (`HOST`, `OBSERVER`, `CAMERA_SOURCE`, `ANONYMOUS`). Full legacy schema contracts remain preserved in [API Contract](API_CONTRACT.md).

---

## 1. Authentication, RBAC & System Operations (`routes/auth.py`)

| Method & Path | Minimum Role | Description |
| :--- | :--- | :--- |
| `GET /health`, `GET /api/health` | `ANONYMOUS` | Public liveness, chain protocol (`FS1-LINK`), Ed25519 fingerprint, and module status. |
| `GET /api/auth/status` | `ANONYMOUS` | Returns resolved principal (`role`, `session_id`, `auth_method`, `strict_host_auth`, `via_loopback`). |
| `POST /api/auth/host/bootstrap` | Loopback `HOST` | Issues a scoped `fshost_*` Bearer token for Laptop 1 Host UI. Blocked (`403`) from non-loopback hosts. |
| `POST /api/auth/host/lock` | `HOST` | Toggles `strict_host_auth` runtime requirement (`{ "locked": true \| false }`). |
| `POST /api/auth/session` | `HOST` | Starts a fresh demo session (`demo_*`) and revokes stale observer invites/sessions. |
| `POST /api/auth/session/shutdown` | `HOST` | Closes active live session, revokes observer credentials, and closes signaling channels. |
| `POST /api/auth/observer-session` | `HOST` | Mints a single-use `obsinv_*` invite URL/code for Laptop 2 Observer. |
| `POST /api/auth/observer/exchange` | `ANONYMOUS` / Not `CAMERA_SOURCE` | Claims single-use `obsinv_*` once -> returns `fsobs_*` token and sets `HttpOnly` `fs_observer_session` cookie. |
| `POST /api/auth/observer/logout` | Any | Revokes caller's active observer token and clears session cookie. |
| `GET /api/auth/observers` | `HOST` | Lists active, pending, and revoked observer records (no raw tokens exposed). |
| `POST /api/auth/observers/{observer_id}/revoke` | `HOST` | Immediately revokes a specific observer and drops its live WS/WebRTC connections. |
| `POST /api/auth/ws-ticket` | `OBSERVER` or `HOST` | Mints a single-use 45-second `wst_*` ticket for authenticated WebSocket upgrade. |
| `GET /api/auth/sessions` | `OBSERVER` or `HOST` | Lists live multi-device demonstration sessions and frame counts. |
| `GET /api/system/health` | `OBSERVER` or `HOST` | Real operational telemetry (`database` quick_check, `websocket`, `webrtc`, `capture`, `devices`, `observability`). Host disk paths omitted for Observer. |
| `POST /api/system/backup` | `HOST` | Runs atomic WAL-safe `sqlite3.Connection.backup()`, verifies `PRAGMA quick_check(1)`, returns backup SHA-256 metadata. |
| `GET /api/system/backups` | `HOST` | Lists local verified `.sqlite3` backups in `FRAMESEAL_BACKUPS_DIR`. |

---

## 2. Live Capture, Frame Vault & Cryptographic Verification

| Method & Path | Minimum Role | Description |
| :--- | :--- | :--- |
| `POST /api/stream/start` | `HOST` | Starts background capture (`source`: `webcam`, `synthetic`, or non-traversal `file`). |
| `POST /api/stream/stop` | `HOST` | Stops active capture thread cleanly and updates source state. |
| `GET /api/stream/status` | `OBSERVER` or `HOST` | Current stream state, active source, integrity state, frame count, and checkpoint count. |
| `GET /api/frames` | `OBSERVER` or `HOST` | Paginated vault frames (`limit`, `offset`, `include_image`, `order`, `device_id`, `session_id`, `source_id`). |
| `GET /api/chain` | `OBSERVER` or `HOST` | Paginated `FS1-LINK` chain records without binary blobs. |
| `POST /api/verify` | `HOST` | Executes cryptographic chain + Ed25519 checkpoint verification (global, per `source_id`, `device_id`, or frame range). |
| `GET /api/checkpoints/public-key` | `OBSERVER` or `HOST` | Returns SPKI Ed25519 `public_key_pem`, fingerprint, `key_id`, `key_version`, and retired `trusted_keys` (private key NEVER returned). |
| `GET /api/checkpoints` | `OBSERVER` or `HOST` | Lists signed checkpoints alongside live signature & chain-head validation flags. |
| `GET /api/checkpoints/history` | `OBSERVER` or `HOST` | Persisted checkpoint verification runs history. |
| `POST /api/checkpoints/verify` | `HOST` | Verifies all signed checkpoints against public keys and chain heads; logs incidents on violations. |

---

## 3. Video Ingestion, Investigations & Attack Simulation Lab

| Method & Path | Minimum Role | Description |
| :--- | :--- | :--- |
| `POST /api/videos/check-duplicate` | `HOST` | Checks SHA-256 / metadata for pre-existing uploaded video in the vault. |
| `POST /api/videos/upload` | `HOST` | Streaming multipart upload (`.mp4`, `.mov`, `.avi`, `.mkv`, `.webm`, up to `2 GiB`), MIME screen (`415`), magic-byte validation (`400`), atomic `.part` persistence, and filename sanitization. |
| `GET /api/videos` | `OBSERVER` or `HOST` | Lists uploaded forensic media entries. |
| `GET /api/videos/{upload_id}/stream` | `OBSERVER` or `HOST` | HTTP Range (`206`) video streaming confined strictly within `UPLOADS_DIR`. |
| `POST /api/videos/{upload_id}/analyze` | `HOST` | Launches asynchronous 8-stage OpenCV + crypto job (`create_baseline`, `verify_reference`, `inspect_unreferenced`). |
| `GET /api/videos/jobs/{job_id}` | `OBSERVER` or `HOST` | Returns real pipeline stage status (`COMPLETED`, `PROCESSING`, `ERROR`, `CANCELLED`). |
| `GET /api/videos/{upload_id}/progress` | `OBSERVER` or `HOST` | Latest analysis/extraction progress for `upload_id`. |
| `POST /api/videos/{upload_id}/cancel` | `HOST` | Signals cancellation for active extraction/analysis job. |
| `GET /api/references` | `OBSERVER` or `HOST` | Lists saved trusted reference baselines. |
| `GET /api/verifications/history` | `OBSERVER` or `HOST` | Lists completed video verification jobs. |
| `GET /api/investigations` | `OBSERVER` or `HOST` | Lists persisted unified forensic investigations. |
| `GET /api/investigations/{investigation_id}` | `OBSERVER` or `HOST` | Hydrates full investigation details, frame states, checkpoints, and incidents. |
| `POST /api/investigations/{investigation_id}/verify` | `HOST` | Runs cryptographic verification across investigation chain records and checkpoints. |
| `DELETE /api/investigations/{investigation_id}` | `HOST` | Deletes an investigation metadata record. |
| `POST /api/tamper/simulate` | `HOST` | Executes one of 7 isolated attack modes exclusively inside `sim_*` overlay tables. |
| `POST /api/tamper/reset` | `HOST` | Clears `sim_*` overlay (or optional vault reset) and re-verifies original production vault. |

---

## 4. Forensics, Reports & Independent Evidence Packages (`routes/forensics.py`)

| Method & Path | Minimum Role | Description |
| :--- | :--- | :--- |
| `GET /api/frames/{frame_id}/image` | `OBSERVER` or `HOST` | Raw JPEG frame bytes (`view=received` or `view=original`). |
| `GET /api/frames/{frame_id}/thumbnail` | `OBSERVER` or `HOST` | Cached JPEG thumbnail (`GET`). |
| `GET /api/frames/{frame_id}/compare` | `OBSERVER` or `HOST` | Side-by-side Original vs. Received SHA-256, `dHash` distance, and Base64 previews. |
| `POST /api/frames/{frame_id}/crop` | `HOST` | Non-destructive derived region crop stored strictly within `CROPS_DIR`. |
| `GET /api/crops/{crop_id}/image` | `OBSERVER` or `HOST` | Serves derived crop image verified with `ensure_within_directory`. |
| `GET /api/incidents` | `OBSERVER` or `HOST` | Lists detected forensic incidents (real verification, simulation, and sequence alerts). |
| `GET /api/reports/export` | `OBSERVER` or `HOST` | Generates structured forensic report JSON (records audit event by default). |
| `GET /api/reports/export/pdf` | `OBSERVER` or `HOST` | Generates & streams multi-page ISO PDF 1.4 forensic report (`X-Sakshya-Report-Sha256`). |
| `GET /api/reports/history` | `OBSERVER` or `HOST` | Persisted generated reports and custody audit events (`evidence_audit_events`). |
| `GET /api/evidence/package` | `OBSERVER` or `HOST` | Exports `SAKSHYA-EVIDENCE-BUNDLE` (`2.0.0`) with SHA-256 file manifest & public identity ONLY. |
| `POST /api/evidence/verify-package` | `HOST` | Verifies an exported `SAKSHYA-EVIDENCE-BUNDLE` independently of database state. |
| `GET /api/replay/sessions` | `OBSERVER` or `HOST` | Lists global, uploaded, and per-source replay sessions. |
| `GET /api/replay/index` | `OBSERVER` or `HOST` | Hydrates synchronized replay timeline frames, timestamps, checkpoints, and incidents. |

---

## 5. Multi-Device Pairing, Sources & WebSockets

| Method & Path | Minimum Role | Description |
| :--- | :--- | :--- |
| `GET /api/devices/network-info` | `ANONYMOUS` | Resolves LAN IPv4 / pairing origin & CA trust guidance. |
| `GET /api/devices/ca-cert` | `ANONYMOUS` | Downloads dev root CA certificate (`frameseal-dev-ca.crt`) when present. |
| `POST /api/devices/pairing-session` | `HOST` | Generates short-lived single-use QR pairing session (`pair_*`). |
| `GET /api/devices/pairing-session/{token}` | `ANONYMOUS` | Inspects pairing metadata for mobile camera screen. |
| `POST /api/devices/pairing-session/{token}/pair` | `ANONYMOUS` | Claims single-use QR token; mints device-scoped `rec_*` token (max 4 concurrent remote cameras). |
| `POST /api/devices/{device_id}/reconnect` | `CAMERA_SOURCE` | Reconnects paired device using scoped `reconnect_token`. |
| `POST /api/devices/{device_id}/state` | `CAMERA_SOURCE` / `HOST` | Updates camera permission, facing mode, WebRTC state, or error state. |
| `POST /api/devices/{device_id}/command` | `HOST` | Relays `start`, `stop`, or `switch_camera` over signaling to mobile device. |
| `POST /api/devices/{device_id}/heartbeat` | `CAMERA_SOURCE` / `HOST` | Updates mobile FPS, frame counter, and last heartbeat timestamp. |
| `POST /api/devices/{device_id}/frames` | `CAMERA_SOURCE` / `HOST` | Ingests encoded JPEG frame (`<= 8 MiB`), recomputes SHA-256 server-side, updates isolated `source_chains` + global vault. |
| `DELETE /api/devices/{device_id}` | `HOST` | Disconnects or purges device and closes active signaling channel. |
| `GET /api/sources` & `/sources/{id}/chain` | `OBSERVER` or `HOST` | Lists independent source chains and paginated per-source records. |
| `POST /api/sources/{source_id}/verify` | `HOST` | Verifies an individual source's isolated `FS1-LINK` chain. |
| `WS /ws/live?ticket=wst_*` | `HOST` or `OBSERVER` (plus local loopback fallback) | Streams real-time capture, verification, checkpoint, incident, and device events (secrets stripped). |
| `WS /ws/signaling/{channel_id}` | `CAMERA_SOURCE` (`sender`), `HOST`/`OBSERVER` (`receiver`) | WebRTC SDP/ICE relay; strictly blocks `OBSERVER` from sending camera commands or `role=sender`. |
