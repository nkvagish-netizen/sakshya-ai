# SAKSHYA (साक्ष्य) — Threat Model & Risk Register

> **Scope:** FastAPI backend, cryptographic evidence engine (`SHA-256`, `FS1-LINK`, `Ed25519`), video upload & OpenCV pipeline, SQLite vault & backups, WebRTC signaling, and WebSocket live synchronization.
>
> **Certification Notice:** SAKSHYA has undergone internal architecture review, backend security hardening, and automated security regression testing. It has **NOT** been independently audited or security-certified against formal compliance standards (such as FIPS, SOC 2, or ISO/IEC 27001).

---

## 1. Protected Assets

| Asset | Sensitivity | Storage / Transport | Integrity & Confidentiality Impact if Compromised |
| :--- | :--- | :--- | :--- |
| **Ed25519 Producer Private Key** | Critical | `KEYS_DIR/producer_ed25519.pem` (optional passphrase via `FRAMESEAL_KEYSTORE_PASSPHRASE`) | Forgery of signed checkpoints and loss of producer non-repudiation. |
| **Raw Evidence Bytes (`frame_blobs`) & Uploads** | High | SQLite `frame_blobs` table & `UPLOADS_DIR/<upload_id>.<ext>` | Altered visual evidence or breakdown of forensic reproducibility. |
| **FS1-LINK Chain & Signed Checkpoints** | High | SQLite `chain_records`, `source_chains`, `signed_checkpoints` | False integrity status or silent insertion, reordering, or deletion of frames. |
| **Authentication Credentials** | High | SHA-256 hashes in `auth_tokens`, `devices.reconnect_token_hash`, `ws_tickets`; HTTPS headers & `HttpOnly` cookies | Unauthorized mutation of evidence, session hijacking, or rogue camera injection. |
| **SQLite Vault & Offline Backups** | High | `VIDEOINTEGRITY_DB_PATH` (WAL mode) & `BACKUPS_DIR/*.sqlite3` | Loss of forensic custody records or incomplete recovery after disk/process failure. |
| **Derived Crops & Verification Reports** | Medium | `CROPS_DIR/crop_*.jpg` & `reports/export` zip/PDF | Misattribution between derived inspection artifacts and original evidence bytes. |
| **Runtime Diagnostics & Audit Trail** | Medium | `evidence_audit_events` SQLite table & in-memory `RuntimeTelemetry` | Accidental secret leakage via logs or blind spots during incident triage. |

---

## 2. Trust Boundaries

1. **Boundary A — Network Edge to Local Server:** Untrusted LAN traffic reaches HTTPS Vite dev proxy (`:5173`), which proxies `/api` and `/ws` over loopback to Uvicorn (`127.0.0.1:8000`). Uvicorn honors `X-Forwarded-For` / `X-Real-IP` only when the direct socket peer is loopback.
2. **Boundary B — Authorization & Role Separation:**
   - `HOST`: Full administrative, verification, upload, simulation, reset, and backup privileges. Loopback access allowed by default unless `FRAMESEAL_STRICT_HOST_AUTH=1`; remote access requires Bearer `fshost_*`.
   - `OBSERVER`: Strict read-only session access via `fsobs_*` Bearer/cookie exchanged from single-use `obsinv_*`.
   - `CAMERA_SOURCE`: Single-device/single-session write scope (`rec_*`) restricted to its assigned `device_id` and `channel_id`.
   - `ANONYMOUS`: Health metadata, pairing claim (`pair_*`), observer invite claim (`obsinv_*`), and dev CA certificate download only.
3. **Boundary C — Untrusted Media Ingestion to Filesystem:** Multipart uploads and base64 live camera frames pass filename sanitization, MIME screening, magic-byte validation, size caps, `.part` atomic temporary storage, and directory-containment resolution (`ensure_within_directory`) before touching persistent storage or OpenCV decoders.
4. **Boundary D — Production Evidence vs. Attack Simulation:** Production tables (`chain_records`, `frame_blobs`, `signed_checkpoints`) are structurally isolated from simulation tables (`sim_*`). Attack scenarios operate on simulated overlays without modifying original bytes or keys.
5. **Boundary E — Producer Signing vs. Verifier Trust:** Private keys remain strictly server-side (`ProducerSigner`). Both internal verification and exported offline evidence packages verify using only public keys (`public_key_pem`, `trusted_keys`).

---

## 3. Threat Actors

| Threat Actor | Capability | Primary Objectives |
| :--- | :--- | :--- |
| **Malicious Video Submitter** | Sends crafted uploads, malformed containers, huge payloads, spoofed MIME types, or traversal filenames. | Exhaust server disk/RAM, trigger OpenCV parser crashes, write arbitrary files outside `UPLOADS_DIR`. |
| **Unauthorized LAN Participant / Rogue Observer** | Holds network access to port `5173`, attempts direct `POST`/`DELETE` HTTP requests, forged WebSocket upgrades, or WebRTC `remote_command` relays. | Trigger tampering simulations, upload fake video, delete devices, disconnect cameras, or exfiltrate host filesystem state. |
| **Compromised Camera Source Client** | Possesses a valid single-device `rec_*` token after QR pairing. | Impersonate sibling devices, tamper with client sequence/hash claims, or upload executable/HTML payloads disguised as video frames. |
| **Post-Capture Evidence Tamperer** | Attempts to alter captured media, drop/insert/reorder frames, rewrite timestamps, or swap checkpoint keys after capture. | Evade tamper detection while passing verification checks. |
| **Log / Export Consumer** | Inspects application logs, validation error payloads, health diagnostics, or exported evidence bundles. | Recover Ed25519 private keys, bearer/reconnect tokens, or raw internal credentials. |

---

## 4. Attack Surfaces & Implemented Mitigations

| Attack Surface | Threat Scenario | Implemented Control (`backend/app/...`) |
| :--- | :--- | :--- |
| **`POST /api/videos/upload` & Range Streaming** | Path traversal filename (`../../evil.mp4`), MIME spoofing (`text/html`, `.exe`), 0-byte or multi-GB DoS, partial file disk leaks. | `sanitize_filename`, `validate_upload_mime_type` (`415`), first-chunk `validate_video_magic_bytes`, streaming 1 MiB chunk loop up to 2 GiB (`413`), atomic `.part` write + cleanup + startup orphan sweep (`VideoUploadManager.__init__`), `ensure_within_directory` containment on `/stream`. |
| **`POST /api/devices/{id}/frames` & JSON APIs** | Multi-megabyte JSON memory bombs, huge `image_base64` payloads, executable/SVG/HTML content in frame stream, sequence/hash forgery. | HTTP middleware `Content-Length > MAX_JSON_BODY_BYTES` rejection (`413`), Pydantic field bounds (`MAX_DEVICE_FRAME_B64_CHARS`), `validate_frame_payload_bytes` (`8 MiB` decoded limit & forbidden executable/markup header rejection), server-recomputed `SHA-256` & strict monotonic `source_seq` enforcement (`ClientHashMismatchError`, `SequenceConflictError`). |
| **`GET /crops/{id}/image` & `stream/start` (`file`)** | Traversal `file_path` escaping `CROPS_DIR` or accessing arbitrary local system files. | `ensure_within_directory` enforcement on crop creation & retrieval (`403` on escape); `..` segment, null-byte, and extension filtering in `VideoCaptureManager.start(source="file")`. |
| **REST & WebSocket Rate Abuse** | Brute-force guessing of pairing/invite tokens or endpoint request floods. | Per-(bucket, client IP) `SlidingWindowRateLimiter` covering `auth`, `upload`, `ingest`, `admin`, and `read` buckets returning `429` + `Retry-After`. |
| **Direct API & Signaling Bypass** | Observer laptop or anonymous user calling mutating REST endpoints, sender signaling, or device telemetry routes. | Server-side FastAPI dependencies (`require_host`, `require_observer_or_host`, `authorize_camera_or_host`), single-use short-lived `wst_*` WS tickets, signaling channel ownership checks, strict `CORS_ORIGINS` defaults, security response headers (`nosniff`, `SAMEORIGIN`, `no-referrer`). |
| **Private Key & Token Disclosure** | Private keys, `fshost_*`, `fsobs_*`, `rec_*`, `obsinv_*`, `wst_*`, or base64 blobs leaking in logs or HTTP 400/500 errors. | `SecretRedactingFilter` + `redact_text` across root/Uvicorn/application loggers and error handlers; `RequestValidationError` strips raw `input` blobs; `/api/system/health` omits host disk paths for `OBSERVER` role. |
| **SQLite Crash & Forensic Custody Loss** | Database corruption or lock failure during concurrent capture + backup. | SQLite WAL mode + `RLock` transaction serialization, `database_errors` telemetry tracking, atomic online `sqlite3.Connection.backup()` via `POST /api/system/backup` verified with `PRAGMA quick_check(1)` + SHA-256 digest. |

---

## 5. Security Assumptions

1. **Trusted Host Execution Environment:** The Host process runs on an operator-controlled machine where OS user permissions isolate `KEYS_DIR`, `VIDEOINTEGRITY_DB_PATH`, and `BACKUPS_DIR`.
2. **HTTPS Enforcement for LAN Media:** Mobile phones and remote observer browsers connect over HTTPS (`https://<LAN_IP>:5173`) so `getUserMedia()`, `HttpOnly` cookies, Bearer headers, and WebRTC signaling remain confidential on the local Wi-Fi segment.
3. **Production Deployment Flags:** In multi-user or automated environments, operators enable `FRAMESEAL_STRICT_HOST_AUTH=1`, configure explicit `VIDEOINTEGRITY_CORS_ORIGINS`, and optionally encrypt the signing key with `FRAMESEAL_KEYSTORE_PASSPHRASE`.

---

## 6. Residual Risks & Explicit Limitations

1. **Pre-Ingestion Analog Hole / Pre-Upload Tampering:** Valid `SHA-256` fingerprints, `FS1-LINK` chains, and `Ed25519` signatures establish integrity **from ingestion or baseline creation onward**. Cryptography does not prove that a physical scene filmed by a camera was unstaged or that an unreferenced video was authentic before upload.
2. **Software Key Storage (No HSM / TPM):** Without hardware-backed key storage, an attacker with OS-level read access to `KEYS_DIR` and any configured passphrase could extract the private signing key.
3. **No External RFC-3161 Timestamp Authority:** UTC timestamps are Host-asserted; a compromised Host clock or Host operator could backdate newly created records within their own key's signing authority.
4. **No TURN Relay & Self-Signed LAN CA:** Strict corporate/cellular NATs block direct P2P WebRTC without TURN, and development LAN certificates require explicit browser acceptance or local CA trust.
5. **Process-Local In-Memory Rate Limiter & Telemetry:** Rate-limit windows and `RuntimeTelemetry` counters reside in process memory; they reset when the FastAPI worker restarts and assume single-worker deployment (`uvicorn app.main:app`).
6. **Non-Certification Notice:** No external penetration test or formal cryptographic audit has been executed against this codebase.
