# SAKSHYA AI (साक्ष्य) — Deployment & Operations Guide

> Covers **Local Four-Device HTTPS Demo Setup**, **Docker Compose Production Deployment**, **Reverse Proxy & TLS Configuration**, **Persistent Storage & Online Backups**, and **Production Observability**.

---

## 1. Environment Configuration (`.env.example`)

Copy [`.env.example`](../.env.example) to `.env` before customizing runtime values. Never commit `.env`, `certs/`, or private keys to source control.

Key production security settings:
- **`FRAMESEAL_STRICT_HOST_AUTH=1`**: Always enable in shared LAN, reverse-proxy, or containerized environments so even loopback requests require `Authorization: Bearer fshost_*` (or configure `FRAMESEAL_HOST_SECRET`).
- **`VIDEOINTEGRITY_CORS_ORIGINS`**: Set explicitly to your production domain/port (e.g., `https://sakshya.example.com`). Avoid wildcard `*`.
- **`FRAMESEAL_KEYSTORE_PASSPHRASE`**: Recommended in production so `KEYS_DIR/producer_ed25519.pem` is stored encrypted via PKCS8 on disk.
- **`FRAMESEAL_RATE_LIMIT_ENABLED=1` & `FRAMESEAL_SECURITY_HEADERS=1`**: Enforces sliding-window API rate limits (`429` + `Retry-After`) and defensive HTTP headers (`X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: no-referrer`).

---

## 2. Deployment Option A — Local Windows PowerShell (Single-Host / 4-Device LAN Demo)

1. **Create & activate Python venv + install dependencies:**
   ```powershell
   cd C:\VideoIntegrity\VideoIntegrity\backend
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install --upgrade pip
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
2. **Install frontend dependencies:**
   ```powershell
   cd C:\VideoIntegrity\VideoIntegrity\frontend
   npm ci
   ```
3. **Generate & trust local HTTPS certificates (`getUserMedia()` on phones requires HTTPS):**
   ```powershell
   cd C:\VideoIntegrity\VideoIntegrity
   .\backend\.venv\Scripts\python.exe scripts\generate_https_certs.py --trust
   ```
4. **Launch cleanly (checks LAN IP & firewall rules first):**
   ```powershell
   .\scripts\check_demo_network.ps1
   .\scripts\start_demo.ps1 -TrustLocalCA
   ```
   Or manually bind backend strictly to `127.0.0.1:8000` behind Vite HTTPS proxy (`:5173`):
   ```powershell
   # Terminal 1
   cd C:\VideoIntegrity\VideoIntegrity\backend
   .\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 1
   # Terminal 2
   cd C:\VideoIntegrity\VideoIntegrity\frontend
   npm run dev
   ```

---

## 3. Deployment Option B — Docker Compose (Production SPA + FastAPI)

Container manifests provided:
- [`backend/Dockerfile`](../backend/Dockerfile) — Non-root (`uid 10001`), Python 3.11 slim, persistent `/app/data` volume, single-worker Uvicorn with `/health` Docker `HEALTHCHECK`.
- [`frontend/Dockerfile`](../frontend/Dockerfile) + [`frontend/nginx.conf`](../frontend/nginx.conf) — Multi-stage Vite build served via Nginx 1.27 Alpine; proxies `/api/`, `/health`, and `/ws/` (`Upgrade`/`Connection`) with `client_max_body_size 2048M` for 2 GiB chunked uploads.
- [`docker-compose.yml`](../docker-compose.yml) — Wires `sakshya_data` persistent volume and enforces healthcheck startup ordering.

### Start Production Stack
```powershell
cd C:\VideoIntegrity\VideoIntegrity
docker compose up -d --build
```
Verify container health & logs:
```powershell
docker compose ps
docker compose logs -f backend
```
- UI & Reverse Proxy: `http://localhost:8080`
- Backend Loopback Probe: `http://127.0.0.1:8000/health`
- Set `FRAMESEAL_STRICT_HOST_AUTH=1` and `FRAMESEAL_HOST_SECRET` in `.env` for Docker multi-user access (`backend` sees traffic arriving from the Docker bridge subnet rather than OS loopback).

### Production HTTPS Termination
Mobile browsers require `https://` to access `navigator.mediaDevices.getUserMedia()`. For production internet/LAN deployment behind Docker Compose, place **Caddy** or **Nginx TLS** in front of `sakshya-frontend:80`:
- Terminate TLS 1.2/1.3 using CA-issued certificates (Let's Encrypt or enterprise PKI).
- Forward `X-Forwarded-Proto: https`, `X-Real-IP`, `X-Forwarded-For`, and WebSocket `Upgrade` headers cleanly.
- Configure Turn/STUN credentials in network infrastructure if mobile cameras connect across symmetric carrier NATs (current `webrtc.js` uses host candidates + Google STUN only).

---

## 4. Database Persistence, Backups & Recovery

1. **Storage Directories:**
   - `VIDEOINTEGRITY_DB_PATH` (`backend/data/videointegrity.db` / `/app/data/videointegrity.db`): SQLite WAL database (`journal_mode=WAL`, `synchronous=NORMAL`).
   - `FRAMESEAL_KEYS_DIR` (`.../keys`): `producer_ed25519.pem`, `producer_ed25519.pub.pem`, `keystore_meta.json`. Back up `keys/` alongside your database! Never expose `producer_ed25519.pem`.
   - `FRAMESEAL_UPLOADS_DIR`, `FRAMESEAL_CROPS_DIR`, `FRAMESEAL_BACKUPS_DIR`.
2. **Online Verified Backups (`POST /api/system/backup`):**
   - Creates WAL-consistent snapshots using SQLite's online `sqlite3.Connection.backup()` API, runs `PRAGMA quick_check(1)`, and computes SHA-256 verification digests without interrupting live writes.
   - List stored backups anytime via `GET /api/system/backups` (`HOST` role required).
3. **Orphan Cleanup:** Incomplete multipart upload `.part` files left by crashes or network drops are swept automatically on backend startup by `VideoUploadManager.__init__`.

---

## 5. Logging & Health Monitoring

- **Health Check:** Poll `GET /health` for liveness (`status: "ok"`) and `GET /api/system/health` (`HOST` or `OBSERVER`) for full database `quick_check`, WebSocket client counts, WebRTC peer metrics, active camera counts, and redacted `observability` counters (`api_requests`, `api_errors_4xx`, `api_errors_5xx`, `rate_limit_blocks`, `video_processing_failures`, `stream_failures`, `verification_failures`, `database_errors`, `backup_operations`, real partition disk free bytes, and process RSS when available).
- **Secret Redaction:** `SecretRedactingFilter` strips PEM private keys, capability tokens (`fshost_*`, `fsobs_*`, `rec_*`, `obsinv_*`, `wst_*`, `pair_*`), Authorization Bearer headers, and base64 image blobs from all application logs before emission.
- **Single-Worker Note:** Run Uvicorn with `--workers 1` (`backend/Dockerfile` enforces this) because `WebSocketManager`, live `VideoUploadManager` job progress state, `SlidingWindowRateLimiter`, and `VideoCaptureManager` threads live in process memory.
