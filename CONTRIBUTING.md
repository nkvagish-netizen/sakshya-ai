# Contributing to SAKSHYA AI (साक्ष्य)

Thank you for helping improve SAKSHYA's digital forensics, cryptographic integrity verification, and multi-device streaming capabilities.

---

## Development Principles

1. **Cryptographic & Evidence Truthfulness First**
   - Never alter or re-encode original `frame_blobs` before SHA-256 hashing.
   - Never label a valid hash or Ed25519 signature as proof that a physical scene was genuine before ingestion.
   - Never mark a device `LIVE` or `STREAMING` merely from WebSocket connectivity or QR pairing.
   - Never commit private keys (`.pem`), SQLite vault files (`.db`, `.sqlite3`), `.env` secrets, or test recordings.

2. **Preserve Contracts & Security Boundaries**
   - Preserve existing RBAC enforcement (`HOST`, `OBSERVER`, `CAMERA_SOURCE`, `ANONYMOUS`) server-side in `backend/app/security/auth.py`.
   - Maintain Light, Dark, and System theme parity (`--fs-*` tokens in `frontend/src/styles/index.css`) and WCAG AA contrast.

---

## Local Verification Checklist (Required Before PRs)

Run both backend and frontend verification suites locally before submitting changes:

```powershell
# 1. Backend unit, cryptography, security, and end-to-end integration tests
cd C:\VideoIntegrity\VideoIntegrity
.\backend\.venv\Scripts\python.exe -m pytest tests -v

# 2. Frontend linter, React SSR integration tests, and Vite production build
cd C:\VideoIntegrity\VideoIntegrity\frontend
npm run lint
npm run test
npm run build
```

When modifying API endpoints, environment variables, or security assumptions, update the corresponding documentation (`docs/API_REFERENCE.md`, `.env.example`, `docs/SECURITY.md`, or `docs/THREAT_MODEL.md`).
