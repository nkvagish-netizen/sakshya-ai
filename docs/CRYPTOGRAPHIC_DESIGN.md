# SAKSHYA AI — Cryptographic Architecture & Evidence Specification

**Document Scope:** Phase 2 Cryptographic Evidence Engine  
**Applies To:** `backend/app/services/hashing.py`, `backend/app/security/signing.py`, `backend/app/security/verification.py`, `backend/app/security/offline_verifier.py`, and REST verification/export routes.

---

## 1. Design Goals & Epistemic Boundaries

SAKSHYA provides **post-capture tamper evidence** and **independently verifiable chain continuity** for captured video frames and uploaded forensic baselines using three layered cryptographic primitives:

1. **SHA-256 Frame Fingerprinting** over the exact encoded JPEG byte stream.
2. **FS1-LINK Deterministic Hash Chaining** binding frame content, perceptual similarity metadata (`dHash`), sequential order, timestamp, and prior chain state.
3. **Ed25519 Asymmetric Checkpoints** periodically anchoring the chain head every `CHECKPOINT_INTERVAL` frames (default: `15`, configurable via `FRAMESEAL_CHECKPOINT_INTERVAL`).

### Critical Epistemic Boundary (What SAKSHYA Does and Does NOT Prove)

- **What a valid verification proves:** The inspected frames, chain links, and checkpoints have not been altered, reordered, deleted, or forged **after** SAKSHYA sealed them with the corresponding producer Ed25519 private key.
- **What a valid verification NEVER proves:**
  - It does **not** certify that the physical scene in front of a camera was real, staged, or untruthful prior to digital ingestion.
  - It does **not** classify or detect AI-generated / deepfake video created *before* a baseline seal.
  - An untrusted first-time video upload without a pre-existing baseline establishes only structural continuity relative to that upload (`AUTHENTICITY UNVERIFIED`), never prior physical origin.

---

## 2. Cryptographic Primitives & Formats

### 2.1 Frame Fingerprinting (`backend/app/services/hashing.py`)

Each sealed frame stores two deterministic digests derived strictly from the raw encoded bytes (`raw_bytes`, never re-encoded before hashing):

1. **`frame_hash` (SHA-256):**
   - Function: `compute_frame_hash(frame_bytes)`
   - Input: Exact persisted encoded JPEG byte sequence (`frame_bytes`, non-empty).
   - Output: 64-character lowercase hexadecimal digest (`^[0-9a-f]{64}$`).
   - Validation helper: `is_valid_sha256_hex(...)`.

2. **`dhash` (Perceptual Difference Hash, 64-bit):**
   - Function: `compute_dhash(frame_bytes)`
   - Input: `cv2.imdecode(raw, cv2.IMREAD_GRAYSCALE)` -> resized to `(9, 8)` using `cv2.INTER_AREA` -> `resized[:, 1:] > resized[:, :-1]` flattened left-to-right, top-to-bottom into a 64-bit integer.
   - Fallback for non-image test payloads (`gray is None`): `SHA256(b"FS1-DHASH-FALLBACK|" + raw)[:16]`.
   - Output: 16-character lowercase hexadecimal string (`^[0-9a-f]{16}$`).
   - Purpose: Quantifies visual drift (`dhash_hamming_distance`, `0..64` bits) in diagnostic violation messages when frame bytes fail SHA-256 verification. `dhash` does not replace SHA-256 for cryptographic collision resistance.

The canonical specification dictionary is exposed programmatically via `describe_frame_fingerprint_spec()`.

---

### 2.2 FS1-LINK Canonical Serialization (`backend/app/services/hashing.py`)

#### Current Protocol (`CHAIN_PROTOCOL = "FS1-LINK"`)
Every record's `chain_hash` commits to its predecessor, content fingerprint, perceptual fingerprint, integer sequence number (`seq >= 1`), and UTC timestamp:

```text
FS1-LINK|{prev_chain_hash}|{frame_hash}|{dhash}|{seq}|{timestamp}
```

- Function: `serialize_fs1_link(prev_chain_hash, frame_hash, dhash, seq, timestamp) -> bytes`
- Encoding: UTF-8, pipe-delimited (`|`).
- Strict canonical input validation enforced prior to encoding:
  - `prev_chain_hash` and `frame_hash` must match `^[0-9a-f]{64}$`.
  - `dhash` must match `^[0-9a-f]{16}$`.
  - `seq` must be a positive integer (`int`, excluding `bool`, `>= 1`).
  - `timestamp` must be non-empty and must **not** contain `|`, `\n`, or `\r` (preventing delimiter smuggling/injection).
- Output digest: `compute_fs1_chain_hash(...)` = lowercase 64-char hex `SHA-256(payload)`.

#### Genesis Rule
- Constant: `GENESIS_HASH = "0" * 64` (defined in `backend/app/config.py`).
- Rule: The first record in a chain (`sequence_index == 0`, `frame_id == 1`) **must** set `previous_hash == GENESIS_HASH`. Any mismatch triggers `INVALID_GENESIS_LINK`.
- Frame ordering rule: Subsequent records must increment strictly (`frame_id == prev_frame_id + 1`) and link via `stored_previous_hash == prev_rec["chain_hash"]`.

#### Legacy Format Compatibility
Older fixtures without `dhash` fall back in `verify_chain` to `canonical_json(frame_id, timestamp, frame_hash, previous_hash)` using `json.dumps(..., sort_keys=True, separators=(",", ":"))` and `compute_chain_hash(...)` (preserving backward compatibility with legacy test vectors).

---

### 2.3 Ed25519 Signed Checkpoints (`backend/app/security/signing.py`)

Every `CHECKPOINT_INTERVAL` frames (`15` by default), `ProducerSigner.sign_checkpoint(...)` anchors the chain head (`end_frame_id`'s `chain_hash`) using an RFC 8032 **Ed25519** signature:

#### Canonical Signed Checkpoint Payload
```text
FS1-CHECKPOINT|{checkpoint_number}|{session_id}|{start_frame_id}|{end_frame_id}|{chain_head}|{created_at}
```

- Function: `serialize_checkpoint_payload(...) -> bytes`
- Encoding: UTF-8, pipe-delimited (`|`).
- Delimiter & format guards: `checkpoint_number >= 1`, `1 <= start_frame_id <= end_frame_id`, `chain_head` must be valid 64-char lowercase SHA-256 hex, and `session_id` / `created_at` must not contain `|`, `\n`, or `\r`.
- Signature output: 64-byte raw Ed25519 signature encoded as 128-character lowercase hex (`signature_hex`).

#### Key Identifiers, Versioning & Rotation
- `public_key_fingerprint`: 64-char SHA-256 hex digest of the raw 32-byte Ed25519 public key (`public_key_fingerprint(public_key)`).
- `key_id`: 16-character prefix of `public_key_fingerprint` (`fingerprint[:16]`).
- `key_version`: Monotonically increasing integer (`>= 1`) stored in `KEYS_DIR/keystore_meta.json`.
- **Key Rotation (`ProducerSigner.rotate_keypair(...)`):** Generates a fresh active Ed25519 private keypair, increments `key_version`, marks previous keys as `retired_verify_only` inside `trusted_keys`, and keeps public SPKI PEMs in `keystore_meta.json` so checkpoints signed under older key versions remain verifiable while retired keys are never reused for signing.
- **Keystore Encryption (Optional at-rest passphrase):** Setting `FRAMESEAL_KEYSTORE_PASSPHRASE` encrypts `KEYS_DIR/producer_ed25519.pem` with PKCS8 `BestAvailableEncryption` rather than plaintext PEM.
- **Private Key Isolation:** `ProducerSigner.get_public_identity()` exports ONLY `public_key_pem` (SPKI), `public_key_hex`, `public_key_fingerprint`, `key_id`, `key_version`, and `trusted_keys`. Private keys remain strictly server-side and are never returned by REST routes, WebSockets, or exported evidence bundles.

#### Verification & Smart Chain Forgery Detection
`verify_checkpoint_signature_with_public_key(checkpoint, public_key_pem, trusted_keys=...)` validates:
1. Public key resolution (by `public_key_fingerprint`, `key_id`, or `key_version` in `trusted_keys`, falling back to `public_key_pem`).
2. Fingerprint & `key_id` consistency against the resolved public key.
3. Exact Ed25519 signature over `FS1-CHECKPOINT|...`.
4. `verify_checkpoints(...)` additionally confirms the checkpoint's signed `chain_head` equals the actual verified `chain_hash` at `end_frame_id`. Even if an adversary alters a frame *and* recomputes the entire subsequent `FS1-LINK` chain, the new chain head will not match the signed checkpoint head — triggering `SMART_CHAIN_FORGERY`.

Verification runs invoked via `POST /api/checkpoints/verify` are persisted in SQLite (`checkpoint_verification_history`) and queryable via `GET /api/checkpoints/history`.

---

## 3. Independent Evidence Verification (`backend/app/security/offline_verifier.py`)

SAKSHYA supports UI-independent and DB-independent verification of exported forensic packages using format **`SAKSHYA-EVIDENCE-BUNDLE`** (`format_version: "2.0.0"`).

### 3.1 Bundle Structure (`build_evidence_package`)
Exported bundles contain:
- `format`: `"SAKSHYA-EVIDENCE-BUNDLE"`
- `format_version`: `"2.0.0"` (verifier supports `"1.0.0"` and `"2.0.0"`)
- `genesis_hash` & `checkpoint_interval`
- `cryptographic_spec` (output of `describe_frame_fingerprint_spec()`)
- `public_identity` & `trusted_keys` (strictly sanitized — keys with `"private"` in their name are excluded)
- `record_count`, `checkpoint_count`
- `chain_records` (sorted FS1-LINK records)
- `signed_checkpoints` (Ed25519 checkpoints)
- `frames_included`, `frames_base64` (map of `str(frame_id) -> Base64 raw JPEG bytes`, or external frame files via `--frames-dir`)
- `incidents` & `trust_boundaries`

### 3.2 API & Standalone CLI Workflow
- **Export API:** `GET /api/evidence/package` (`require_observer_or_host`) — scoped optionally by `investigation_id`, `session_id`, `source_id`, and `include_frames`.
- **Server-Side Bundle Verify API:** `POST /api/evidence/verify-package` (`require_host`) — accepts `{ "package": ..., "public_key_pem": "..." }`.
- **Standalone Python CLI (zero server/DB/UI trust required):**
  ```powershell
  python -m app.security.offline_verifier sakshya_evidence_bundle.json
  python -m app.security.offline_verifier sakshya_evidence_bundle.json --public-key producer_ed25519.pub.pem --json
  python -m app.security.offline_verifier metadata_only_bundle.json --frames-dir ./exported_frames
  ```
  Exit code `0` indicates full cryptographic pass (`is_valid == True`); exit code `2` indicates verification failure, tampering, invalid format, wrong public key, or incomplete package.

### 3.3 Independent Check Matrix
`verify_evidence_package(...)` returns explicit booleans under `checks`:
- `format_valid` — verifies `format == "SAKSHYA-EVIDENCE-BUNDLE"` and supported `format_version`.
- `completeness_valid` — verifies non-empty `chain_records`, present `signed_checkpoints`, `record_count == len(chain_records)`, and availability of raw frame bytes (`frames_base64` or `--frames-dir`).
- `public_key_valid` — parses SPKI Ed25519 public key and verifies exported `public_key_fingerprint` matches the key bytes (rejecting substituted/tampered fingerprints).
- `frame_fingerprints_valid` — detects `MISSING_FRAME_BYTES`, `FRAME_HASH_MISMATCH`.
- `chain_linkage_valid` — detects `CHAIN_HASH_MISMATCH`, `BROKEN_PREVIOUS_LINK`, `INVALID_GENESIS_LINK`, `REPLAY_ATTACK_DETECTED`.
- `record_ordering_valid` — detects `DELETED_RECORD`, `REORDERED_RECORD` (including duplicate `frame_id`), `INSERTED_FAKE_FRAME`.
- `checkpoints_valid` — detects `CHECKPOINT_SIGNATURE_INVALID`, `SMART_CHAIN_FORGERY`.

---

## 4. Threat Model & Detection Coverage

| Attack / Failure Vector | Affected Target | Primary Violation Code(s) |
| :--- | :--- | :--- |
| Modified frame pixels / byte alteration | Raw JPEG bytes | `FRAME_HASH_MISMATCH` (+ perceptual `dHash` bit drift) |
| Deleted frame from middle or start | Record sequence | `DELETED_RECORD`, `BROKEN_PREVIOUS_LINK` |
| Inserted unsealed or fake frame | Record sequence / source | `INSERTED_FAKE_FRAME`, `CHAIN_HASH_MISMATCH`, `REORDERED_RECORD`, `BROKEN_PREVIOUS_LINK` |
| Reordered / swapped frames | Record sequence | `REORDERED_RECORD`, `BROKEN_PREVIOUS_LINK` |
| Duplicated frame record | Duplicate `frame_id` / chain break | `REORDERED_RECORD`, `BROKEN_PREVIOUS_LINK` |
| Altered chain hash or `previous_hash` | Metadata record | `CHAIN_HASH_MISMATCH`, `BROKEN_PREVIOUS_LINK`, `INVALID_GENESIS_LINK` |
| Recomputed full chain (Smart Chain Forgery) | Chain + Checkpoint head | `SMART_CHAIN_FORGERY` (or `CHAIN_HASH_MISMATCH` if recomputed inaccurately) |
| Modified checkpoint metadata | `signed_checkpoints` | `CHECKPOINT_SIGNATURE_INVALID`, `SMART_CHAIN_FORGERY` |
| Forged or malformed Ed25519 signature | `signature_hex` | `CHECKPOINT_SIGNATURE_INVALID` |
| Verification with wrong public key | Public key mismatch / sig fail | `CHECKPOINT_SIGNATURE_INVALID` (or `PUBLIC_KEY_FINGERPRINT_MISMATCH` if keypair tampered in bundle) |
| Truncated or missing bundle components | Exported package | `INCOMPLETE_EVIDENCE_PACKAGE` / `INVALID_EVIDENCE_FORMAT` |
| Session replay from another recording | `session_id` mismatch | `REPLAY_ATTACK_DETECTED` |

---

## 5. Known Limitations & Trust Assumptions

1. **Software Keystore vs Hardware HSM:** Unless `FRAMESEAL_KEYSTORE_PASSPHRASE` is set and the producer host itself is trusted, the Ed25519 private key resides on the host filesystem (`KEYS_DIR/producer_ed25519.pem`). Anyone with root filesystem read access to a single host node and its passphrase could extract the key; production high-assurance deployments require TPM/HSM-backed signing.
2. **Pre-Ingestion Gap:** Compromising a video stream or injecting synthetic video *before* frame ingestion/sealing cannot be detected by hashing/signing alone.
3. **Checkpoint Cadence Window:** Up to `CHECKPOINT_INTERVAL - 1` trailing frames after the latest checkpoint are protected by `FS1-LINK` chain linkage relative to the prior checkpoint until the next checkpoint is minted (or until verification runs against trusted producer records).
4. **Multi-Source Checkpoint Scope:** Global signed checkpoints track the interleaved production chain head (`chain_records`) via sequential integer `frame_id`; per-source isolated chains (`source_chains` / `POST /api/sources/{source_id}/verify`) verify per-source `FS1-LINK` hashes and continuity independently even before 15 global frames exist.
5. **External Timestamp Authority:** Checkpoint timestamps (`created_at`) use host UTC clocks; external RFC-3161 TSA or public transparency-log anchoring is not yet integrated.
6. **Simulation Isolation Boundary:** Tamper Lab simulations copy production records/blobs into separate `sim_*` tables (`sim_chain_records`, `sim_frame_blobs`, `sim_signed_checkpoints`); resetting simulations never mutates original vault evidence.
