"""Producer-side Ed25519 signing and Verifier-side public-key verification for SAKSHYA.

Security boundaries:
- Private Ed25519 key is generated once, persisted on disk under KEYS_DIR, and NEVER
  exposed through any REST endpoint, WebSocket message, exported bundle, or browser payload.
- Optional keystore passphrase protection via FRAMESEAL_KEYSTORE_PASSPHRASE.
- Verifier operations accept ONLY public keys (Ed25519PublicKey / SPKI PEM) and track
  key identifiers (16-char SHA-256 prefix) and integer key versions (key_version).
- Signature validity proves consistency relative to the trusted producer public key from
  the moment of signing onward — it does NOT prove pre-capture scene truthfulness.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import threading
from pathlib import Path
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from app.config import KEYS_DIR
from app.services.hashing import is_valid_sha256_hex, utc_now_iso

PRIVATE_KEY_FILENAME = "producer_ed25519.pem"
PUBLIC_KEY_FILENAME = "producer_ed25519.pub.pem"
KEYSTORE_META_FILENAME = "keystore_meta.json"
_SIGNATURE_HEX_RE = re.compile(r"^[0-9a-f]{128}$")


def serialize_checkpoint_payload(
    *,
    checkpoint_number: int,
    session_id: str,
    start_frame_id: int,
    end_frame_id: int,
    chain_head: str,
    created_at: str,
) -> bytes:
    """Deterministic UTF-8 byte message signed by Ed25519 for each checkpoint."""
    cp_num = int(checkpoint_number)
    s_fid = int(start_frame_id)
    e_fid = int(end_frame_id)
    if cp_num < 1:
        raise ValueError("checkpoint_number must be a positive integer.")
    if s_fid < 1 or e_fid < s_fid:
        raise ValueError("Invalid checkpoint frame range (start_frame_id..end_frame_id).")
    sess = str(session_id)
    ts = str(created_at)
    head = str(chain_head)
    if not sess or "|" in sess or "\n" in sess or "\r" in sess:
        raise ValueError("session_id must be a non-empty string without '|' or newlines.")
    if not ts or "|" in ts or "\n" in ts or "\r" in ts:
        raise ValueError("created_at must be a non-empty string without '|' or newlines.")
    if not is_valid_sha256_hex(head):
        raise ValueError("chain_head must be a 64-character lowercase hex SHA-256 digest.")

    return (
        f"FS1-CHECKPOINT|{cp_num}|{sess}|"
        f"{s_fid}|{e_fid}|{head}|{ts}"
    ).encode("utf-8")


def public_key_fingerprint(public_key: Ed25519PublicKey) -> str:
    """Return SHA-256 hex fingerprint of raw 32-byte Ed25519 public key."""
    raw_pub = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return hashlib.sha256(raw_pub).hexdigest()


def _select_key_pem_for_checkpoint(
    checkpoint: dict[str, Any],
    public_key_pem: Optional[str],
    trusted_keys: Optional[list[dict[str, Any]]] = None,
) -> tuple[Optional[str], Optional[str]]:
    """Resolve matching public key PEM across active and historical rotated key versions."""
    stored_fp = checkpoint.get("public_key_fingerprint")
    stored_kid = checkpoint.get("key_id")
    stored_ver = checkpoint.get("key_version")

    if trusted_keys:
        # Exact fingerprint match first, then key_id / key_version match
        for k in trusted_keys:
            if stored_fp and k.get("public_key_fingerprint") == stored_fp and k.get("public_key_pem"):
                return str(k["public_key_pem"]), None
        for k in trusted_keys:
            if stored_kid and k.get("key_id") == stored_kid and k.get("public_key_pem"):
                return str(k["public_key_pem"]), None
        for k in trusted_keys:
            if stored_ver is not None and k.get("key_version") == stored_ver and k.get("public_key_pem"):
                return str(k["public_key_pem"]), None

    if public_key_pem:
        return public_key_pem, None
    return None, "Trusted producer public key not provided to verifier."


def verify_checkpoint_signature_with_public_key(
    checkpoint: dict[str, Any],
    public_key_pem: Optional[str],
    *,
    trusted_keys: Optional[list[dict[str, Any]]] = None,
) -> tuple[bool, str]:
    """Verifier-side Ed25519 signature validation using ONLY trusted public key material."""
    resolved_pem, resolve_err = _select_key_pem_for_checkpoint(
        checkpoint,
        public_key_pem,
        trusted_keys=trusted_keys,
    )
    if not resolved_pem:
        return False, resolve_err or "Trusted producer public key not provided to verifier."

    try:
        pub = serialization.load_pem_public_key(resolved_pem.encode("utf-8"))
        if not isinstance(pub, Ed25519PublicKey):
            return False, "Loaded key is not an Ed25519 public key."
    except Exception as exc:
        return False, f"Invalid Ed25519 public key PEM: {exc}"

    sig_hex = checkpoint.get("signature_hex")
    if not isinstance(sig_hex, str) or not _SIGNATURE_HEX_RE.fullmatch(sig_hex.lower()):
        return False, "Checkpoint signature is missing or malformed (expected 128-char hex)."

    try:
        sig_bytes = bytes.fromhex(sig_hex)
    except ValueError:
        return False, "Checkpoint signature is not valid hexadecimal."

    expected_fp = public_key_fingerprint(pub)
    stored_fp = checkpoint.get("public_key_fingerprint")
    if stored_fp and stored_fp != expected_fp:
        return False, (
            f"Checkpoint public key fingerprint mismatch (expected {expected_fp[:16]}..., "
            f"got {str(stored_fp)[:16]}...)."
        )

    stored_kid = checkpoint.get("key_id")
    if stored_kid and stored_kid != expected_fp[:16]:
        return False, (
            f"Checkpoint key_id mismatch (expected {expected_fp[:16]}, got {stored_kid})."
        )

    try:
        payload = serialize_checkpoint_payload(
            checkpoint_number=int(checkpoint["checkpoint_number"]),
            session_id=str(checkpoint["session_id"]),
            start_frame_id=int(checkpoint["start_frame_id"]),
            end_frame_id=int(checkpoint["end_frame_id"]),
            chain_head=str(checkpoint["chain_head"]),
            created_at=str(checkpoint["created_at"]),
        )
    except Exception as exc:
        return False, f"Invalid checkpoint payload metadata: {exc}"

    try:
        pub.verify(sig_bytes, payload)
        return True, "Ed25519 signature verified against trusted producer public key."
    except InvalidSignature:
        return False, "Ed25519 signature verification FAILED (invalid signature or altered payload)."
    except Exception as exc:
        return False, f"Ed25519 verification error: {exc}"


class ProducerSigner:
    """Persistent Producer-side Ed25519 keypair manager with key_id and key_version tracking.

    Private key remains strictly inside this producer component and on disk.
    Only public key metadata is exported to the verifier and dashboard.
    """

    def __init__(
        self,
        keys_dir: Path | str = KEYS_DIR,
        *,
        passphrase: Optional[str] = None,
    ) -> None:
        self.keys_dir = Path(keys_dir)
        env_pass = os.getenv("FRAMESEAL_KEYSTORE_PASSPHRASE", "")
        self._passphrase: Optional[bytes] = (
            (passphrase if passphrase is not None else env_pass).encode("utf-8")
            if (passphrase or env_pass)
            else None
        )
        self._lock = threading.RLock()
        self._private_key: Ed25519PrivateKey
        self._public_key: Ed25519PublicKey
        self._public_key_pem: str
        self._public_key_hex: str
        self._fingerprint: str
        self._key_version: int = 1
        self._key_created_at: str = utc_now_iso()
        self._trusted_keys: list[dict[str, Any]] = []
        self._load_or_create_keypair()

    def _meta_path(self) -> Path:
        return self.keys_dir / KEYSTORE_META_FILENAME

    def _write_meta(self) -> None:
        meta = {
            "algorithm": "Ed25519",
            "active_key_version": self._key_version,
            "active_key_id": self._fingerprint[:16],
            "active_fingerprint": self._fingerprint,
            "updated_at": utc_now_iso(),
            "trusted_keys": self._trusted_keys,
        }
        self._meta_path().write_text(json.dumps(meta, indent=2), encoding="utf-8")

    def _encryption_alg(self) -> Any:
        if self._passphrase:
            return serialization.BestAvailableEncryption(self._passphrase)
        return serialization.NoEncryption()

    def _sync_public_registry(self, *, bump_reason: Optional[str] = None) -> None:
        self._public_key = self._private_key.public_key()
        pub_pem_bytes = self._public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        pub_path = self.keys_dir / PUBLIC_KEY_FILENAME
        if not pub_path.is_file() or pub_path.read_bytes() != pub_pem_bytes:
            pub_path.write_bytes(pub_pem_bytes)

        self._public_key_pem = pub_pem_bytes.decode("utf-8")
        self._public_key_hex = self._public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()
        self._fingerprint = public_key_fingerprint(self._public_key)

        meta_path = self._meta_path()
        if meta_path.is_file():
            try:
                loaded_meta = json.loads(meta_path.read_text(encoding="utf-8"))
                self._trusted_keys = list(loaded_meta.get("trusted_keys") or [])
                stored_ver = int(loaded_meta.get("active_key_version") or 1)
                if not bump_reason:
                    self._key_version = max(1, stored_ver)
            except Exception:
                self._trusted_keys = []

        existing = next(
            (k for k in self._trusted_keys if k.get("public_key_fingerprint") == self._fingerprint),
            None,
        )
        if existing is None:
            for item in self._trusted_keys:
                item["status"] = "retired_verify_only"
            self._trusted_keys.append(
                {
                    "key_version": self._key_version,
                    "key_id": self._fingerprint[:16],
                    "algorithm": "Ed25519",
                    "public_key_fingerprint": self._fingerprint,
                    "public_key_hex": self._public_key_hex,
                    "public_key_pem": self._public_key_pem,
                    "created_at": self._key_created_at,
                    "status": "active",
                    "note": bump_reason or "Initial producer signing key",
                }
            )
        else:
            existing["status"] = "active"
            self._key_version = int(existing.get("key_version") or self._key_version)
            self._key_created_at = str(existing.get("created_at") or self._key_created_at)

        self._write_meta()

    def _load_or_create_keypair(self) -> None:
        with self._lock:
            self.keys_dir.mkdir(parents=True, exist_ok=True)
            priv_path = self.keys_dir / PRIVATE_KEY_FILENAME

            if priv_path.is_file():
                priv_bytes = priv_path.read_bytes()
                try:
                    loaded = serialization.load_pem_private_key(priv_bytes, password=self._passphrase)
                except TypeError:
                    loaded = serialization.load_pem_private_key(priv_bytes, password=None)
                if not isinstance(loaded, Ed25519PrivateKey):
                    raise RuntimeError("Persisted producer key is not an Ed25519 private key.")
                self._private_key = loaded
            else:
                self._private_key = Ed25519PrivateKey.generate()
                priv_pem = self._private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=self._encryption_alg(),
                )
                priv_path.write_bytes(priv_pem)
                try:
                    os.chmod(priv_path, 0o600)
                except OSError:
                    pass

            self._sync_public_registry()

    def rotate_keypair(self, reason: str = "Scheduled key version rotation") -> dict[str, Any]:
        """Generate a new active Ed25519 signing key version while retaining prior public keys for historical verification."""
        with self._lock:
            self._private_key = Ed25519PrivateKey.generate()
            self._key_version += 1
            self._key_created_at = utc_now_iso()
            priv_path = self.keys_dir / PRIVATE_KEY_FILENAME
            priv_pem = self._private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=self._encryption_alg(),
            )
            priv_path.write_bytes(priv_pem)
            try:
                os.chmod(priv_path, 0o600)
            except OSError:
                pass
            self._sync_public_registry(bump_reason=reason)
            return self.get_public_identity()

    def get_public_identity(self) -> dict[str, Any]:
        """Return safe public-key identity metadata (NEVER includes private key)."""
        with self._lock:
            return {
                "algorithm": "Ed25519",
                "key_id": self._fingerprint[:16],
                "key_version": self._key_version,
                "public_key_fingerprint": self._fingerprint,
                "public_key_hex": self._public_key_hex,
                "public_key_pem": self._public_key_pem,
                "created_at": self._key_created_at,
                "key_storage": (
                    "Persistent encrypted producer keystore (private key isolated producer-side)"
                    if self._passphrase
                    else "Persistent local producer keystore (private key isolated producer-side)"
                ),
                "trusted_keys": [dict(k) for k in self._trusted_keys],
                "trust_note": (
                    "A valid Ed25519 signature establishes consistency only relative to "
                    "this trusted producer public key and never certifies physical scene truth."
                ),
            }

    def sign_checkpoint(
        self,
        *,
        checkpoint_number: int,
        session_id: str,
        start_frame_id: int,
        end_frame_id: int,
        chain_head: str,
    ) -> dict[str, Any]:
        """Sign a checkpoint chain head with the active producer Ed25519 private key version."""
        with self._lock:
            created_at = utc_now_iso()
            payload = serialize_checkpoint_payload(
                checkpoint_number=checkpoint_number,
                session_id=session_id,
                start_frame_id=start_frame_id,
                end_frame_id=end_frame_id,
                chain_head=chain_head,
                created_at=created_at,
            )
            signature_bytes = self._private_key.sign(payload)
            return {
                "checkpoint_number": int(checkpoint_number),
                "session_id": str(session_id),
                "start_frame_id": int(start_frame_id),
                "end_frame_id": int(end_frame_id),
                "chain_head": str(chain_head),
                "algorithm": "Ed25519",
                "key_id": self._fingerprint[:16],
                "key_version": self._key_version,
                "public_key_fingerprint": self._fingerprint,
                "signature_hex": signature_bytes.hex(),
                "created_at": created_at,
            }


__all__ = [
    "ProducerSigner",
    "public_key_fingerprint",
    "serialize_checkpoint_payload",
    "verify_checkpoint_signature_with_public_key",
]
