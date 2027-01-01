"""Independent Standalone Cryptographic Evidence Verifier & CLI for SAKSHYA AI.

Operates completely independently of the UI, database, or WebSocket state using
only exported public verification material (SPKI Ed25519 public keys), FS1-LINK
chain records, signed checkpoints, and raw encoded frame bytes.

Usage (CLI):
    python -m app.security.offline_verifier <evidence_bundle.json>
    python -m app.security.offline_verifier <evidence_bundle.json> --public-key pub.pem --json
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
import uuid
from pathlib import Path
from typing import Any, Callable, Optional

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.config import CHECKPOINT_INTERVAL, GENESIS_HASH, PRODUCT_NAME
from app.security.signing import public_key_fingerprint
from app.security.verification import (
    classify_frame_result_states,
    classify_verification_state,
    verify_chain,
)
from app.services.hashing import describe_frame_fingerprint_spec, utc_now_iso

EVIDENCE_FORMAT = "SAKSHYA-EVIDENCE-BUNDLE"
EVIDENCE_FORMAT_VERSION = "2.0.0"
SUPPORTED_FORMAT_VERSIONS = {"1.0.0", "2.0.0"}


def _sha256_canonical(obj: Any) -> str:
    encoded = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def build_evidence_package(
    *,
    chain_records: list[dict[str, Any]],
    checkpoints: list[dict[str, Any]],
    public_identity: dict[str, Any],
    frame_bytes_loader: Optional[Callable[[int], Optional[bytes]]] = None,
    include_frames: bool = True,
    investigation: Optional[dict[str, Any]] = None,
    incidents: Optional[list[dict[str, Any]]] = None,
    session_id: Optional[str] = None,
    parent_session_id: Optional[str] = None,
    expected_sessions_by_device: Optional[dict[str, str]] = None,
    checkpoint_interval: int = CHECKPOINT_INTERVAL,
    original_source: Optional[dict[str, Any]] = None,
    original_media: Optional[dict[str, Any]] = None,
    derived_artifacts: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    """Construct a portable, self-verifiable SAKSHYA evidence bundle with file-hash manifest (public keys ONLY)."""
    sanitized_identity = {
        k: v
        for k, v in (public_identity or {}).items()
        if "private" not in k.lower()
    }
    frames_b64: dict[str, str] = {}
    manifest_files: dict[str, str] = {}
    if include_frames and frame_bytes_loader is not None:
        for rec in chain_records:
            fid = int(rec["frame_id"])
            raw = frame_bytes_loader(fid)
            if raw is not None:
                frames_b64[str(fid)] = base64.b64encode(raw).decode("ascii")
                manifest_files[f"frames/{fid}.jpg"] = hashlib.sha256(raw).hexdigest()

    exported_at = utc_now_iso()
    verification_metadata = {
        "evidence_format": EVIDENCE_FORMAT,
        "format_version": EVIDENCE_FORMAT_VERSION,
        "investigation_id": investigation.get("investigation_id") if investigation else None,
        "session_id": session_id or (investigation.get("session_id") if investigation else None),
        "parent_session_id": parent_session_id,
        "checkpoint_interval": int(checkpoint_interval),
        "genesis_hash": GENESIS_HASH,
        "exported_at": exported_at,
    }
    manifest_files["chain_records.json"] = _sha256_canonical(chain_records)
    manifest_files["signed_checkpoints.json"] = _sha256_canonical(checkpoints)
    manifest_files["public_identity.json"] = _sha256_canonical(sanitized_identity)
    manifest_files["verification_metadata.json"] = _sha256_canonical(verification_metadata)

    sanitized_media: Optional[dict[str, Any]] = None
    if original_media and original_media.get("data_base64"):
        raw_media_bytes = base64.b64decode(original_media["data_base64"])
        media_name = str(original_media.get("filename") or "original_source.mp4")
        media_sha = hashlib.sha256(raw_media_bytes).hexdigest()
        manifest_files[f"original_media/{media_name}"] = media_sha
        sanitized_media = {
            "filename": media_name,
            "file_size_bytes": len(raw_media_bytes),
            "file_sha256": media_sha,
            "media_type": original_media.get("media_type") or "application/octet-stream",
            "data_base64": original_media["data_base64"],
        }

    manifest = {
        "manifest_version": EVIDENCE_FORMAT_VERSION,
        "package_id": f"pkg_{uuid.uuid4().hex[:12]}",
        "created_at": exported_at,
        "hash_algorithm": "SHA-256",
        "original_source": original_source
        or {
            "filename": investigation.get("filename") if investigation else None,
            "file_sha256": investigation.get("file_fingerprint") if investigation else None,
            "file_size_bytes": investigation.get("file_size_bytes") if investigation else None,
            "immutable": True,
        },
        "original_media_included": bool(sanitized_media),
        "derived_artifacts": derived_artifacts or [],
        "files": manifest_files,
        "manifest_digest": _sha256_canonical(manifest_files),
    }

    return {
        "format": EVIDENCE_FORMAT,
        "format_version": EVIDENCE_FORMAT_VERSION,
        "product": PRODUCT_NAME,
        "exported_at": exported_at,
        "investigation_id": verification_metadata["investigation_id"],
        "session_id": verification_metadata["session_id"],
        "parent_session_id": parent_session_id,
        "expected_sessions_by_device": expected_sessions_by_device or {},
        "checkpoint_interval": int(checkpoint_interval),
        "genesis_hash": GENESIS_HASH,
        "verification_metadata": verification_metadata,
        "manifest": manifest,
        "cryptographic_spec": describe_frame_fingerprint_spec(),
        "public_identity": sanitized_identity,
        "trusted_keys": sanitized_identity.get("trusted_keys", []),
        "record_count": len(chain_records),
        "checkpoint_count": len(checkpoints),
        "chain_records": chain_records,
        "signed_checkpoints": checkpoints,
        "frames_included": bool(include_frames),
        "frames_base64": frames_b64 if include_frames else {},
        "original_media_included": bool(sanitized_media),
        "original_media": sanitized_media,
        "incidents": incidents or [],
        "trust_boundaries": [
            "Cryptographic integrity proves frames were not altered after SAKSHYA sealing relative to the exported producer Ed25519 public key.",
            "A valid SHA-256 hash or Ed25519 signature never proves that an original physical scene was truthful prior to ingestion.",
            "Original source media is embedded ONLY when explicitly selected; derived artifacts never alter original vault records.",
            "Private signing keys are strictly excluded from evidence exports.",
        ],
    }


def _fail_incomplete(
    *,
    code: str,
    reason: str,
    result_state: str = "UNVERIFIABLE",
    format_valid: bool = False,
    public_key_valid: bool = False,
    checks: Optional[dict[str, bool]] = None,
    violations: Optional[list[dict[str, Any]]] = None,
) -> dict[str, Any]:
    return {
        "verified_at": utc_now_iso(),
        "is_valid": False,
        "status": "COMPROMISED" if result_state in ("MODIFIED", "MISSING") else "UNVERIFIABLE",
        "result_state": result_state,
        "error_code": code,
        "reason": reason,
        "checks": {
            "format_valid": format_valid,
            "completeness_valid": False,
            "manifest_valid": False,
            "public_key_valid": public_key_valid,
            "frame_fingerprints_valid": False,
            "chain_linkage_valid": False,
            "record_ordering_valid": False,
            "checkpoints_valid": False,
            **(checks or {}),
        },
        "total_records": 0,
        "valid_records": 0,
        "compromised_records": 0,
        "checkpoints_verified": 0,
        "violations": violations
        or [
            {
                "sequence_index": 0,
                "frame_id": 0,
                "violation_type": code,
                "message": reason,
                "expected": "COMPLETE_VALID_EVIDENCE_BUNDLE",
                "actual": code,
            }
        ],
        "checkpoint_results": [],
        "frame_states": {},
        "trust_note": (
            "Independent verification executes without trusting the original UI or database. "
            "Integrity proof applies strictly from sealing onward and does not establish physical scene truth."
        ),
    }


def verify_evidence_package(
    package: dict[str, Any],
    *,
    override_public_key_pem: Optional[str] = None,
    external_frames_dir: Optional[Path | str] = None,
) -> dict[str, Any]:
    """Independently verify an exported SAKSHYA evidence package without trusting UI or DB state."""
    if not isinstance(package, dict):
        return _fail_incomplete(
            code="INVALID_EVIDENCE_FORMAT",
            reason="Evidence package must be a JSON object.",
        )

    fmt = package.get("format")
    ver = str(package.get("format_version") or "")
    if fmt != EVIDENCE_FORMAT:
        return _fail_incomplete(
            code="INVALID_EVIDENCE_FORMAT",
            reason=f"Unsupported or missing evidence format '{fmt}' (expected '{EVIDENCE_FORMAT}').",
        )
    if ver not in SUPPORTED_FORMAT_VERSIONS:
        return _fail_incomplete(
            code="UNSUPPORTED_EVIDENCE_VERSION",
            reason=f"Unsupported format_version '{ver}' (supported: {', '.join(sorted(SUPPORTED_FORMAT_VERSIONS))}).",
        )

    pub_id = package.get("public_identity")
    if not isinstance(pub_id, dict) or not pub_id.get("public_key_pem"):
        if not override_public_key_pem:
            return _fail_incomplete(
                code="INCOMPLETE_EVIDENCE_PACKAGE",
                reason="Missing producer public_identity / public_key_pem material required for verification.",
                format_valid=True,
            )

    active_pem = override_public_key_pem or str(pub_id["public_key_pem"])
    try:
        loaded_pub = serialization.load_pem_public_key(active_pem.encode("utf-8"))
        if not isinstance(loaded_pub, Ed25519PublicKey):
            return _fail_incomplete(
                code="INVALID_PUBLIC_KEY",
                reason="Provided verification key is not an Ed25519 public key.",
                format_valid=True,
            )
    except Exception as exc:
        return _fail_incomplete(
            code="INVALID_PUBLIC_KEY",
            reason=f"Failed to parse Ed25519 public key PEM: {exc}",
            format_valid=True,
        )

    actual_fp = public_key_fingerprint(loaded_pub)
    if (
        not override_public_key_pem
        and isinstance(pub_id, dict)
        and pub_id.get("public_key_fingerprint")
        and pub_id.get("public_key_fingerprint") != actual_fp
    ):
        return _fail_incomplete(
            code="PUBLIC_KEY_FINGERPRINT_MISMATCH",
            reason=(
                "Exported public_key_fingerprint does not match public_key_pem "
                "(exported key material may have been tampered with)."
            ),
            result_state="MODIFIED",
            format_valid=True,
            public_key_valid=False,
        )

    records = package.get("chain_records")
    checkpoints = package.get("signed_checkpoints")
    frames_b64 = package.get("frames_base64")
    if not isinstance(records, list) or len(records) == 0:
        return _fail_incomplete(
            code="INCOMPLETE_EVIDENCE_PACKAGE",
            reason="Evidence package contains no chain_records to verify.",
            format_valid=True,
            public_key_valid=True,
        )
    if not isinstance(checkpoints, list):
        return _fail_incomplete(
            code="INCOMPLETE_EVIDENCE_PACKAGE",
            reason="Evidence package is missing signed_checkpoints list.",
            format_valid=True,
            public_key_valid=True,
        )

    expected_count = package.get("record_count")
    try:
        expected_count_int = int(expected_count) if expected_count is not None else None
    except (TypeError, ValueError):
        return _fail_incomplete(
            code="MALFORMED_EVIDENCE_PACKAGE",
            reason="Invalid record_count field in evidence package.",
            format_valid=True,
            public_key_valid=True,
        )
    if expected_count_int is not None and expected_count_int != len(records):
        return _fail_incomplete(
            code="INCOMPLETE_EVIDENCE_PACKAGE",
            reason=(
                f"Evidence record count mismatch: package declares {expected_count_int} record(s) "
                f"but contains {len(records)}."
            ),
            result_state="MISSING" if len(records) < expected_count_int else "MODIFIED",
            format_valid=True,
            public_key_valid=True,
        )

    if any(not isinstance(r, dict) or "frame_id" not in r for r in records):
        return _fail_incomplete(
            code="MALFORMED_EVIDENCE_PACKAGE",
            reason="One or more chain_records entries are malformed or missing frame_id.",
            format_valid=True,
            public_key_valid=True,
        )

    if any(not isinstance(c, dict) or "checkpoint_number" not in c for c in checkpoints):
        return _fail_incomplete(
            code="MALFORMED_EVIDENCE_PACKAGE",
            reason="One or more signed_checkpoints entries are malformed or missing checkpoint_number.",
            format_valid=True,
            public_key_valid=True,
        )

    if not isinstance(frames_b64, dict) and external_frames_dir is None:
        return _fail_incomplete(
            code="INCOMPLETE_EVIDENCE_PACKAGE",
            reason="Evidence package contains neither embedded frames_base64 bytes nor external frames directory.",
            format_valid=True,
            public_key_valid=True,
        )

    if package.get("frames_included") is False and external_frames_dir is None:
        return _fail_incomplete(
            code="INCOMPLETE_EVIDENCE_PACKAGE",
            reason="Evidence bundle was exported without raw frame bytes (frames_included=false); supply external frames to verify fingerprints.",
            format_valid=True,
            public_key_valid=True,
        )

    ext_dir = Path(external_frames_dir) if external_frames_dir else None

    def _load_exported_frame(frame_id: int) -> Optional[bytes]:
        if isinstance(frames_b64, dict) and str(frame_id) in frames_b64:
            try:
                return base64.b64decode(frames_b64[str(frame_id)], validate=True)
            except Exception:
                return None
        if ext_dir is not None:
            for pattern in (
                f"frame_{frame_id:06d}.jpg",
                f"frame_{frame_id}.jpg",
                f"{frame_id}.jpg",
                f"sakshya_original_frame_{frame_id:06d}.jpg",
            ):
                candidate = ext_dir / pattern
                if candidate.is_file():
                    return candidate.read_bytes()
        return None

    manifest_violations: list[dict[str, Any]] = []
    manifest_valid = True
    manifest = package.get("manifest")
    if manifest is not None:
        if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), dict):
            manifest_valid = False
            manifest_violations.append(
                {
                    "sequence_index": 0,
                    "frame_id": 0,
                    "violation_type": "MANIFEST_MALFORMED",
                    "message": "Evidence manifest is missing required files digest map.",
                    "expected": "VALID_MANIFEST_FILES_MAP",
                    "actual": str(type(manifest).__name__),
                }
            )
        else:
            mfiles = manifest["files"]
            expected_digest = manifest.get("manifest_digest")
            if expected_digest and expected_digest != _sha256_canonical(mfiles):
                manifest_valid = False
                manifest_violations.append(
                    {
                        "sequence_index": 0,
                        "frame_id": 0,
                        "violation_type": "MANIFEST_DIGEST_MISMATCH",
                        "message": "Top-level manifest_digest does not match manifest files table.",
                        "expected": str(expected_digest),
                        "actual": _sha256_canonical(mfiles),
                    }
                )

            checks_map = [
                ("chain_records.json", _sha256_canonical(records)),
                ("signed_checkpoints.json", _sha256_canonical(checkpoints)),
                ("public_identity.json", _sha256_canonical({k: v for k, v in (pub_id or {}).items() if "private" not in k.lower()})),
            ]
            if package.get("verification_metadata") is not None:
                checks_map.append(("verification_metadata.json", _sha256_canonical(package.get("verification_metadata"))))

            for fname, actual_h in checks_map:
                if fname in mfiles and mfiles[fname] != actual_h:
                    manifest_valid = False
                    manifest_violations.append(
                        {
                            "sequence_index": 0,
                            "frame_id": 0,
                            "violation_type": "MANIFEST_FILE_HASH_MISMATCH",
                            "message": f"Manifest hash mismatch for '{fname}'.",
                            "expected": str(mfiles[fname]),
                            "actual": actual_h,
                        }
                    )

            for mf_key, mf_hash in mfiles.items():
                if mf_key.startswith("frames/") and mf_key.endswith(".jpg"):
                    fid_part = mf_key[len("frames/") : -len(".jpg")]
                    try:
                        raw_f = _load_exported_frame(int(fid_part))
                    except ValueError:
                        raw_f = None
                    if raw_f is None or hashlib.sha256(raw_f).hexdigest() != mf_hash:
                        manifest_valid = False
                        manifest_violations.append(
                            {
                                "sequence_index": 0,
                                "frame_id": int(fid_part) if fid_part.isdigit() else 0,
                                "violation_type": "MANIFEST_FILE_HASH_MISMATCH",
                                "message": f"Manifest SHA-256 mismatch or missing bytes for '{mf_key}'.",
                                "expected": str(mf_hash),
                                "actual": hashlib.sha256(raw_f).hexdigest() if raw_f else "MISSING",
                            }
                        )
                elif mf_key.startswith("original_media/"):
                    orig_m = package.get("original_media")
                    if not isinstance(orig_m, dict) or not orig_m.get("data_base64"):
                        manifest_valid = False
                        manifest_violations.append(
                            {
                                "sequence_index": 0,
                                "frame_id": 0,
                                "violation_type": "MANIFEST_FILE_HASH_MISMATCH",
                                "message": f"Original media declared in manifest ('{mf_key}') is missing.",
                                "expected": str(mf_hash),
                                "actual": "MISSING",
                            }
                        )
                    else:
                        try:
                            orig_raw = base64.b64decode(orig_m["data_base64"], validate=True)
                            orig_actual = hashlib.sha256(orig_raw).hexdigest()
                        except Exception:
                            orig_actual = "CORRUPT_BASE64"
                        if orig_actual != mf_hash:
                            manifest_valid = False
                            manifest_violations.append(
                                {
                                    "sequence_index": 0,
                                    "frame_id": 0,
                                    "violation_type": "MANIFEST_FILE_HASH_MISMATCH",
                                    "message": f"Embedded original media SHA-256 failed manifest check for '{mf_key}'.",
                                    "expected": str(mf_hash),
                                    "actual": orig_actual,
                                }
                            )

    genesis = str(package.get("genesis_hash") or GENESIS_HASH)
    cp_interval = int(package.get("checkpoint_interval") or CHECKPOINT_INTERVAL)
    expected_sess = None if package.get("parent_session_id") else package.get("session_id")
    expected_by_dev = package.get("expected_sessions_by_device") or None
    trusted_keys = (
        None
        if override_public_key_pem
        else (package.get("trusted_keys") or (pub_id.get("trusted_keys") if isinstance(pub_id, dict) else None))
    )

    report = verify_chain(
        records,
        _load_exported_frame,
        genesis_hash=genesis,
        checkpoints=checkpoints,
        public_key_pem=active_pem,
        public_key_fingerprint=actual_fp,
        trusted_keys=trusted_keys,
        expected_session_id=expected_sess,
        expected_sessions_by_device=expected_by_dev,
        checkpoint_interval=cp_interval,
    )

    combined_violations = list(report.get("violations") or [])
    if manifest_violations:
        combined_violations.extend(manifest_violations)
        report["violations"] = combined_violations
        report["is_valid"] = False
        report["status"] = "COMPROMISED"

    state_info = classify_verification_state(
        verdict="INTEGRITY_VERIFIED" if report["is_valid"] else "TAMPERING_DETECTED",
        violations=report.get("violations"),
        has_trusted_reference=True,
        total_frames=report.get("total_records", 0),
    )
    frame_states = classify_frame_result_states(
        records,
        violations=report.get("violations"),
        checkpoints=report.get("checkpoint_results") or checkpoints,
        verified=True,
    )

    vtypes = {str(v.get("violation_type", "")).upper() for v in report.get("violations", [])}
    fingerprints_ok = not bool(vtypes & {"FRAME_HASH_MISMATCH", "MISSING_FRAME_BYTES", "DHASH_MISMATCH"})
    ordering_ok = not bool(vtypes & {"DELETED_RECORD", "REORDERED_RECORD", "INSERTED_FAKE_FRAME"})
    linkage_ok = not bool(
        vtypes & {"CHAIN_HASH_MISMATCH", "BROKEN_PREVIOUS_LINK", "INVALID_GENESIS_LINK", "REPLAY_ATTACK_DETECTED"}
    )
    checkpoints_ok = bool(report.get("signatures_valid", True)) and not bool(
        vtypes & {"CHECKPOINT_SIGNATURE_INVALID", "SMART_CHAIN_FORGERY"}
    )

    return {
        **report,
        "format": fmt,
        "format_version": ver,
        "result_state": state_info["verification_status"],
        "reason": state_info["reason"],
        "checks": {
            "format_valid": True,
            "completeness_valid": True,
            "manifest_valid": manifest_valid,
            "public_key_valid": True,
            "frame_fingerprints_valid": fingerprints_ok,
            "chain_linkage_valid": linkage_ok,
            "record_ordering_valid": ordering_ok,
            "checkpoints_valid": checkpoints_ok,
        },
        "frame_states": frame_states,
        "trust_note": (
            "Independent cryptographic verification completed without trusting the originating UI or DB. "
            "Valid hashes and Ed25519 signatures prove continuity from sealing onward and never prove physical scene truth."
        ),
    }


def _main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sakshya-verify",
        description="Independently verify a SAKSHYA exported JSON evidence bundle.",
    )
    parser.add_argument("bundle", type=Path, help="Path to exported SAKSHYA-EVIDENCE-BUNDLE JSON file")
    parser.add_argument("--public-key", type=Path, default=None, help="Optional override Ed25519 public key PEM file")
    parser.add_argument("--frames-dir", type=Path, default=None, help="Optional directory containing raw JPEG frames")
    parser.add_argument("--json", action="store_true", help="Output structured JSON verification report")
    args = parser.parse_args(argv)

    if not args.bundle.is_file():
        err = {"is_valid": False, "result_state": "PROCESSING ERROR", "reason": f"Bundle file not found: {args.bundle}"}
        print(json.dumps(err, indent=2) if args.json else f"ERROR: {err['reason']}")
        return 2

    try:
        pkg = json.loads(args.bundle.read_text(encoding="utf-8"))
    except Exception as exc:
        err = {"is_valid": False, "result_state": "INVALID_EVIDENCE_FORMAT", "reason": f"Failed to parse JSON: {exc}"}
        print(json.dumps(err, indent=2) if args.json else f"ERROR: {err['reason']}")
        return 2

    pub_pem: Optional[str] = None
    if args.public_key is not None:
        pub_pem = args.public_key.read_text(encoding="utf-8")

    result = verify_evidence_package(
        pkg,
        override_public_key_pem=pub_pem,
        external_frames_dir=args.frames_dir,
    )

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(f"SAKSHYA Independent Verifier [{result['result_state']}]")
        print(f"Valid: {result['is_valid']} | Records: {result['valid_records']}/{result['total_records']} | Checkpoints: {result['checkpoints_verified']}")
        print(f"Reason: {result['reason']}")
        if result["violations"]:
            print(f"Violations ({len(result['violations'])}):")
            for v in result["violations"][:10]:
                print(f"  - [{v['violation_type']}] Frame #{v['frame_id']}: {v['message']}")

    return 0 if result["is_valid"] else 2


if __name__ == "__main__":
    sys.exit(_main())
