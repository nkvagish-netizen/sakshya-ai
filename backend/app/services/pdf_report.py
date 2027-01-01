"""SAKSHYA Forensic Evidence Report Builder & Pure-Python PDF 1.4 Generator.

Constructs complete, structured forensic evidence reports directly from persisted
database records, cryptographic verification verdicts, signed checkpoints, and custody
audit events — and renders downloadable ISO 32000-1 PDF 1.4 binaries natively using
standard library zlib Compression + Type1 WinAnsi Fonts without external bloat.
"""

from __future__ import annotations

import hashlib
import json
import uuid
import zlib
from typing import Any, Optional

from app.config import CHECKPOINT_INTERVAL, GENESIS_HASH, PRODUCT_NAME, PRODUCT_TAGLINE, TEAM_NAME
from app.security.offline_verifier import EVIDENCE_FORMAT, EVIDENCE_FORMAT_VERSION
from app.security.verification import classify_frame_result_states, classify_verification_state
from app.services import security_integration
from app.services.hashing import describe_frame_fingerprint_spec, utc_now_iso

# Summary Classification Constants (4 honest epistemic categories)
SUMMARY_CLASSIFICATIONS: dict[str, dict[str, Any]] = {
    "VERIFIED_AGAINST_REFERENCE": {
        "code": "VERIFIED_AGAINST_REFERENCE",
        "label": "Verified against recorded reference",
        "tone": "green",
        "establishes": (
            "All inspected frame bytes, FS1-LINK chain sequence links, and producer Ed25519 "
            "checkpoints match the sealed cryptographic reference recorded by SAKSHYA without "
            "post-sealing modification, omission, insertion, or reordering."
        ),
        "does_not_establish": (
            "This result does NOT prove that the physical scene depicted in front of the camera "
            "was genuine, unedited, or non-synthetic prior to ingestion/sealing in SAKSHYA."
        ),
    },
    "INTEGRITY_MISMATCH_DETECTED": {
        "code": "INTEGRITY_MISMATCH_DETECTED",
        "label": "Integrity mismatch detected",
        "tone": "red",
        "establishes": (
            "One or more cryptographic checks failed (frame byte digest, FS1-LINK previous/chain hash, "
            "frame ordering/presence, session identity, or Ed25519 checkpoint signature) relative to "
            "the recorded reference. See Affected Frame References and Violations below."
        ),
        "does_not_establish": (
            "Hash or signature mismatches localize the technical divergence after sealing, but do not "
            "by themselves establish actor intent or external root cause without corroborating host logs."
        ),
    },
    "INCOMPLETE_EVIDENCE": {
        "code": "INCOMPLETE_EVIDENCE",
        "label": "Incomplete evidence",
        "tone": "amber",
        "establishes": (
            "Partial metadata or truncated evidence records exist, but missing original bytes, missing "
            "records, or uncheckpointed state prevents full end-to-end cryptographic verification."
        ),
        "does_not_establish": (
            "An incomplete evidence record establishes neither integrity nor intentional alteration "
            "for the missing portions."
        ),
    },
    "VERIFICATION_UNAVAILABLE": {
        "code": "VERIFICATION_UNAVAILABLE",
        "label": "Verification unavailable",
        "tone": "amber",
        "establishes": (
            "Container metadata, frame fingerprints, and structural inspection were recorded without a "
            "matching pre-existing trusted reference baseline or trusted verification authority."
        ),
        "does_not_establish": (
            "Absence of a trusted reference means prior origin and pre-upload originality cannot be proven."
        ),
    },
}


def classify_report_summary(
    *,
    verification: Optional[dict[str, Any]],
    state_info: dict[str, str],
    investigation: Optional[dict[str, Any]] = None,
    record_count: int = 0,
) -> dict[str, Any]:
    """Map actual verification outcome and investigation mode to the 4 evidence summary classes."""
    ver_status = str(state_info.get("verification_status") or "").upper()
    inv_mode = str((investigation or {}).get("mode") or "").lower()
    inv_verdict = str((investigation or {}).get("verdict") or "").upper()
    violations = (verification or {}).get("violations") or []
    vtypes = {str(v.get("violation_type") or "").upper() for v in violations}

    if record_count == 0 or verification is None:
        return dict(SUMMARY_CLASSIFICATIONS["INCOMPLETE_EVIDENCE" if record_count == 0 else "VERIFICATION_UNAVAILABLE"])

    if verification.get("is_valid") is False:
        if "MISSING_FRAME_BYTES" in vtypes and len(vtypes) == 1:
            return dict(SUMMARY_CLASSIFICATIONS["INCOMPLETE_EVIDENCE"])
        return dict(SUMMARY_CLASSIFICATIONS["INTEGRITY_MISMATCH_DETECTED"])

    if ver_status == "MISSING":
        return dict(SUMMARY_CLASSIFICATIONS["INCOMPLETE_EVIDENCE"])

    if (
        inv_mode in ("inspect", "inspect_unreferenced")
        or inv_verdict in ("AUTHENTICITY_UNVERIFIED", "INSPECT_ONLY_NO_REFERENCE")
        or ver_status == "UNVERIFIABLE"
    ):
        return dict(SUMMARY_CLASSIFICATIONS["VERIFICATION_UNAVAILABLE"])

    return dict(SUMMARY_CLASSIFICATIONS["VERIFIED_AGAINST_REFERENCE"])


def _format_bytes(num_bytes: Optional[int]) -> str:
    val = int(num_bytes or 0)
    if val <= 0:
        return "0 B"
    if val < 1024:
        return f"{val} B"
    if val < 1024 * 1024:
        return f"{val / 1024:.2f} KB ({val:,} B)"
    return f"{val / (1024 * 1024):.2f} MB ({val:,} B)"


def build_structured_forensic_report(
    ctx: Any,
    *,
    investigation_id: Optional[str] = None,
    session_id: Optional[str] = None,
    source_id: Optional[str] = None,
    actor_label: str = "host",
) -> dict[str, Any]:
    """Assemble a complete, honest forensic report strictly from persisted SAKSHYA records."""
    report_id = f"rep_{uuid.uuid4().hex[:12]}"
    generated_at = utc_now_iso()

    inv = ctx.db.get_investigation(investigation_id) if investigation_id else None
    if not inv and session_id:
        inv = ctx.db.get_investigation_by_session(session_id)

    target_session = (
        session_id
        or (inv.get("session_id") if inv else None)
        or (inv.get("reference_id") if inv else None)
    )
    target_source = source_id or (inv.get("source_id") if inv else None)

    all_records = ctx.db.get_all_records()
    expected_by_dev = ctx.db.get_device_sessions_map()
    parent_devs: list[dict[str, Any]] = []
    if target_source:
        records = [r for r in all_records if r.get("source_id") == target_source]
    elif target_session:
        parent_devs = [
            d
            for d in ctx.db.list_devices(run_cleanup=False)
            if d.get("parent_session_id") == target_session and d.get("session_id")
        ]
        if parent_devs:
            sess_set = {str(d["session_id"]) for d in parent_devs}
            records = [
                r
                for r in all_records
                if r.get("session_id") in sess_set or r.get("session_id") == target_session
            ]
        else:
            records = [r for r in all_records if r.get("session_id") == target_session]
    else:
        records = all_records

    fids = {int(r["frame_id"]) for r in records}
    rec_sessions = {str(r.get("session_id")) for r in records if r.get("session_id")}

    all_checkpoints = ctx.db.get_checkpoints()
    if target_source or target_session:
        checkpoints = [
            cp
            for cp in all_checkpoints
            if (target_session and cp.get("session_id") == target_session)
            or (cp.get("session_id") in rec_sessions)
            or int(cp.get("end_frame_id", -1)) in fids
        ]
    else:
        checkpoints = all_checkpoints

    pub_id = ctx.signer.get_public_identity()
    sanitized_pub_id = {
        k: v for k, v in (pub_id or {}).items() if "private" not in k.lower()
    }

    verification = security_integration.run_verification(
        records,
        ctx.db.read_frame_bytes,
        genesis_hash=GENESIS_HASH,
        checkpoints=checkpoints,
        public_key_pem=sanitized_pub_id.get("public_key_pem"),
        public_key_fingerprint=sanitized_pub_id.get("public_key_fingerprint"),
        trusted_keys=sanitized_pub_id.get("trusted_keys"),
        expected_session_id=(
            None
            if parent_devs
            else (target_session or (ctx.db.get_active_session_id() if records else None))
        ),
        expected_sessions_by_device=expected_by_dev,
        stream_cut_detected=ctx.db.is_stream_cut_simulated(),
        checkpoint_interval=CHECKPOINT_INTERVAL,
    )

    state_info = classify_verification_state(
        verdict=(
            inv.get("verdict")
            if inv and inv.get("mode") in ("inspect", "inspect_unreferenced")
            else ("INTEGRITY_VERIFIED" if verification.get("is_valid") else "TAMPERING_DETECTED")
        ),
        violations=verification.get("violations"),
        has_trusted_reference=bool(records) and (inv.get("mode") not in ("inspect", "inspect_unreferenced") if inv else True),
        total_frames=len(records),
    )

    summary_class = classify_report_summary(
        verification=verification,
        state_info=state_info,
        investigation=inv,
        record_count=len(records),
    )

    cp_results = verification.get("checkpoint_results") or checkpoints
    frame_states = classify_frame_result_states(
        records,
        violations=verification.get("violations"),
        checkpoints=cp_results,
        verified=bool(records),
    )

    # Map checkpoint covering each frame
    cp_ranges = [
        (
            int(c.get("start_frame_id", 0)),
            int(c.get("end_frame_id", 0)),
            int(c.get("checkpoint_number", 0)),
        )
        for c in cp_results
    ]

    frame_evidence: list[dict[str, Any]] = []
    for rec in records:
        fid = int(rec["frame_id"])
        fs = frame_states.get(str(fid)) or {}
        cp_num = rec.get("checkpoint_id")
        if cp_num is None:
            for s_fid, e_fid, c_no in cp_ranges:
                if s_fid <= fid <= e_fid:
                    cp_num = c_no
                    break
        frame_evidence.append(
            {
                "frame_index": int(rec.get("sequence_index", 0)),
                "frame_id": fid,
                "timestamp": str(rec.get("timestamp") or ""),
                "frame_fingerprint": str(rec.get("frame_hash") or ""),
                "previous_hash": str(rec.get("previous_hash") or ""),
                "chain_hash": str(rec.get("chain_hash") or ""),
                "verification_status": fs.get("result_state", "UNVERIFIABLE"),
                "checkpoint_number": cp_num,
                "reason": fs.get("reason") or "",
                "source_id": rec.get("source_id") or "src_laptop_webcam",
                "session_id": rec.get("session_id") or target_session or "default",
            }
        )

    # Resolve original video metadata cleanly if linked to upload
    upload_meta: Optional[dict[str, Any]] = None
    if inv and inv.get("upload_id"):
        upload_meta = ctx.db.get_uploaded_video(str(inv["upload_id"]))
    elif target_session:
        for v in ctx.db.list_uploaded_videos():
            if v.get("session_id") == target_session:
                upload_meta = v
                break

    filename = (
        (inv.get("filename") if inv else None)
        or (upload_meta.get("filename") if upload_meta else None)
        or (f"Live Capture Session ({target_session})" if target_session else "SAKSHYA Sealed Vault Ledger")
    )
    file_size_bytes = int(
        (inv.get("file_size_bytes") if inv else None)
        or (upload_meta.get("file_size_bytes") if upload_meta else None)
        or sum(int(r.get("byte_size") or 0) for r in records)
    )
    original_sha256 = (
        (inv.get("file_fingerprint") if inv else None)
        or (upload_meta.get("file_sha256") if upload_meta else None)
    )
    inv_media = (inv.get("media_metadata") if inv else None) or {}
    media_metadata = {
        "duration_sec": inv_media.get("duration_sec") or (upload_meta.get("duration_sec") if upload_meta else None),
        "fps": inv_media.get("fps") or (upload_meta.get("fps") if upload_meta else ctx.capture.get_status_dict().get("fps")),
        "width": inv_media.get("width") or (upload_meta.get("width") if upload_meta else None),
        "height": inv_media.get("height") or (upload_meta.get("height") if upload_meta else None),
        "container_format": inv_media.get("container_format") or (
            records[0].get("encoding") if records else "image/jpeg"
        ),
        "source_type": "uploaded_video" if upload_meta else "live_stream_frames",
    }

    all_incidents = ctx.db.list_incidents(limit=300)
    scoped_incidents = (
        [
            i
            for i in all_incidents
            if i.get("session_id") == target_session
            or i.get("session_id") in rec_sessions
            or (target_source and i.get("source_id") == target_source)
            or (i.get("frame_id") in fids)
        ]
        if (target_session or target_source)
        else all_incidents
    )

    affected_frame_refs: list[dict[str, Any]] = []
    for v in verification.get("violations") or []:
        affected_frame_refs.append(
            {
                "frame_id": v.get("frame_id"),
                "sequence_index": v.get("sequence_index"),
                "violation_type": v.get("violation_type"),
                "message": v.get("message"),
                "expected": v.get("expected"),
                "actual": v.get("actual"),
            }
        )

    audit_events = ctx.db.list_evidence_audit_events(
        investigation_id=inv.get("investigation_id") if inv else investigation_id,
        session_id=target_session,
        limit=100,
    )

    derived_crops: list[dict[str, Any]] = []
    for fid in sorted(fids)[:100]:
        for crop in ctx.db.list_crops_for_frame(fid):
            derived_crops.append(
                {
                    "crop_id": crop.get("crop_id"),
                    "frame_id": crop.get("frame_id"),
                    "crop_hash": crop.get("crop_hash"),
                    "label": crop.get("label"),
                    "created_at": crop.get("created_at"),
                }
            )

    fingerprint_spec = describe_frame_fingerprint_spec()
    chain_head = records[-1]["chain_hash"] if records else GENESIS_HASH
    first_frame_hash = records[0]["chain_hash"] if records else None
    ed25519_status = (
        "VERIFIED"
        if cp_results and verification.get("signatures_valid")
        else ("INVALID" if cp_results else "NO_CHECKPOINTS_UNDER_INTERVAL")
    )

    limitations = [
        "Cryptographic verification proves integrity ONLY from the time frames were sealed into SAKSHYA onward using the trusted producer public key.",
        "A valid SHA-256 hash or Ed25519 signature NEVER proves that an original physical scene was un-staged or authentic prior to capture/ingestion.",
        "SAKSHYA does not claim automated AI deepfake detection on pre-sealing footage.",
        "Original source files and sealed frame vaults are never overwritten by exports, reports, cropped regions, or isolated tamper simulations.",
        "Software producer keystores rely on host OS isolation (or passphrase encryption via FRAMESEAL_KEYSTORE_PASSPHRASE) rather than hardware HSM/TPM unless externally configured.",
    ]

    report_payload: dict[str, Any] = {
        "product": PRODUCT_NAME,
        "tagline": PRODUCT_TAGLINE,
        "team": TEAM_NAME,
        "report_id": report_id,
        "evidence_format": EVIDENCE_FORMAT,
        "format_version": EVIDENCE_FORMAT_VERSION,
        "exported_at": generated_at,
        "generated_by": actor_label,
        "investigation_id": inv.get("investigation_id") if inv else investigation_id,
        "investigation": inv,
        "session_id": target_session,
        "source_id": target_source,
        "source_metadata": {
            "original_filename": filename,
            "file_size_bytes": file_size_bytes,
            "file_size_human": _format_bytes(file_size_bytes),
            "original_file_sha256": original_sha256,
            "media_metadata": media_metadata,
            "frame_count": len(records),
        },
        "evidence_summary": summary_class,
        "verification_status": state_info["verification_status"],
        "fingerprint_methodology": fingerprint_spec,
        "hash_chain_summary": {
            "protocol": fingerprint_spec["chain_protocol"],
            "genesis_hash": GENESIS_HASH,
            "total_records": verification.get("total_records", len(records)),
            "valid_records": verification.get("valid_records", 0),
            "compromised_records": verification.get("compromised_records", 0),
            "first_record_chain_hash": first_frame_hash,
            "latest_chain_head": chain_head,
            "chain_consistent": bool(verification.get("chain_consistent", True)),
            "first_compromised_frame_id": verification.get("first_compromised_frame_id"),
        },
        "checkpoint_summary": {
            "checkpoint_interval": CHECKPOINT_INTERVAL,
            "total_checkpoints": len(cp_results),
            "ed25519_signature_status": ed25519_status,
            "all_signatures_valid": bool(verification.get("signatures_valid", True)),
            "public_key_fingerprint": sanitized_pub_id.get("public_key_fingerprint"),
            "key_id": sanitized_pub_id.get("key_id"),
            "key_version": sanitized_pub_id.get("key_version", 1),
        },
        "stream_status": ctx.capture.get_status_dict(),
        "producer_public_identity": sanitized_pub_id,
        "key_id": sanitized_pub_id.get("key_id"),
        "key_version": sanitized_pub_id.get("key_version", 1),
        "trusted_keys": sanitized_pub_id.get("trusted_keys", []),
        "verification_report": verification,
        "signed_checkpoints": cp_results,
        "frame_evidence": frame_evidence,
        "affected_frame_references": affected_frame_refs,
        "incidents": scoped_incidents,
        "original_vs_derived": {
            "original_source": {
                "filename": filename,
                "file_sha256": original_sha256,
                "file_size_bytes": file_size_bytes,
                "vault_frame_count": len(records),
                "immutable": True,
            },
            "derived_artifacts": {
                "report_id": report_id,
                "generated_at": generated_at,
                "derived_crops_count": len(derived_crops),
                "derived_crops": derived_crops,
                "note": "Derived reports, thumbnails, and non-destructive crops never overwrite original evidence bytes.",
            },
        },
        "audit_trail": audit_events,
        "scope_and_limitations": limitations,
    }
    return report_payload


# ---------------------------------------------------------------------------
# Pure-Python ISO 32000-1 Multi-Page PDF 1.4 Renderer (Helvetica + Courier)
# ---------------------------------------------------------------------------

def _pdf_safe(text: Any) -> str:
    """Normalize text cleanly into WinAnsiEncoding & escape PDF literal string delimiters."""
    s = str(text if text is not None else "")
    replacements = {
        "\u2014": "--",
        "\u2013": "-",
        "\u2192": "->",
        "\u00b7": "-",
        "\u2022": "*",
        "\u2018": "'",
        "\u2019": "'",
        "\u201c": '"',
        "\u201d": '"',
        "\u2265": ">=",
        "\u2264": "<=",
    }
    for src, dst in replacements.items():
        s = s.replace(src, dst)
    # Strip characters outside printable WinAnsi/Latin-1 range
    encoded = s.encode("latin-1", errors="replace").decode("latin-1")
    out = []
    for ch in encoded:
        if ch == "\\":
            out.append("\\\\")
        elif ch == "(":
            out.append("\\(")
        elif ch == ")":
            out.append("\\)")
        elif ord(ch) < 32:
            out.append(" ")
        else:
            out.append(ch)
    return "".join(out)


def _wrap_text(text: str, max_chars: int) -> list[str]:
    clean = " ".join(str(text or "").split())
    if not clean:
        return [""]
    words = clean.split(" ")
    lines: list[str] = []
    cur = ""
    for w in words:
        if len(w) > max_chars:
            if cur:
                lines.append(cur)
                cur = ""
            for i in range(0, len(w), max_chars):
                lines.append(w[i : i + max_chars])
        elif not cur:
            cur = w
        elif len(cur) + 1 + len(w) <= max_chars:
            cur = f"{cur} {w}"
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


class _PdfBuilder:
    PAGE_W = 595.0
    PAGE_H = 842.0
    MARGIN_X = 40.0
    CONTENT_W = 515.0  # 595 - 80
    TOP_Y = 795.0
    BOTTOM_Y = 48.0

    def __init__(self, *, title: str, report_id: str, generated_at: str) -> None:
        self.title = title
        self.report_id = report_id
        self.generated_at = generated_at
        self.pages: list[list[str]] = []
        self.y = self.TOP_Y
        self._new_page(first=True)

    def _new_page(self, *, first: bool = False) -> None:
        cmds: list[str] = []
        if first:
            # Top dark obsidian banner + cyan stripe
            cmds.append("0.043 0.051 0.071 rg 0 770 595 72 re f")
            cmds.append("0.224 0.847 0.910 rg 0 767 595 3 re f")
            cmds.append("BT /F2 15 Tf 0.224 0.847 0.910 rg 40 812 Td (SAKSHYA // FORENSIC EVIDENCE REPORT) Tj ET")
            cmds.append(
                f"BT /F3 8.5 Tf 0.78 0.83 0.90 rg 40 794 Td ({_pdf_safe(PRODUCT_TAGLINE)}) Tj ET"
            )
            cmds.append(
                f"BT /F3 8 Tf 0.65 0.72 0.82 rg 40 779 Td (Report ID: {_pdf_safe(self.report_id)}  |  Generated: {_pdf_safe(self.generated_at)}) Tj ET"
            )
            self.y = 750.0
        else:
            cmds.append("0.945 0.957 0.976 rg 0 806 595 36 re f")
            cmds.append("0.224 0.847 0.910 rg 0 804 595 2 re f")
            cmds.append(
                f"BT /F2 9 Tf 0.06 0.09 0.16 rg 40 819 Td (SAKSHYA Forensic Evidence Report  |  {_pdf_safe(self.report_id)}) Tj ET"
            )
            self.y = 788.0
        self.pages.append(cmds)

    def ensure_space(self, needed: float) -> None:
        if self.y - needed < self.BOTTOM_Y:
            self._new_page(first=False)

    def add_section_title(self, title: str) -> None:
        self.ensure_space(28)
        self.y -= 6
        c = self.pages[-1]
        c.append("0.071 0.082 0.114 rg 40 %.1f 515 18 re f" % (self.y - 4))
        c.append("0.224 0.847 0.910 rg 40 %.1f 3 18 re f" % (self.y - 4))
        c.append(f"BT /F2 9.5 Tf 0.95 0.97 1.00 rg 50 {self.y + 1.5:.1f} Td ({_pdf_safe(title.upper())}) Tj ET")
        self.y -= 24

    def add_summary_box(self, label: str, tone: str, establishes: str, does_not_establish: str) -> None:
        est_lines = _wrap_text(f"Establishes: {establishes}", 88)
        not_lines = _wrap_text(f"Does NOT Establish: {does_not_establish}", 88)
        box_h = 34 + (len(est_lines) + len(not_lines)) * 11.5
        self.ensure_space(box_h + 10)
        c = self.pages[-1]
        top_y = self.y
        bot_y = top_y - box_h
        if tone == "green":
            bg = "0.92 0.98 0.95"
            border = "0.16 0.65 0.45"
        elif tone == "red":
            bg = "0.99 0.92 0.93"
            border = "0.82 0.18 0.28"
        else:
            bg = "0.99 0.96 0.89"
            border = "0.82 0.55 0.12"
        c.append(f"{bg} rg {border} RG 0.9 w 40 {bot_y:.1f} 515 {box_h:.1f} re B")
        c.append(f"BT /F2 11 Tf {border} rg 52 {top_y - 16:.1f} Td (EVIDENCE SUMMARY: {_pdf_safe(label.upper())}) Tj ET")
        cy = top_y - 32
        for line in est_lines:
            c.append(f"BT /F1 8.5 Tf 0.10 0.14 0.22 rg 52 {cy:.1f} Td ({_pdf_safe(line)}) Tj ET")
            cy -= 11.5
        for line in not_lines:
            c.append(f"BT /F1 8.5 Tf 0.25 0.28 0.36 rg 52 {cy:.1f} Td ({_pdf_safe(line)}) Tj ET")
            cy -= 11.5
        self.y = bot_y - 10

    def add_kv_pairs(self, rows: list[tuple[str, str]], *, mono_values: bool = False) -> None:
        font = "/F3" if mono_values else "/F1"
        char_limit = 56 if mono_values else 64
        for key, val in rows:
            val_lines = _wrap_text(str(val if val not in (None, "") else "--"), char_limit)
            row_h = max(14.0, len(val_lines) * 11.5 + 3.0)
            self.ensure_space(row_h)
            c = self.pages[-1]
            c.append("0.88 0.91 0.95 RG 0.4 w 40 %.1f m 555 %.1f l S" % (self.y - row_h + 2, self.y - row_h + 2))
            c.append(f"BT /F2 8.2 Tf 0.28 0.34 0.44 rg 44 {self.y - 9:.1f} Td ({_pdf_safe(key)}) Tj ET")
            vy = self.y - 9
            for vl in val_lines:
                c.append(f"BT {font} 8.0 Tf 0.08 0.11 0.18 rg 190 {vy:.1f} Td ({_pdf_safe(vl)}) Tj ET")
                vy -= 11.5
            self.y -= row_h

    def add_paragraph(self, text: str, *, bullet: bool = False, mono: bool = False) -> None:
        prefix = "* " if bullet else ""
        lines = _wrap_text(f"{prefix}{text}", 88 if mono else 96)
        self.ensure_space(len(lines) * 11.5 + 4)
        c = self.pages[-1]
        font = "/F3" if mono else "/F1"
        for idx, line in enumerate(lines):
            x = 46 if (not bullet or idx == 0) else 54
            c.append(f"BT {font} 8.2 Tf 0.12 0.16 0.24 rg {x} {self.y - 8:.1f} Td ({_pdf_safe(line)}) Tj ET")
            self.y -= 11.5
        self.y -= 2

    def add_table(
        self,
        headers: list[str],
        col_widths: list[float],
        rows: list[list[str]],
        *,
        mono_cols: Optional[set[int]] = None,
    ) -> None:
        mono_cols = mono_cols or set()

        def _draw_header() -> None:
            self.ensure_space(22)
            c = self.pages[-1]
            c.append(f"0.12 0.16 0.24 rg 40 {self.y - 16:.1f} 515 16 re f")
            x = 44.0
            for idx, h in enumerate(headers):
                c.append(f"BT /F2 7.5 Tf 1 1 1 rg {x:.1f} {self.y - 11:.1f} Td ({_pdf_safe(h)}) Tj ET")
                x += col_widths[idx]
            self.y -= 18

        _draw_header()
        if not rows:
            self.add_paragraph("No records available in this section.", bullet=False)
            return

        for r_idx, row in enumerate(rows):
            wrapped_cells: list[list[str]] = []
            max_lines = 1
            for c_idx, cell in enumerate(row):
                # Approx 1.9pt per char at 7pt font
                w_pt = col_widths[c_idx] - 6
                max_ch = max(8, int(w_pt / (4.3 if c_idx in mono_cols else 3.9)))
                lines = _wrap_text(str(cell if cell not in (None, "") else "--"), max_ch)
                wrapped_cells.append(lines)
                max_lines = max(max_lines, len(lines))
            row_h = max(14.0, max_lines * 9.5 + 4.0)
            if self.y - row_h < self.BOTTOM_Y:
                self._new_page(first=False)
                _draw_header()
            c = self.pages[-1]
            if r_idx % 2 == 1:
                c.append(f"0.965 0.975 0.99 rg 40 {self.y - row_h:.1f} 515 {row_h:.1f} re f")
            c.append(f"0.86 0.89 0.93 RG 0.3 w 40 {self.y - row_h:.1f} m 555 {self.y - row_h:.1f} l S")
            x = 44.0
            for c_idx, lines in enumerate(wrapped_cells):
                font = "/F3" if c_idx in mono_cols else "/F1"
                cy = self.y - 9.5
                for line in lines:
                    c.append(f"BT {font} 7.0 Tf 0.08 0.11 0.18 rg {x:.1f} {cy:.1f} Td ({_pdf_safe(line)}) Tj ET")
                    cy -= 9.5
                x += col_widths[c_idx]
            self.y -= row_h
        self.y -= 6

    def build_pdf_bytes(self) -> bytes:
        total_pages = len(self.pages)
        # Stamp page numbers onto every page cleanly before serialization
        for idx, cmds in enumerate(self.pages, start=1):
            cmds.append("0.85 0.88 0.92 RG 0.5 w 40 36 m 555 36 l S")
            cmds.append(
                f"BT /F3 7.5 Tf 0.42 0.48 0.58 rg 40 24 Td (SAKSHYA Cryptographic Video Integrity Platform  |  Original Evidence Preserved Non-Destructively) Tj ET"
            )
            cmds.append(
                f"BT /F3 7.5 Tf 0.42 0.48 0.58 rg 495 24 Td (Page {idx} of {total_pages}) Tj ET"
            )

        objects: list[bytes] = []

        def add_obj(body: bytes) -> int:
            objects.append(body)
            return len(objects)

        # Reserve 1 (Catalog) and 2 (Pages), fonts 3..6
        f1 = 3
        f2 = 4
        f3 = 5
        f4 = 6
        objects.extend([b"", b""])  # Placeholders 1 & 2
        add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
        add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
        add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
        add_obj(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>")

        page_obj_ids: list[int] = []
        for cmds in self.pages:
            raw_stream = "\n".join(cmds).encode("latin-1", errors="replace")
            compressed = zlib.compress(raw_stream, level=6)
            content_id = add_obj(
                f"<< /Length {len(compressed)} /Filter /FlateDecode >>\nstream\n".encode("ascii")
                + compressed
                + b"\nendstream"
            )
            page_id = add_obj(
                (
                    f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {int(self.PAGE_W)} {int(self.PAGE_H)}] "
                    f"/Resources << /Font << /F1 {f1} 0 R /F2 {f2} 0 R /F3 {f3} 0 R /F4 {f4} 0 R >> >> "
                    f"/Contents {content_id} 0 R >>"
                ).encode("ascii")
            )
            page_obj_ids.append(page_id)

        kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
        objects[0] = b"<< /Type /Catalog /Pages 2 0 R >>"
        objects[1] = f"<< /Type /Pages /Kids [ {kids_str} ] /Count {len(page_obj_ids)} >>".encode("ascii")

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets: list[int] = [0]
        for obj_num, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{obj_num} 0 obj\n".encode("ascii"))
            out.extend(body)
            out.extend(b"\nendobj\n")

        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            out.extend(f"{off:010d} 00000 n \n".encode("ascii"))
        out.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)


def generate_forensic_report_pdf(report: dict[str, Any]) -> bytes:
    """Render a complete structured forensic report dict into multi-page binary PDF 1.4 bytes."""
    src_meta = report.get("source_metadata") or {}
    media = src_meta.get("media_metadata") or {}
    ev_sum = report.get("evidence_summary") or {}
    hc = report.get("hash_chain_summary") or {}
    cp_sum = report.get("checkpoint_summary") or {}
    fp_spec = report.get("fingerprint_methodology") or {}

    pdf = _PdfBuilder(
        title="SAKSHYA Forensic Evidence Report",
        report_id=str(report.get("report_id") or "rep_unknown"),
        generated_at=str(report.get("exported_at") or utc_now_iso()),
    )

    pdf.add_summary_box(
        label=str(ev_sum.get("label") or report.get("verification_status") or "Verification unavailable"),
        tone=str(ev_sum.get("tone") or "amber"),
        establishes=str(ev_sum.get("establishes") or ""),
        does_not_establish=str(ev_sum.get("does_not_establish") or ""),
    )

    pdf.add_section_title("1. Investigation & Source Media Metadata")
    res_str = (
        f"{media['width']}x{media['height']}"
        if media.get("width") and media.get("height")
        else "--"
    )
    pdf.add_kv_pairs(
        [
            ("Investigation ID", str(report.get("investigation_id") or "Vault Scope (Global / Session)")),
            ("Session / Source ID", f"{report.get('session_id') or '--'} / {report.get('source_id') or 'All Sources'}"),
            ("Original Filename", str(src_meta.get("original_filename") or "--")),
            ("File Size", str(src_meta.get("file_size_human") or "--")),
            ("Original File SHA-256", str(src_meta.get("original_file_sha256") or "N/A (Live capture or vault scope)")),
            ("Media Metadata", f"FPS: {media.get('fps') or '--'} | Duration: {media.get('duration_sec') or '--'}s | Res: {res_str} | Format: {media.get('container_format') or '--'}"),
            ("Frame Count", f"{src_meta.get('frame_count', 0)} sealed frames"),
        ],
        mono_values=True,
    )

    pdf.add_section_title("2. Frame Fingerprint Methodology & Hash-Chain Summary")
    fh_spec = fp_spec.get("frame_hash") or {}
    dh_spec = fp_spec.get("dhash") or {}
    pdf.add_kv_pairs(
        [
            ("Frame Hash Algorithm", f"{fh_spec.get('algorithm', 'SHA-256')} - {fh_spec.get('input', 'Exact encoded JPEG bytes')}"),
            ("Perceptual dHash", f"{dh_spec.get('algorithm', '64-bit dHash')} - {dh_spec.get('input', '9x8 grayscale')}"),
            ("Chain Protocol", f"{hc.get('protocol', 'FS1-LINK')} | {fp_spec.get('chain_serialization', 'FS1-LINK|prev|frame|dhash|seq|ts')}"),
            ("Genesis Anchor", str(hc.get("genesis_hash") or GENESIS_HASH)),
            ("Records Verified", f"{hc.get('valid_records', 0)} valid / {hc.get('total_records', 0)} total ({hc.get('compromised_records', 0)} compromised)"),
            ("Chain Consistency", "CONSISTENT" if hc.get("chain_consistent") else f"BROKEN (First affected frame: #{hc.get('first_compromised_frame_id')})"),
            ("Latest Chain Head", str(hc.get("latest_chain_head") or "--")),
        ],
        mono_values=True,
    )

    pdf.add_section_title("3. Ed25519 Signed Checkpoints & Key Authority")
    pdf.add_kv_pairs(
        [
            ("Ed25519 Verification", f"{cp_sum.get('ed25519_signature_status', 'UNAVAILABLE')} ({cp_sum.get('total_checkpoints', 0)} checkpoint(s), interval={cp_sum.get('checkpoint_interval', 15)})"),
            ("Key Identifier / Version", f"{cp_sum.get('key_id') or '--'} (v{cp_sum.get('key_version', 1)})"),
            ("Public Key SHA-256", str(cp_sum.get("public_key_fingerprint") or "--")),
            ("Private Key Custody", "Isolated strictly server-side (excluded from all exports and PDFs)"),
        ],
        mono_values=True,
    )
    cp_rows = [
        [
            f"CP #{c.get('checkpoint_number')}",
            f"#{c.get('start_frame_id')}-#{c.get('end_frame_id')}",
            str(c.get("chain_head") or "")[:22] + "...",
            "VALID" if c.get("signature_valid", True) and c.get("chain_consistent", True) else "FAILED",
            str(c.get("created_at") or "").replace("T", " ").replace("Z", ""),
        ]
        for c in (report.get("signed_checkpoints") or [])
    ]
    pdf.add_table(
        ["CP #", "Frame Range", "Anchored Chain Head", "Sig Status", "Created (UTC)"],
        [52, 82, 165, 68, 148],
        cp_rows,
        mono_cols={0, 1, 2, 4},
    )

    affected = report.get("affected_frame_references") or []
    pdf.add_section_title(f"4. Affected Frame References & Violations ({len(affected)})")
    if affected:
        aff_rows = [
            [
                f"#{a.get('frame_id')}",
                str(a.get("violation_type") or ""),
                str(a.get("message") or ""),
                f"Exp: {str(a.get('expected') or '--')[:18]} / Act: {str(a.get('actual') or '--')[:18]}",
            ]
            for a in affected[:100]
        ]
        pdf.add_table(
            ["Frame", "Violation Type", "Forensic Detail", "Digest Delta"],
            [52, 128, 195, 140],
            aff_rows,
            mono_cols={0, 1, 3},
        )
    else:
        pdf.add_paragraph("No affected frames, sequence gaps, or cryptographic violations detected in this inspection.")

    frame_ev = report.get("frame_evidence") or []
    pdf.add_section_title(f"5. Per-Frame Cryptographic Evidence Ledger ({len(frame_ev)} Frames)")
    ev_rows = [
        [
            str(fe.get("frame_id")),
            str(fe.get("timestamp") or "").replace("T", " ").replace("Z", ""),
            str(fe.get("frame_fingerprint") or "")[:24] + "...",
            str(fe.get("verification_status") or "UNVERIFIABLE"),
            f"CP#{fe['checkpoint_number']}" if fe.get("checkpoint_number") else "--",
            str(fe.get("reason") or "Verified")[:60],
        ]
        for fe in frame_ev[:400]
    ]
    pdf.add_table(
        ["Idx", "UTC Timestamp", "SHA-256 Fingerprint", "Status", "CP", "Reason / Notes"],
        [36, 110, 130, 68, 42, 129],
        ev_rows,
        mono_cols={0, 1, 2, 4},
    )

    audit = report.get("audit_trail") or []
    pdf.add_section_title(f"6. Chain of Custody & Original vs Derived Artifacts ({len(audit)} Events)")
    orig_vs = report.get("original_vs_derived") or {}
    orig = orig_vs.get("original_source") or {}
    deriv = orig_vs.get("derived_artifacts") or {}
    pdf.add_paragraph(
        f"Original Source: {orig.get('filename', '--')} | Immutable Vault Frames: {orig.get('vault_frame_count', 0)} | File SHA-256: {orig.get('file_sha256') or 'N/A'}",
        mono=True,
    )
    pdf.add_paragraph(
        f"Derived Artifacts: {deriv.get('note', 'Exports and crops never modify original evidence.')} (Crops count: {deriv.get('derived_crops_count', 0)})",
    )
    if audit:
        aud_rows = [
            [
                str(ev.get("event_type") or ""),
                str(ev.get("actor") or ""),
                str(ev.get("created_at") or "").replace("T", " ").replace("Z", ""),
                str(ev.get("summary") or ""),
            ]
            for ev in audit[:40]
        ]
        pdf.add_table(
            ["Event Type", "Actor", "UTC Time", "Summary"],
            [115, 65, 115, 220],
            aud_rows,
            mono_cols={0, 2},
        )

    pdf.add_section_title("7. Verification Scope & Cryptographic Limitations")
    for lim in (report.get("scope_and_limitations") or []):
        pdf.add_paragraph(str(lim), bullet=True)

    return pdf.build_pdf_bytes()


def compute_report_sha256(report: dict[str, Any]) -> str:
    encoded = json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()
