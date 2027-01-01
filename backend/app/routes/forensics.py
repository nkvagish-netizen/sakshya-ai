"""Frame Explorer, Original vs Received Forensics, Non-Destructive Cropping, Incidents & Report Export."""

from __future__ import annotations

import base64
import hashlib
import mimetypes
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Literal, Optional

import cv2
import numpy as np
from fastapi import APIRouter, Body, Depends, Query, Request
from fastapi.responses import FileResponse, Response

from app.config import CHECKPOINT_INTERVAL, CROPS_DIR, GENESIS_HASH, PRODUCT_NAME, TEAM_NAME
from app.models.schemas import APIError, CropRequest
from app.security.auth import AuthPrincipal, require_host, require_observer_or_host
from app.security.hardening import ensure_within_directory
from app.security.offline_verifier import (
    EVIDENCE_FORMAT,
    EVIDENCE_FORMAT_VERSION,
    build_evidence_package,
    verify_evidence_package,
)
from app.security.verification import classify_frame_result_states, classify_verification_state
from app.services import security_integration
from app.services.hashing import (
    compute_dhash,
    compute_frame_hash,
    dhash_hamming_distance,
    utc_now_iso,
)
from app.services.pdf_report import (
    build_structured_forensic_report,
    compute_report_sha256,
    generate_forensic_report_pdf,
)

router = APIRouter(prefix="/api", tags=["forensics"])


@router.get("/frames/{frame_id}/image")
async def get_frame_image(
    frame_id: int,
    request: Request,
    view: Literal["original", "received"] = Query(default="received"),
    download: bool = Query(default=False),
    _principal: AuthPrincipal = Depends(require_observer_or_host),
) -> Response:
    """Serve original vault JPEG or received (active/simulated) JPEG without re-encoding."""
    ctx = request.app.state.ctx
    raw = (
        ctx.db.read_production_frame_bytes(frame_id)
        if view == "original"
        else ctx.db.read_frame_bytes(frame_id)
    )
    if raw is None:
        raise APIError(
            404,
            "FRAME_NOT_FOUND",
            f"Frame image bytes not found for frame #{frame_id} (view={view}).",
        )
    headers = {"Cache-Control": "no-store"}
    if download:
        headers["Content-Disposition"] = (
            f'attachment; filename="sakshya_{view}_frame_{frame_id:06d}.jpg"'
        )
    return Response(content=raw, media_type="image/jpeg", headers=headers)


@router.get("/frames/{frame_id}/thumbnail")
async def get_frame_thumbnail(
    frame_id: int,
    request: Request,
    view: Literal["original", "received"] = Query(default="received"),
    _principal: AuthPrincipal = Depends(require_observer_or_host),
) -> Response:
    """Serve lightweight JPEG thumbnail for fast gallery rendering (never used for verification)."""
    ctx = request.app.state.ctx
    raw = ctx.db.read_frame_thumbnail(frame_id, view=view)
    if raw is None:
        raise APIError(
            404,
            "FRAME_NOT_FOUND",
            f"Thumbnail not found for frame #{frame_id} (view={view}).",
        )
    return Response(
        content=raw,
        media_type="image/jpeg",
        headers={"Cache-Control": "no-store"},
    )


@router.get("/frames/{frame_id}/compare")
async def compare_original_vs_received(
    frame_id: int,
    request: Request,
    _principal: AuthPrincipal = Depends(require_observer_or_host),
) -> dict[str, Any]:
    """Side-by-side cryptographic & visual forensic comparison between original vault frame and received frame."""
    ctx = request.app.state.ctx
    orig_rec = ctx.db.get_production_record(frame_id)
    recv_rec = ctx.db.get_active_record(frame_id)
    orig_bytes = ctx.db.read_production_frame_bytes(frame_id)
    recv_bytes = ctx.db.read_frame_bytes(frame_id)

    if orig_rec is None and recv_rec is None:
        raise APIError(404, "FRAME_NOT_FOUND", f"Frame #{frame_id} not found.")

    orig_sha = compute_frame_hash(orig_bytes) if orig_bytes else None
    recv_sha = compute_frame_hash(recv_bytes) if recv_bytes else None
    orig_dhash = compute_dhash(orig_bytes) if orig_bytes else None
    recv_dhash = compute_dhash(recv_bytes) if recv_bytes else None
    dist = dhash_hamming_distance(orig_dhash, recv_dhash)

    bytes_match = orig_sha is not None and recv_sha is not None and orig_sha == recv_sha
    active_rec = recv_rec or orig_rec
    stored_hash = active_rec["frame_hash"]
    stored_match = recv_sha is not None and recv_sha == stored_hash

    mismatch_reason = None
    if recv_bytes is None:
        mismatch_reason = "Missing frame data — received frame bytes are absent."
    elif orig_bytes is None:
        mismatch_reason = "Inserted frame — frame does not exist in the trusted original vault."
    elif not stored_match:
        mismatch_reason = "Frame hash mismatch — recomputed SHA-256 does not match the stored original hash."
    elif not bytes_match:
        mismatch_reason = "Frame bytes differ from the immutable original vault copy."

    tamper_tag = int(ctx.db.get_summary().get("active_tamper_count", 0))
    return {
        "frame_id": frame_id,
        "timestamp": active_rec["timestamp"],
        "media_timestamp_ms": active_rec.get("media_timestamp_ms"),
        "checkpoint_id": active_rec.get("checkpoint_id"),
        "previous_hash": active_rec.get("previous_hash"),
        "chain_hash": active_rec.get("chain_hash"),
        "original_previous_hash": orig_rec.get("previous_hash") if orig_rec else None,
        "original_chain_hash": orig_rec.get("chain_hash") if orig_rec else None,
        "source_previous_hash": active_rec.get("source_previous_hash"),
        "source_chain_hash": active_rec.get("source_chain_hash"),
        "expected_sha256": stored_hash,
        "original_sha256": orig_sha,
        "actual_sha256": recv_sha,
        "expected_dhash": orig_dhash,
        "actual_dhash": recv_dhash,
        "dhash_hamming_distance": dist,
        "bytes_identical": bytes_match,
        "hash_verified": stored_match,
        "tampered": not (bytes_match and stored_match),
        "mismatch_reason": mismatch_reason,
        "verification_result": "INTACT" if (bytes_match and stored_match) else "MISMATCH_DETECTED",
        "original_image_url": f"/api/frames/{frame_id}/image?view=original&t={tamper_tag}" if orig_bytes else None,
        "received_image_url": f"/api/frames/{frame_id}/image?view=received&t={tamper_tag}" if recv_bytes else None,
        "thumbnail_url": f"/api/frames/{frame_id}/thumbnail?view=received&t={tamper_tag}",
        "original_image_base64": base64.b64encode(orig_bytes).decode("ascii") if orig_bytes else None,
        "received_image_base64": base64.b64encode(recv_bytes).decode("ascii") if recv_bytes else None,
        "original_record": orig_rec,
        "received_record": recv_rec,
        "crops": ctx.db.list_crops_for_frame(frame_id),
    }


@router.post("/frames/{frame_id}/crop")
async def create_derived_crop(
    frame_id: int,
    payload: CropRequest,
    request: Request,
    _principal: AuthPrincipal = Depends(require_host),
) -> dict[str, Any]:
    """Create a clearly labelled derived cropped JPEG copy WITHOUT ever altering the original frame."""
    ctx = request.app.state.ctx
    orig_bytes = ctx.db.read_production_frame_bytes(frame_id)
    if orig_bytes is None:
        raise APIError(404, "FRAME_NOT_FOUND", f"Original frame #{frame_id} not found in vault.")

    arr = np.frombuffer(orig_bytes, dtype=np.uint8)
    img = cv2.imdecode(arr, cv2.IMREAD_COLOR)
    if img is None or img.size == 0:
        raise APIError(400, "INVALID_FRAME_IMAGE", "Unable to decode original JPEG frame.")

    h, w = img.shape[:2]
    if payload.normalized:
        x1 = max(0, min(w - 1, int(round(payload.x * w))))
        y1 = max(0, min(h - 1, int(round(payload.y * h))))
        cw = max(1, int(round(payload.width * w)))
        ch = max(1, int(round(payload.height * h)))
    else:
        x1 = max(0, min(w - 1, int(round(payload.x))))
        y1 = max(0, min(h - 1, int(round(payload.y))))
        cw = max(1, int(round(payload.width)))
        ch = max(1, int(round(payload.height)))

    x2 = min(w, x1 + cw)
    y2 = min(h, y1 + ch)
    if x2 <= x1 or y2 <= y1:
        raise APIError(400, "INVALID_CROP_REGION", "Crop region has zero width or height.")

    cropped = img[y1:y2, x1:x2]
    ok, enc = cv2.imencode(".jpg", cropped, [int(cv2.IMWRITE_JPEG_QUALITY), 92])
    if not ok or enc is None:
        raise APIError(500, "CROP_ENCODE_FAILED", "Failed to encode derived cropped image.")

    crop_bytes = enc.tobytes()
    crop_id = f"crop_{frame_id:05d}_{uuid.uuid4().hex[:8]}"
    crops_root = getattr(ctx, "crops_dir", CROPS_DIR)
    crops_root.mkdir(parents=True, exist_ok=True)
    crop_path = ensure_within_directory(crops_root, f"{crop_id}.jpg")
    crop_path.write_bytes(crop_bytes)

    label = payload.label or f"DERIVED COPY (NON-ORIGINAL) — Frame #{frame_id} [{x1},{y1} {x2-x1}x{y2-y1}]"
    crop_record = {
        "crop_id": crop_id,
        "frame_id": frame_id,
        "created_at": utc_now_iso(),
        "file_path": str(crop_path),
        "x": x1,
        "y": y1,
        "width": x2 - x1,
        "height": y2 - y1,
        "crop_hash": compute_frame_hash(crop_bytes),
        "label": label,
    }
    ctx.db.save_derived_crop(crop_record)
    return {
        **crop_record,
        "is_derived_copy": True,
        "original_preserved": True,
        "image_url": f"/api/crops/{crop_id}/image",
        "image_base64": base64.b64encode(crop_bytes).decode("ascii"),
    }


@router.get("/frames/{frame_id}/crops")
async def list_frame_crops(
    frame_id: int,
    request: Request,
    _principal: AuthPrincipal = Depends(require_observer_or_host),
) -> dict[str, Any]:
    ctx = request.app.state.ctx
    crops = ctx.db.list_crops_for_frame(frame_id)
    return {
        "frame_id": frame_id,
        "crops": [
            {**c, "is_derived_copy": True, "image_url": f"/api/crops/{c['crop_id']}/image"}
            for c in crops
        ],
    }


@router.get("/crops/{crop_id}/image")
async def get_crop_image(
    crop_id: str,
    request: Request,
    _principal: AuthPrincipal = Depends(require_observer_or_host),
):
    ctx = request.app.state.ctx
    crop = ctx.db.get_crop(crop_id)
    if crop is None:
        raise APIError(404, "CROP_NOT_FOUND", f"Derived crop '{crop_id}' not found.")
    crops_root = getattr(ctx, "crops_dir", CROPS_DIR)
    try:
        path = ensure_within_directory(crops_root, crop["file_path"])
    except ValueError as exc:
        raise APIError(403, "INVALID_FILE_PATH", "Derived crop path failed directory containment validation.") from exc
    if not path.is_file():
        raise APIError(404, "CROP_FILE_MISSING", "Derived crop image file missing on disk.")
    return FileResponse(
        path,
        media_type="image/jpeg",
        filename=f"sakshya_derived_{crop_id}.jpg",
    )


@router.get("/incidents")
async def list_incidents(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    _principal: AuthPrincipal = Depends(require_observer_or_host),
) -> dict[str, Any]:
    ctx = request.app.state.ctx
    incidents = ctx.db.list_incidents(limit=limit)
    return {
        "total": len(incidents),
        "incidents": incidents,
    }


def _persist_report_and_audit(
    ctx: Any,
    *,
    report_id: str,
    investigation_id: Optional[str],
    session_id: Optional[str],
    source_id: Optional[str],
    filename: str,
    fmt: str,
    summary_classification: str,
    report_sha256: str,
    frame_count: int,
    checkpoint_count: int,
    actor: str,
    event_type: str,
    summary_text: str,
) -> None:
    ctx.db.record_report_export(
        {
            "report_id": report_id,
            "investigation_id": investigation_id,
            "session_id": session_id,
            "source_id": source_id,
            "filename": filename,
            "format": fmt,
            "summary_classification": summary_classification,
            "report_sha256": report_sha256,
            "frame_count": frame_count,
            "checkpoint_count": checkpoint_count,
            "created_by": actor,
            "created_at": utc_now_iso(),
        }
    )
    ctx.db.record_evidence_audit_event(
        event_type=event_type,
        investigation_id=investigation_id,
        session_id=session_id,
        report_id=report_id,
        actor=actor,
        summary=summary_text,
        details={"format": fmt, "report_sha256": report_sha256, "source_id": source_id},
    )


@router.get("/reports/export")
async def export_verification_report(
    request: Request,
    session_id: Optional[str] = Query(default=None),
    investigation_id: Optional[str] = Query(default=None),
    source_id: Optional[str] = Query(default=None),
    record_audit: bool = Query(default=True),
    principal: AuthPrincipal = Depends(require_observer_or_host),
) -> dict[str, Any]:
    """Generate a complete structured forensic verification report persisted to report history."""
    ctx = request.app.state.ctx
    actor = principal.label or principal.role.value
    report = build_structured_forensic_report(
        ctx,
        investigation_id=investigation_id,
        session_id=session_id,
        source_id=source_id,
        actor_label=actor,
    )
    if record_audit:
        rep_hash = compute_report_sha256(report)
        _persist_report_and_audit(
            ctx,
            report_id=report["report_id"],
            investigation_id=report.get("investigation_id"),
            session_id=report.get("session_id"),
            source_id=report.get("source_id"),
            filename=report["source_metadata"]["original_filename"],
            fmt="json",
            summary_classification=report["evidence_summary"]["code"],
            report_sha256=rep_hash,
            frame_count=int(report["source_metadata"]["frame_count"]),
            checkpoint_count=int(report["checkpoint_summary"]["total_checkpoints"]),
            actor=actor,
            event_type="REPORT_EXPORTED",
            summary_text=f"Generated JSON forensic report {report['report_id']} ({report['evidence_summary']['label']}).",
        )
        report["audit_trail"] = ctx.db.list_evidence_audit_events(
            investigation_id=report.get("investigation_id"),
            session_id=report.get("session_id"),
            limit=100,
        )
    return report


@router.get("/reports/export/pdf")
async def export_verification_report_pdf(
    request: Request,
    session_id: Optional[str] = Query(default=None),
    investigation_id: Optional[str] = Query(default=None),
    source_id: Optional[str] = Query(default=None),
    principal: AuthPrincipal = Depends(require_observer_or_host),
) -> Response:
    """Render and download a real multi-page ISO PDF 1.4 forensic evidence report."""
    ctx = request.app.state.ctx
    actor = principal.label or principal.role.value
    report = build_structured_forensic_report(
        ctx,
        investigation_id=investigation_id,
        session_id=session_id,
        source_id=source_id,
        actor_label=actor,
    )
    pdf_bytes = generate_forensic_report_pdf(report)
    pdf_sha256 = hashlib.sha256(pdf_bytes).hexdigest()

    _persist_report_and_audit(
        ctx,
        report_id=report["report_id"],
        investigation_id=report.get("investigation_id"),
        session_id=report.get("session_id"),
        source_id=report.get("source_id"),
        filename=report["source_metadata"]["original_filename"],
        fmt="pdf",
        summary_classification=report["evidence_summary"]["code"],
        report_sha256=pdf_sha256,
        frame_count=int(report["source_metadata"]["frame_count"]),
        checkpoint_count=int(report["checkpoint_summary"]["total_checkpoints"]),
        actor=actor,
        event_type="REPORT_EXPORTED",
        summary_text=f"Exported PDF forensic report {report['report_id']} ({len(pdf_bytes):,} bytes).",
    )

    tag = report.get("investigation_id") or report.get("session_id") or "vault"
    safe_tag = "".join(ch if ch.isalnum() or ch in ("-", "_") else "_" for ch in str(tag))
    filename = f"sakshya-forensic-report-{safe_tag}-{report['report_id']}.pdf"
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Sakshya-Report-Id": report["report_id"],
            "X-Sakshya-Report-Sha256": pdf_sha256,
        },
    )


@router.get("/reports/history")
async def list_reports_and_audit_history(
    request: Request,
    investigation_id: Optional[str] = Query(default=None),
    session_id: Optional[str] = Query(default=None),
    limit: int = Query(default=50, ge=1, le=200),
    _principal: AuthPrincipal = Depends(require_observer_or_host),
) -> dict[str, Any]:
    """Return persisted generated reports (PDF/JSON/bundles) and custody audit events."""
    ctx = request.app.state.ctx
    reports = ctx.db.list_report_history(investigation_id=investigation_id, limit=limit)
    audit_events = ctx.db.list_evidence_audit_events(
        investigation_id=investigation_id,
        session_id=session_id,
        limit=limit,
    )
    return {
        "total_reports": len(reports),
        "reports": reports,
        "total_events": len(audit_events),
        "audit_events": audit_events,
    }


@router.get("/evidence/package")
async def export_evidence_package(
    request: Request,
    session_id: Optional[str] = Query(default=None),
    investigation_id: Optional[str] = Query(default=None),
    source_id: Optional[str] = Query(default=None),
    include_frames: bool = Query(default=True),
    include_original_media: bool = Query(default=False),
    principal: AuthPrincipal = Depends(require_observer_or_host),
) -> dict[str, Any]:
    """Export a portable, self-verifiable SAKSHYA-EVIDENCE-BUNDLE JSON package with file-hash manifest."""
    ctx = request.app.state.ctx
    inv = ctx.db.get_investigation(investigation_id) if investigation_id else None
    target_session = (
        session_id
        or (inv.get("session_id") if inv else None)
        or (inv.get("reference_id") if inv else None)
    )
    target_source = source_id or (inv.get("source_id") if inv else None)

    all_records = ctx.db.get_all_records()
    records = all_records
    expected_by_dev: Optional[dict[str, str]] = None
    parent_sess_id: Optional[str] = None
    if target_source:
        records = [r for r in records if r.get("source_id") == target_source]
    elif target_session:
        # Support either a direct device/upload session_id or a parent multi-device demo_* session_id
        parent_devs = [
            d for d in ctx.db.list_devices(run_cleanup=False)
            if d.get("parent_session_id") == target_session and d.get("session_id")
        ]
        if parent_devs:
            scoped_sessions = {str(d["session_id"]) for d in parent_devs}
            expected_by_dev = {str(d["device_id"]): str(d["session_id"]) for d in parent_devs}
            parent_sess_id = target_session
            records = [r for r in records if r.get("session_id") in scoped_sessions or r.get("session_id") == target_session]
        else:
            records = [r for r in records if r.get("session_id") == target_session]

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

    all_incidents = ctx.db.list_incidents(limit=200)
    if target_source or target_session:
        scoped_incidents = [
            inc
            for inc in all_incidents
            if (target_session and inc.get("session_id") == target_session)
            or (inc.get("session_id") in rec_sessions)
            or (target_source and inc.get("source_id") == target_source)
            or (inc.get("frame_id") in fids)
        ]
    else:
        scoped_incidents = all_incidents

    upload_meta: Optional[dict[str, Any]] = None
    if inv and inv.get("upload_id"):
        upload_meta = ctx.db.get_uploaded_video(str(inv["upload_id"]))
    elif target_session:
        for v in ctx.db.list_uploaded_videos():
            if v.get("session_id") == target_session:
                upload_meta = v
                break

    original_media_payload: Optional[dict[str, Any]] = None
    if include_original_media and upload_meta and upload_meta.get("file_path"):
        media_path = Path(str(upload_meta["file_path"]))
        if media_path.is_file():
            raw_bytes = media_path.read_bytes()
            if len(raw_bytes) > 50 * 1024 * 1024:
                raise APIError(
                    413,
                    "ORIGINAL_MEDIA_TOO_LARGE",
                    "Original video exceeds 50 MB inline JSON bundle limit; export metadata + frames instead.",
                )
            original_media_payload = {
                "filename": upload_meta["filename"],
                "file_sha256": upload_meta["file_sha256"],
                "media_type": mimetypes.guess_type(str(media_path))[0] or "video/mp4",
                "data_base64": base64.b64encode(raw_bytes).decode("ascii"),
            }

    derived_list: list[dict[str, Any]] = []
    for fid in sorted(fids)[:100]:
        for crop in ctx.db.list_crops_for_frame(fid):
            derived_list.append(
                {
                    "type": "derived_crop",
                    "crop_id": crop.get("crop_id"),
                    "frame_id": crop.get("frame_id"),
                    "crop_hash": crop.get("crop_hash"),
                }
            )

    pub_id = ctx.signer.get_public_identity()
    resolved_session = target_session or (
        records[0].get("session_id") if records else ctx.db.get_active_session_id()
    )
    bundle = build_evidence_package(
        chain_records=records,
        checkpoints=checkpoints,
        public_identity=pub_id,
        frame_bytes_loader=ctx.db.read_frame_bytes,
        include_frames=include_frames,
        investigation=inv,
        incidents=scoped_incidents,
        session_id=resolved_session,
        parent_session_id=parent_sess_id,
        expected_sessions_by_device=expected_by_dev,
        checkpoint_interval=CHECKPOINT_INTERVAL,
        original_source={
            "filename": (inv.get("filename") if inv else None) or (upload_meta.get("filename") if upload_meta else None),
            "file_sha256": (inv.get("file_fingerprint") if inv else None) or (upload_meta.get("file_sha256") if upload_meta else None),
            "file_size_bytes": (inv.get("file_size_bytes") if inv else None) or (upload_meta.get("file_size_bytes") if upload_meta else None),
            "immutable": True,
        },
        original_media=original_media_payload,
        derived_artifacts=derived_list,
    )

    actor = principal.label or principal.role.value
    pkg_id = bundle["manifest"]["package_id"]
    _persist_report_and_audit(
        ctx,
        report_id=pkg_id,
        investigation_id=bundle.get("investigation_id"),
        session_id=resolved_session,
        source_id=target_source,
        filename=bundle["manifest"]["original_source"].get("filename") or "Evidence Bundle",
        fmt="evidence_bundle",
        summary_classification="EXPORTED",
        report_sha256=bundle["manifest"]["manifest_digest"],
        frame_count=bundle["record_count"],
        checkpoint_count=bundle["checkpoint_count"],
        actor=actor,
        event_type="PACKAGE_EXPORTED",
        summary_text=f"Exported SAKSHYA evidence package {pkg_id} (original_media_included={bundle['original_media_included']}).",
    )
    return bundle


@router.post("/evidence/verify-package")
async def verify_exported_evidence_package(
    payload: dict[str, Any] = Body(...),
    _principal: AuthPrincipal = Depends(require_host),
) -> dict[str, Any]:
    """Run independent offline cryptographic verification on an uploaded SAKSHYA evidence bundle."""
    if not isinstance(payload, dict):
        raise APIError(400, "INVALID_PAYLOAD", "Request body must be a JSON object.")
    package = payload.get("package") if "package" in payload else payload
    override_pem = payload.get("public_key_pem")
    return verify_evidence_package(
        package,
        override_public_key_pem=str(override_pem) if override_pem else None,
    )


def _parse_iso_ms(ts: Optional[str]) -> Optional[float]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return dt.timestamp() * 1000.0
    except Exception:
        return None


@router.get("/replay/sessions")
async def list_replay_sessions(
    request: Request,
    _principal: AuthPrincipal = Depends(require_observer_or_host),
) -> dict[str, Any]:
    """List replayable global, uploaded-video, and live-source sessions with stream URLs."""
    ctx = request.app.state.ctx
    summary = ctx.db.get_summary()
    records = ctx.db.get_all_records()
    sources = ctx.db.list_sources()
    videos = ctx.db.list_uploaded_videos()
    refs = ctx.db.list_trusted_references()
    ref_by_upload = {r["upload_id"]: r for r in refs if r.get("upload_id")}

    # Check if upload container is playable by browser or needs codec fallback note
    sessions: list[dict[str, Any]] = [
        {
            "key": "global",
            "kind": "global",
            "label": "Global Sealed Vault (All Frames)",
            "source_id": None,
            "session_id": None,
            "upload_id": None,
            "video_stream_url": None,
            "fps": float(summary.get("fps") or 2.0),
            "duration_sec": None,
            "frame_count": len(records),
            "integrity_status": summary.get("integrity_status", "EMPTY"),
            "tamper_active": bool(summary.get("tamper_active")),
        }
    ]

    for vid in videos:
        uid = vid["upload_id"]
        ref = ref_by_upload.get(uid)
        sess_id = vid.get("session_id") or (ref.get("session_id") if ref else None)
        if not sess_id:
            continue
        matching_count = sum(1 for r in records if r.get("session_id") == sess_id)
        if matching_count == 0 and not ref:
            continue
        sessions.append(
            {
                "key": f"upload:{uid}",
                "kind": "upload",
                "label": f"Video: {vid['filename']}",
                "investigation_id": vid.get("investigation_id"),
                "source_id": f"src_{sess_id}",
                "session_id": sess_id,
                "upload_id": uid,
                "filename": vid["filename"],
                "video_stream_url": f"/api/videos/{uid}/stream",
                "fps": float(vid.get("fps") or (ref.get("extract_fps") if ref else 2.0) or 2.0),
                "duration_sec": float(vid.get("duration_sec") or 0.0),
                "frame_count": matching_count or int(ref.get("total_frames", 0) if ref else 0),
                "integrity_status": summary.get("integrity_status", "INTACT"),
            }
        )

    for src in sources:
        sid = src["source_id"]
        if sid.startswith("src_ref_") and any(s.get("source_id") == sid for s in sessions):
            continue
        sessions.append(
            {
                "key": f"source:{sid}",
                "kind": src.get("source_type", "source"),
                "label": f"{src.get('device_name') or sid} [{sid}]",
                "source_id": sid,
                "session_id": src.get("session_id"),
                "upload_id": None,
                "video_stream_url": None,
                "fps": float(src.get("fps") or 2.0),
                "duration_sec": None,
                "frame_count": int(src.get("total_frames") or 0),
                "integrity_status": src.get("verification_status", "UNVERIFIED"),
            }
        )

    return {
        "total": len(sessions),
        "sessions": sessions,
    }


@router.get("/replay/index")
async def get_replay_index(
    request: Request,
    source_id: Optional[str] = Query(default=None),
    session_id: Optional[str] = Query(default=None),
    upload_id: Optional[str] = Query(default=None),
    limit: int = Query(default=500, ge=1, le=2000),
    offset: int = Query(default=0, ge=0),
    verify: bool = Query(default=True),
    _principal: AuthPrincipal = Depends(require_observer_or_host),
) -> dict[str, Any]:
    """Synchronized forensic replay payload uniting video metadata, paged thumbnails/hashes, incidents, and checkpoints."""
    ctx = request.app.state.ctx
    resolved_source_id = source_id.strip() if source_id else None
    resolved_session_id = session_id.strip() if session_id else None
    resolved_upload_id = upload_id.strip() if upload_id else None

    video_meta: Optional[dict[str, Any]] = None
    if resolved_upload_id:
        video_meta = ctx.db.get_uploaded_video(resolved_upload_id)
        if video_meta is None:
            raise APIError(404, "VIDEO_NOT_FOUND", f"Uploaded video '{resolved_upload_id}' not found.")
        if not resolved_session_id:
            resolved_session_id = video_meta.get("session_id")
            if not resolved_session_id:
                for r in ctx.db.list_trusted_references():
                    if r.get("upload_id") == resolved_upload_id:
                        resolved_session_id = r.get("session_id")
                        break
    elif resolved_session_id:
        for v in ctx.db.list_uploaded_videos():
            if v.get("session_id") == resolved_session_id:
                video_meta = v
                resolved_upload_id = v["upload_id"]
                break

    # Notice: when simulation is active with a replay attack, don't filter out injected replay records if source_id matches
    filter_session = None if (resolved_source_id and not resolved_upload_id) else resolved_session_id
    filter_source = resolved_source_id

    total, page_records = ctx.db.get_chain_page(
        limit=limit,
        offset=offset,
        session_id=filter_session,
        source_id=filter_source,
    )

    summary = ctx.db.get_summary()
    tamper_tag = int(summary.get("active_tamper_count", 0))
    all_checkpoints = ctx.db.get_checkpoints()
    all_incidents = ctx.db.list_incidents(limit=300)

    verification_report: Optional[dict[str, Any]] = None
    compromised_fids: set[int] = set()
    violations_by_frame: dict[str, list[dict[str, Any]]] = {}

    if verify and total > 0:
        _tot_all, scope_records = ctx.db.get_chain_page(
            limit=10000,
            offset=0,
            session_id=filter_session,
            source_id=filter_source,
        )
        scope_fids = {int(r["frame_id"]) for r in scope_records}
        scope_cps = (
            [cp for cp in all_checkpoints if int(cp["end_frame_id"]) in scope_fids or cp.get("session_id") == resolved_session_id]
            if (filter_source or filter_session)
            else all_checkpoints
        )
        pub_id = ctx.signer.get_public_identity()

        if filter_source and scope_records and any(r.get("source_chain_hash") for r in scope_records):
            src_info = ctx.db.get_source_info(filter_source)
            verification_report = security_integration.run_source_verification(
                scope_records,
                ctx.db.read_frame_bytes,
                source_id=filter_source,
                genesis_hash=GENESIS_HASH,
                expected_session_id=resolved_session_id or (src_info.get("session_id") if src_info else None),
                checkpoints=scope_cps or None,
                public_key_pem=pub_id["public_key_pem"],
                public_key_fingerprint=pub_id["public_key_fingerprint"],
                stream_cut_detected=ctx.db.is_stream_cut_simulated(),
                checkpoint_interval=CHECKPOINT_INTERVAL,
            )
        else:
            verification_report = security_integration.run_verification(
                scope_records,
                ctx.db.read_frame_bytes,
                genesis_hash=GENESIS_HASH,
                checkpoints=scope_cps,
                public_key_pem=pub_id["public_key_pem"],
                public_key_fingerprint=pub_id["public_key_fingerprint"],
                expected_session_id=resolved_session_id or (ctx.db.get_active_session_id() if not filter_source else None),
                expected_sessions_by_device=ctx.db.get_device_sessions_map(),
                stream_cut_detected=ctx.db.is_stream_cut_simulated(),
                checkpoint_interval=CHECKPOINT_INTERVAL,
            )

        for v in verification_report.get("violations", []):
            fid = int(v["frame_id"])
            compromised_fids.add(fid)
            violations_by_frame.setdefault(str(fid), []).append(v)

        cp_results = verification_report.get("checkpoint_results") or []
        cp_by_num = {int(c["checkpoint_number"]): c for c in cp_results}
        scoped_checkpoints = [cp_by_num.get(int(c["checkpoint_number"]), c) for c in scope_cps]
    else:
        if filter_source or filter_session:
            page_fids = {int(r["frame_id"]) for r in page_records}
            scoped_checkpoints = [
                cp for cp in all_checkpoints
                if int(cp["end_frame_id"]) in page_fids or cp.get("session_id") == resolved_session_id
            ]
        else:
            scoped_checkpoints = all_checkpoints

    # Filter incidents relevant to this replay target
    if resolved_session_id:
        scoped_incidents = [
            inc for inc in all_incidents
            if inc.get("session_id") == resolved_session_id or (inc.get("frame_id") and int(inc["frame_id"]) in {int(r["frame_id"]) for r in page_records})
        ]
    elif resolved_source_id:
        page_fids = {int(r["frame_id"]) for r in page_records}
        scoped_incidents = [
            inc for inc in all_incidents
            if inc.get("source_id") == resolved_source_id or (inc.get("frame_id") and int(inc["frame_id"]) in page_fids)
        ]
    else:
        scoped_incidents = all_incidents

    for inc in scoped_incidents:
        if inc.get("frame_id") and inc.get("incident_type") not in ("DELAYED_FRAME_RECEIVED",):
            if verification_report and not verification_report.get("is_valid"):
                compromised_fids.add(int(inc["frame_id"]))

    # Compute consistent media_timestamp_ms alignment relative to frame 0
    _tot_first, first_list = (
        (total, page_records[:1])
        if offset == 0
        else ctx.db.get_chain_page(limit=1, offset=0, session_id=filter_session, source_id=filter_source)
    )
    first_rec = first_list[0] if first_list else None
    t0_utc_ms = _parse_iso_ms(first_rec["timestamp"]) if first_rec else 0.0
    first_seq_idx = int(first_rec.get("sequence_index", 0)) if first_rec else 0
    eff_fps = float(video_meta.get("fps") or 2.0) if video_meta else float(summary.get("fps") or 2.0)

    hydrated_frames: list[dict[str, Any]] = []
    for rec in page_records:
        fid = int(rec["frame_id"])
        media_ms = rec.get("media_timestamp_ms")
        if media_ms is None:
            utc_ms = _parse_iso_ms(rec.get("timestamp"))
            if utc_ms is not None and t0_utc_ms is not None and utc_ms > t0_utc_ms:
                media_ms = round(utc_ms - t0_utc_ms, 2)
            else:
                rel_idx = max(0, int(rec.get("sequence_index", 0)) - first_seq_idx)
                media_ms = round((rel_idx / max(eff_fps, 0.5)) * 1000.0, 2)
        is_comp = fid in compromised_fids
        hydrated_frames.append(
            {
                **rec,
                "media_timestamp_ms": float(media_ms),
                "is_compromised": is_comp,
                "verification_state": "tampered" if is_comp else "verified",
                "thumbnail_url": f"/api/frames/{fid}/thumbnail?view=received&t={tamper_tag}",
                "original_image_url": f"/api/frames/{fid}/image?view=original&t={tamper_tag}",
            }
        )

    first_failed_fid = (
        verification_report.get("first_compromised_frame_id")
        if verification_report
        else (min(compromised_fids) if compromised_fids else None)
    )
    frame_states = classify_frame_result_states(
        page_records,
        violations=(verification_report or {}).get("violations"),
        checkpoints=scoped_checkpoints,
        verified=bool(verify and verification_report is not None),
    )
    for item in hydrated_frames:
        fs = frame_states.get(str(item["frame_id"]))
        if fs:
            item["result_state"] = fs["result_state"]
            item["verification_reason"] = fs["reason"]
    state_info = classify_verification_state(
        verdict=(
            "INTEGRITY_VERIFIED"
            if (verification_report and verification_report.get("is_valid"))
            else ("TAMPERING_DETECTED" if verification_report else None)
        ),
        violations=(verification_report or {}).get("violations"),
        has_trusted_reference=bool(verify and verification_report is not None),
        total_frames=total,
    )
    inv_match = (
        ctx.db.get_investigation_by_upload(resolved_upload_id)
        if resolved_upload_id
        else (ctx.db.get_investigation_by_session(resolved_session_id) if resolved_session_id else None)
    )

    return {
        "session": {
            "investigation_id": inv_match.get("investigation_id") if inv_match else None,
            "source_id": resolved_source_id,
            "session_id": resolved_session_id,
            "upload_id": resolved_upload_id,
            "filename": video_meta.get("filename") if video_meta else None,
            "video_stream_url": f"/api/videos/{resolved_upload_id}/stream" if resolved_upload_id else None,
            "fps": eff_fps,
            "duration_sec": float(video_meta.get("duration_sec") or 0.0) if video_meta else None,
            "total_frames": total,
            "verification_status": state_info["verification_status"],
            "tamper_active": bool(summary.get("tamper_active")),
            "active_tamper_count": tamper_tag,
        },
        "pagination": {
            "total": total,
            "limit": limit,
            "offset": offset,
            "has_more": (offset + len(hydrated_frames)) < total,
        },
        "verification_status": state_info["verification_status"],
        "failure_reason": state_info["reason"] if state_info["verification_status"] != "VERIFIED" else None,
        "first_failed_frame_id": first_failed_fid,
        "compromised_frame_ids": sorted(compromised_fids),
        "violations_by_frame": violations_by_frame,
        "verification": verification_report,
        "checkpoints": scoped_checkpoints,
        "incidents": scoped_incidents,
        "frames": hydrated_frames,
    }
