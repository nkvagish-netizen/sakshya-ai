"""Unified Forensic Investigation API routes (GET/POST/DELETE /api/investigations)."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, Query, Request

from app.config import CHECKPOINT_INTERVAL, GENESIS_HASH
from app.models.schemas import APIError
from app.security.auth import AuthPrincipal, require_host, require_observer_or_host
from app.security.verification import classify_frame_result_states, classify_verification_state
from app.services import security_integration

router = APIRouter(prefix="/api/investigations", tags=["investigations"])


def _resolve_investigation(ctx: Any, identifier: str) -> dict[str, Any]:
    inv = (
        ctx.db.get_investigation(identifier)
        or ctx.db.get_investigation_by_upload(identifier)
        or ctx.db.get_investigation_by_session(identifier)
    )
    if inv is None:
        raise APIError(
            status_code=404,
            code="INVESTIGATION_NOT_FOUND",
            message=f"Investigation '{identifier}' was not found.",
        )
    return inv


def _hydrate_investigation(ctx: Any, inv: dict[str, Any], *, run_verify: bool = False) -> dict[str, Any]:
    inv_id = inv["investigation_id"]
    sess_id = inv.get("session_id")
    src_id = inv.get("source_id")
    ref_id = inv.get("reference_id")
    target_sess = sess_id or ref_id

    evidence_records: list[dict[str, Any]] = []
    if target_sess or src_id:
        _tot, recs = ctx.db.get_chain_page(
            limit=5000,
            offset=0,
            session_id=target_sess,
            source_id=src_id if not target_sess else None,
        )
        evidence_records = recs

    all_cps = ctx.db.get_checkpoints()
    fids = {int(r["frame_id"]) for r in evidence_records}
    scoped_cps = [
        cp
        for cp in all_cps
        if (target_sess and str(cp.get("session_id") or "") == target_sess)
        or int(cp.get("end_frame_id", -1)) in fids
    ]

    all_incidents = ctx.db.list_incidents(limit=300)
    scoped_incidents = [
        inc
        for inc in all_incidents
        if (target_sess and inc.get("session_id") == target_sess)
        or (inc.get("frame_id") is not None and int(inc["frame_id"]) in fids)
        or (inc.get("details") and inc["details"].get("investigation_id") == inv_id)
    ]

    latest_hist = (
        ctx.db.get_verification_history_item(inv["latest_job_id"])
        if inv.get("latest_job_id")
        else None
    )
    hist_details = (latest_hist or {}).get("details") or {}

    verification_report: Optional[dict[str, Any]] = hist_details.get("verification_report")
    frame_states: dict[str, Any] = hist_details.get("frame_states") or {}
    verification_status = inv.get("verification_status", "UNVERIFIABLE")
    failure_reason = inv.get("failure_reason")

    if run_verify:
        if not evidence_records:
            state_info = classify_verification_state(
                verdict=inv.get("verdict") or "AUTHENTICITY_UNVERIFIED",
                has_trusted_reference=bool(ref_id or target_sess),
                total_frames=0,
            )
            verification_status = state_info["verification_status"]
            failure_reason = state_info["reason"]
        else:
            pub_id = ctx.signer.get_public_identity()
            verification_report = security_integration.run_verification(
                evidence_records,
                ctx.db.read_frame_bytes,
                genesis_hash=GENESIS_HASH,
                checkpoints=scoped_cps,
                public_key_pem=pub_id["public_key_pem"],
                public_key_fingerprint=pub_id["public_key_fingerprint"],
                expected_session_id=target_sess,
                expected_sessions_by_device=ctx.db.get_device_sessions_map(),
                stream_cut_detected=ctx.db.is_stream_cut_simulated(),
                checkpoint_interval=CHECKPOINT_INTERVAL,
            )
            state_info = classify_verification_state(
                verdict=(
                    "INTEGRITY_VERIFIED"
                    if verification_report.get("is_valid")
                    else "TAMPERING_DETECTED"
                ),
                violations=verification_report.get("violations"),
                has_trusted_reference=True,
                total_frames=len(evidence_records),
            )
            verification_status = state_info["verification_status"]
            failure_reason = (
                None
                if verification_status == "VERIFIED"
                else state_info["reason"]
            )
            frame_states = classify_frame_result_states(
                evidence_records,
                violations=verification_report.get("violations"),
                checkpoints=verification_report.get("checkpoint_results") or scoped_cps,
                verified=True,
            )
            updated = ctx.db.upsert_investigation(
                {
                    "investigation_id": inv_id,
                    "frame_count": len(evidence_records),
                    "verified_frames": verification_report.get("valid_records", 0),
                    "affected_frames": verification_report.get("compromised_records", 0),
                    "verification_status": verification_status,
                    "verdict": (
                        "INTEGRITY_VERIFIED"
                        if verification_report.get("is_valid")
                        else "TAMPERING_DETECTED"
                    ),
                    "failure_reason": failure_reason,
                    "checkpoints": verification_report.get("checkpoint_results") or scoped_cps,
                }
            )
            inv = {**inv, **updated}
    elif evidence_records and not frame_states:
        verified_bool = verification_status in ("VERIFIED", "MODIFIED", "MISSING")
        frame_states = classify_frame_result_states(
            evidence_records,
            violations=(verification_report or {}).get("violations"),
            checkpoints=scoped_cps,
            verified=verified_bool,
            insufficient_evidence_reason=failure_reason,
        )

    return {
        **inv,
        "checkpoints": scoped_cps or inv.get("checkpoints", []),
        "checkpoints_count": len(scoped_cps or inv.get("checkpoints", [])),
        "incidents": scoped_incidents,
        "incidents_count": len(scoped_incidents),
        "evidence_records": evidence_records,
        "frame_count": len(evidence_records) or int(inv.get("frame_count") or 0),
        "verification_status": verification_status,
        "failure_reason": failure_reason,
        "verification_report": verification_report,
        "frame_states": frame_states,
        "latest_result": hist_details or None,
    }


@router.get("")
async def list_investigations_endpoint(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    _principal: AuthPrincipal = Depends(require_observer_or_host),
) -> dict[str, Any]:
    ctx = request.app.state.ctx
    items = ctx.db.list_investigations(limit=limit)
    return {
        "total": len(items),
        "investigations": items,
    }


@router.get("/{investigation_id}")
async def get_investigation_endpoint(
    investigation_id: str,
    request: Request,
    _principal: AuthPrincipal = Depends(require_observer_or_host),
) -> dict[str, Any]:
    ctx = request.app.state.ctx
    inv = _resolve_investigation(ctx, investigation_id)
    return _hydrate_investigation(ctx, inv, run_verify=False)


@router.post("/{investigation_id}/verify")
async def verify_investigation_endpoint(
    investigation_id: str,
    request: Request,
    _principal: AuthPrincipal = Depends(require_host),
) -> dict[str, Any]:
    ctx = request.app.state.ctx
    inv = _resolve_investigation(ctx, investigation_id)
    hydrated = _hydrate_investigation(ctx, inv, run_verify=True)
    ctx.db.record_evidence_audit_event(
        event_type="VERIFICATION_EVENT",
        investigation_id=investigation_id,
        session_id=hydrated.get("session_id"),
        actor="host",
        summary=(
            f"Verified investigation {investigation_id}: "
            f"{hydrated.get('verification_status')} ({hydrated.get('verified_frames', 0)}/{hydrated.get('frame_count', 0)} frames)."
        ),
        details={"verification_status": hydrated.get("verification_status")},
    )
    return hydrated


@router.delete("/{investigation_id}")
async def delete_investigation_endpoint(
    investigation_id: str,
    request: Request,
    _principal: AuthPrincipal = Depends(require_host),
) -> dict[str, Any]:
    ctx = request.app.state.ctx
    _resolve_investigation(ctx, investigation_id)
    deleted = ctx.db.delete_investigation(investigation_id)
    return {"status": "deleted" if deleted else "not_found", "investigation_id": investigation_id}
