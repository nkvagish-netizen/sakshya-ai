"""Ed25519 Signed Checkpoints & Public Key Verification Routes."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Optional
import uuid

from fastapi import APIRouter, Depends, Query, Request

from app.config import CHECKPOINT_INTERVAL
from app.models.schemas import AlertSeverity
from app.security.auth import AuthPrincipal, require_host, require_observer_or_host
from app.security.verification import verify_checkpoints
from app.services.hashing import utc_now_iso

router = APIRouter(prefix="/api/checkpoints", tags=["checkpoints"])


@router.get("/public-key")
async def get_public_key(
    request: Request,
    _principal: AuthPrincipal = Depends(require_observer_or_host),
) -> dict[str, Any]:
    """Return producer's Ed25519 public key identity ONLY (private key is NEVER exposed)."""
    ctx = request.app.state.ctx
    return ctx.signer.get_public_identity()


@router.get("")
async def list_checkpoints(
    request: Request,
    session_id: Optional[str] = Query(default=None),
    investigation_id: Optional[str] = Query(default=None),
    _principal: AuthPrincipal = Depends(require_observer_or_host),
) -> dict[str, Any]:
    """List signed checkpoints along with live verifier signature & chain-head validation."""
    ctx = request.app.state.ctx
    checkpoints = ctx.db.get_checkpoints()
    records = ctx.db.get_all_records()
    pub_id = ctx.signer.get_public_identity()

    target_session = session_id
    if not target_session and investigation_id:
        inv = ctx.db.get_investigation(investigation_id)
        if inv:
            target_session = inv.get("session_id") or inv.get("reference_id")

    cp_results, _violations, all_sigs_valid, all_heads_ok = verify_checkpoints(
        records,
        checkpoints,
        pub_id["public_key_pem"],
        trusted_keys=pub_id.get("trusted_keys"),
        checkpoint_interval=CHECKPOINT_INTERVAL,
    )
    if target_session:
        scoped_fids = {int(r["frame_id"]) for r in records if r.get("session_id") == target_session}
        cp_results = [
            cp
            for cp in cp_results
            if cp.get("session_id") == target_session or int(cp.get("end_frame_id", -1)) in scoped_fids
        ]
        all_sigs_valid = all(bool(cp.get("signature_valid")) for cp in cp_results) if cp_results else True
        all_heads_ok = all(bool(cp.get("chain_consistent")) for cp in cp_results) if cp_results else True

    return {
        "checkpoint_interval": CHECKPOINT_INTERVAL,
        "session_id": target_session,
        "total_checkpoints": len(cp_results),
        "all_signatures_valid": all_sigs_valid,
        "all_chain_heads_consistent": all_heads_ok,
        "public_key": pub_id,
        "checkpoints": cp_results,
    }


@router.get("/history")
async def get_checkpoint_verification_history(
    request: Request,
    limit: int = Query(default=30, ge=1, le=200),
    _principal: AuthPrincipal = Depends(require_observer_or_host),
) -> dict[str, Any]:
    """Return persisted Ed25519 checkpoint verification runs (read-only audit history)."""
    ctx = request.app.state.ctx
    history = ctx.db.list_checkpoint_verifications(limit=limit)
    return {
        "total": len(history),
        "history": history,
    }


@router.post("/verify")
async def verify_checkpoints_endpoint(
    request: Request,
    _principal: AuthPrincipal = Depends(require_host),
) -> dict[str, Any]:
    """Explicitly run Ed25519 public-key verification across all stored checkpoints."""
    ctx = request.app.state.ctx
    checkpoints = ctx.db.get_checkpoints()
    records = ctx.db.get_all_records()
    pub_id = ctx.signer.get_public_identity()

    cp_results, violations, all_sigs_valid, all_heads_ok = verify_checkpoints(
        records,
        checkpoints,
        pub_id["public_key_pem"],
        trusted_keys=pub_id.get("trusted_keys"),
        checkpoint_interval=CHECKPOINT_INTERVAL,
    )
    active_sess = ctx.db.get_active_session_id()
    if active_sess == "default" and records:
        active_sess = records[0].get("session_id") or active_sess
    history_entry = ctx.db.record_checkpoint_verification(
        {
            "verification_id": f"cpv_{uuid.uuid4().hex[:12]}",
            "verified_at": utc_now_iso(),
            "session_id": active_sess if records else None,
            "total_checkpoints": len(cp_results),
            "all_signatures_valid": all_sigs_valid,
            "all_heads_consistent": all_heads_ok,
            "key_id": pub_id.get("key_id"),
            "key_version": pub_id.get("key_version", 1),
            "public_key_fingerprint": pub_id.get("public_key_fingerprint"),
            "summary": (
                f"Verified {len(cp_results)} Ed25519 checkpoint(s): all signatures and chain heads valid."
                if (all_sigs_valid and all_heads_ok)
                else f"Detected {len(violations)} checkpoint verification violation(s) across {len(cp_results)} checkpoint(s)."
            ),
            "results": cp_results,
        }
    )
    if violations:
        telemetry = getattr(ctx, "telemetry", None)
        if telemetry is not None:
            telemetry.record_event(
                category="verification",
                code="CHECKPOINT_VERIFICATION_FAILED",
                message=f"Checkpoint verification detected {len(violations)} violation(s).",
                severity="WARNING",
                counter="verification_failures",
                details={"violation_count": len(violations)},
            )
        now_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
        session_id = ctx.db.get_active_session_id()
        for idx, v in enumerate(violations[:10]):
            inc = ctx.db.record_incident(
                incident_id=f"inc_{now_tag}_cp_{ctx.next_alert_seq():03d}_{idx}",
                session_id=session_id,
                frame_id=v.get("frame_id"),
                incident_type=str(v.get("violation_type", "CHECKPOINT_SIGNATURE_INVALID")),
                severity=AlertSeverity.CRITICAL.value,
                expected_hash=v.get("expected"),
                actual_hash=v.get("actual"),
                verification_result="COMPROMISED",
                signature_status="INVALID",
                description=str(v.get("message", "Ed25519 checkpoint verification failed.")),
                details={"source": "checkpoint_verification"},
            )
            await ctx.ws.broadcast("incident_created", inc)
        await ctx.ws.broadcast(
            "tamper_alert",
            {
                "alert_id": f"alt_{now_tag}_cp",
                "severity": AlertSeverity.CRITICAL.value,
                "tamper_type": "checkpoint_verification",
                "affected_frame_ids": [v.get("frame_id") for v in violations if v.get("frame_id")],
                "violation_count": len(violations),
                "summary": violations[0].get("message", "Signed checkpoint verification failed."),
                "violations": violations,
            },
        )
        await ctx.ws.broadcast("integrity_update", ctx.capture.get_integrity_dict())

    return {
        "checkpoint_interval": CHECKPOINT_INTERVAL,
        "total_checkpoints": len(cp_results),
        "all_signatures_valid": all_sigs_valid,
        "all_chain_heads_consistent": all_heads_ok,
        "is_valid": all_sigs_valid and all_heads_ok,
        "violations": violations,
        "key_id": pub_id.get("key_id"),
        "key_version": pub_id.get("key_version", 1),
        "public_key_fingerprint": pub_id["public_key_fingerprint"],
        "trust_note": pub_id["trust_note"],
        "verification_run": history_entry,
        "checkpoints": cp_results,
    }
