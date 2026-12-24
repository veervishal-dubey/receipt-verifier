from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload
from ..audit_utils import record_audit
from ..config import settings
from ..cpp_bridge import CppCoreError, cli_decode, cli_parse_qr, cli_verify
from ..database import get_db
from ..limiter import limiter
from ..models import Charity, CharityKey, ClaimedReceipt, User
from ..schemas import ClaimRequest, VerifyInputRequest
from ..security import compute_claim_hmac, require_admin_user

router = APIRouter(prefix="/api", tags=["verify-and-claims"])


def _verify_against_registry(db: Session, payload: VerifyInputRequest) -> dict:
    payload_b64 = payload.payload_b64
    signature_b64 = payload.signature_b64
    hinted_fp = payload.key_fingerprint.lower() if payload.key_fingerprint else None

    if payload.compact_qr:
        try:
            parsed = cli_parse_qr(payload.compact_qr.strip())
        except CppCoreError as exc:
            return {
                "valid": False,
                "reason": str(exc),
                "receipt": None,
                "charity": None,
                "key": None,
                "claimStatus": None,
            }
        payload_b64 = parsed["payloadB64"]
        signature_b64 = parsed["signatureB64"]
        hinted_fp = parsed["keyFingerprint"].lower()

    try:
        decoded_res = cli_decode(payload_b64)
    except CppCoreError as exc:
        return {
            "valid": False,
            "reason": f"CR-v1 decode failed: {exc}",
            "receipt": None,
            "charity": None,
            "key": None,
            "claimStatus": None,
        }

    receipt = decoded_res["receipt"]
    charity_number = receipt["charityNumber"]

    charity = db.scalar(
        select(Charity).options(joinedload(Charity.keys)).where(Charity.charity_number == charity_number)
    )
    if charity is None:
        return {
            "valid": False,
            "reason": f"Charity '{charity_number}' is not registered in the trusted public-key registry",
            "receipt": receipt,
            "charity": None,
            "key": None,
            "claimStatus": None,
        }

    # Resolve trusted public key from the registry ONLY (never trust bundled keys: Adversary A2)
    candidate_keys: list[CharityKey] = []
    if hinted_fp:
        candidate_keys = [k for k in charity.keys if k.fingerprint.lower() == hinted_fp]
        if not candidate_keys:
            return {
                "valid": False,
                "reason": f"Key fingerprint {hinted_fp[:16]}... does not belong to {charity.name} ({charity_number})",
                "receipt": receipt,
                "charity": {
                    "charityNumber": charity.charity_number,
                    "name": charity.name,
                    "registration80g": charity.registration_80g,
                },
                "key": None,
                "claimStatus": None,
            }
    else:
        status_rank = {"active": 0, "rotated": 1, "revoked": 2}
        candidate_keys = sorted(charity.keys, key=lambda k: status_rank.get(k.status, 9))

    if not candidate_keys:
        return {
            "valid": False,
            "reason": f"No public keys registered for {charity.name} ({charity_number})",
            "receipt": receipt,
            "charity": {
                "charityNumber": charity.charity_number,
                "name": charity.name,
                "registration80g": charity.registration_80g,
            },
            "key": None,
            "claimStatus": None,
        }

    matched_key = None
    last_reason = "Signature verification failed (tampered receipt or wrong public key)"
    for k in candidate_keys:
        if k.status == "revoked":
            # Check if signature even matches the revoked key to give an accurate audit reason
            try:
                vr = cli_verify(k.public_key_b64, payload_b64=payload_b64, signature_b64=signature_b64)
                if vr.get("valid"):
                    return {
                        "valid": False,
                        "reason": f"Signing key has been REVOKED ({k.revocation_reason or 'revoked by issuer/admin'})",
                        "receipt": receipt,
                        "charity": {
                            "charityNumber": charity.charity_number,
                            "name": charity.name,
                            "registration80g": charity.registration_80g,
                        },
                        "key": {
                            "fingerprint": k.fingerprint,
                            "publicKeyB64": k.public_key_b64,
                            "status": k.status,
                            "revocationReason": k.revocation_reason,
                        },
                        "claimStatus": None,
                    }
            except CppCoreError as exc:
                last_reason = str(exc)
            continue

        try:
            vr = cli_verify(k.public_key_b64, payload_b64=payload_b64, signature_b64=signature_b64)
        except CppCoreError as exc:
            last_reason = str(exc)
            continue

        if vr.get("valid"):
            matched_key = k
            break
        last_reason = vr.get("reason", last_reason)

    charity_info = {
        "charityNumber": charity.charity_number,
        "name": charity.name,
        "registration80g": charity.registration_80g,
    }

    if matched_key is None:
        return {
            "valid": False,
            "reason": last_reason,
            "receipt": receipt,
            "charity": charity_info,
            "key": None,
            "claimStatus": None,
        }

    claim_hash = compute_claim_hmac(receipt["charityNumber"], receipt["receiptNumber"])
    existing_claim = db.scalar(select(ClaimedReceipt).where(ClaimedReceipt.claim_hash == claim_hash))

    reason = (
        "Receipt verified successfully (signed with a rotated historical key)"
        if matched_key.status == "rotated"
        else "Receipt verified successfully"
    )

    return {
        "valid": True,
        "reason": reason,
        "receipt": receipt,
        "charity": charity_info,
        "key": {
            "fingerprint": matched_key.fingerprint,
            "publicKeyB64": matched_key.public_key_b64,
            "status": matched_key.status,
            "revocationReason": matched_key.revocation_reason,
        },
        "claimStatus": {
            "claimed": existing_claim is not None,
            "claimedAt": existing_claim.claimed_at.isoformat() if existing_claim else None,
            "claimHashPrefix": claim_hash[:16],
        },
    }


@router.post("/verify")
@limiter.limit(settings.verify_rate_limit)
def verify_receipt_endpoint(
    request: Request,
    payload: VerifyInputRequest,
    admin: User = Depends(require_admin_user),
    db: Session = Depends(get_db),
):
    result = _verify_against_registry(db, payload)
    receipt = result.get("receipt") or {}
    key = result.get("key") or {}
    record_audit(
        db,
        event_type="RECEIPT_VERIFIED" if result["valid"] else "VERIFY_FAILED",
        actor_email=admin.email,
        charity_number=receipt.get("charityNumber"),
        key_fingerprint=key.get("fingerprint"),
        details={
            "valid": result["valid"],
            "reason": result["reason"],
            "receiptNumber": receipt.get("receiptNumber"),
        },
        ip_address=request.client.host if request.client else None,
    )
    return result


@router.post("/claims", status_code=status.HTTP_201_CREATED)
@limiter.limit(settings.verify_rate_limit)
def claim_receipt_endpoint(
    request: Request,
    payload: ClaimRequest,
    admin: User = Depends(require_admin_user),
    db: Session = Depends(get_db),
):
    result = _verify_against_registry(db, payload)
    if not result["valid"]:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot claim invalid receipt: {result['reason']}",
        )

    receipt = result["receipt"]
    key = result["key"]
    claim_hash = compute_claim_hmac(receipt["charityNumber"], receipt["receiptNumber"])

    claim_row = ClaimedReceipt(
        claim_hash=claim_hash,
        financial_year=receipt["financialYear"],
        section=receipt["section"],
        key_fingerprint=key["fingerprint"],
        claimant_ref=admin.email,
    )
    db.add(claim_row)
    try:
        db.commit()
        db.refresh(claim_row)
    except IntegrityError:
        db.rollback()
        existing = db.scalar(select(ClaimedReceipt).where(ClaimedReceipt.claim_hash == claim_hash))
        record_audit(
            db,
            event_type="CLAIM_DUPLICATE_REJECTED",
            actor_email=admin.email,
            charity_number=receipt["charityNumber"],
            key_fingerprint=key["fingerprint"],
            details={"claimHashPrefix": claim_hash[:16], "financialYear": receipt["financialYear"]},
            ip_address=request.client.host if request.client else None,
        )
        raise HTTPException(
            status_code=409,
            detail={
                "code": "ALREADY_CLAIMED",
                "message": "Duplicate claim rejected: this receipt has already been claimed.",
                "claimedAt": existing.claimed_at.isoformat() if existing else None,
                "claimHashPrefix": claim_hash[:16],
            },
        )

    record_audit(
        db,
        event_type="RECEIPT_CLAIMED",
        actor_email=admin.email,
        charity_number=receipt["charityNumber"],
        key_fingerprint=key["fingerprint"],
        details={"claimHashPrefix": claim_hash[:16], "financialYear": receipt["financialYear"]},
        ip_address=request.client.host if request.client else None,
    )
    return {
        "claimed": True,
        "alreadyClaimed": False,
        "message": "Receipt claimed successfully (first redemption recorded).",
        "claimedAt": claim_row.claimed_at.isoformat(),
        "claimHashPrefix": claim_hash[:16],
        "verification": result,
    }


@router.post("/claims/status")
@limiter.limit(settings.verify_rate_limit)
def check_claim_status(
    request: Request,
    payload: VerifyInputRequest,
    admin: User = Depends(require_admin_user),
    db: Session = Depends(get_db),
):
    result = _verify_against_registry(db, payload)
    return result
