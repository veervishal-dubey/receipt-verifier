from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload
from ..config import settings
from ..database import get_db
from ..models import Charity, CharityKey, ReceiptRecord

router = APIRouter(prefix="/api/registry", tags=["registry"])


def serialize_public_key(k: CharityKey) -> dict:
    """Public view of a charity key — NEVER includes private key_path."""
    return {
        "id": k.id,
        "publicKeyB64": k.public_key_b64,
        "fingerprint": k.fingerprint,
        "status": k.status,
        "createdAt": k.created_at.isoformat() if k.created_at else None,
        "rotatedAt": k.rotated_at.isoformat() if k.rotated_at else None,
        "revokedAt": k.revoked_at.isoformat() if k.revoked_at else None,
        "revocationReason": k.revocation_reason,
    }


@router.get("/charities")
def list_charities(q: str | None = Query(default=None, max_length=120), db: Session = Depends(get_db)):
    charities = db.scalars(
        select(Charity).options(joinedload(Charity.keys)).order_by(Charity.name.asc())
    ).unique().all()

    term = q.strip().lower() if q else None
    results = []
    for c in charities:
        if term:
            matches_charity = (
                term in c.name.lower()
                or term in c.charity_number.lower()
                or term in c.registration_80g.lower()
            )
            matches_key = any(term in k.fingerprint.lower() for k in c.keys)
            if not (matches_charity or matches_key):
                continue
        results.append(
            {
                "id": c.id,
                "charityNumber": c.charity_number,
                "name": c.name,
                "registration80g": c.registration_80g,
                "address": c.address,
                "verifiedStatus": c.verified_status,
                "keys": [serialize_public_key(k) for k in c.keys],
            }
        )
    return {"charities": results}


@router.get("/keys/{fingerprint}")
def get_key_by_fingerprint(fingerprint: str, db: Session = Depends(get_db)):
    k = db.scalar(
        select(CharityKey).options(joinedload(CharityKey.charity)).where(CharityKey.fingerprint == fingerprint.lower())
    )
    if k is None:
        raise HTTPException(status_code=404, detail="Public key fingerprint not found in registry")
    return {
        "key": serialize_public_key(k),
        "charity": {
            "id": k.charity.id,
            "charityNumber": k.charity.charity_number,
            "name": k.charity.name,
            "registration80g": k.charity.registration_80g,
        },
    }


@router.get("/demo-sample")
def get_demo_sample(db: Session = Depends(get_db)):
    if not settings.seed_demo_data:
        raise HTTPException(status_code=404, detail="Demo samples disabled")
    rec = db.scalar(
        select(ReceiptRecord)
        .options(joinedload(ReceiptRecord.charity))
        .order_by(ReceiptRecord.id.asc())
        .limit(1)
    )
    if rec is None:
        raise HTTPException(status_code=404, detail="No demo receipt available")
    return {
        "charityName": rec.charity.name,
        "compactQr": rec.compact_qr,
        "envelope": {
            "format": "CR-ENV-v1",
            "payloadB64": rec.payload_b64,
            "signatureB64": rec.signature_b64,
            "keyFingerprint": rec.key_fingerprint,
            "charityNumber": rec.charity.charity_number,
        },
    }
