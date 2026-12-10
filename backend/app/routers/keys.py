import secrets
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session
from ..audit_utils import record_audit
from ..config import settings
from ..cpp_bridge import CppCoreError, cli_fingerprint, cli_keygen
from ..database import get_db
from ..models import CharityKey, User
from ..schemas import KeyGenerateRequest, KeyRegisterRequest, KeyRevokeRequest
from ..security import get_current_user, require_charity_user
from .registry import serialize_public_key

router = APIRouter(prefix="/api/keys", tags=["keys"])


@router.get("")
def list_my_keys(user: User = Depends(require_charity_user), db: Session = Depends(get_db)):
    keys = db.scalars(
        select(CharityKey)
        .where(CharityKey.charity_id == user.charity_id)
        .order_by(CharityKey.created_at.desc())
    ).all()
    return {"keys": [serialize_public_key(k) for k in keys]}


@router.post("/generate", status_code=status.HTTP_201_CREATED)
def generate_keypair(
    payload: KeyGenerateRequest,
    request: Request,
    user: User = Depends(require_charity_user),
    db: Session = Depends(get_db),
):
    active_key = db.scalar(
        select(CharityKey).where(CharityKey.charity_id == user.charity_id, CharityKey.status == "active")
    )
    if active_key is not None:
        raise HTTPException(
            status_code=409,
            detail="An active signing key already exists. Use Rotate Key to replace it safely.",
        )

    keys_dir = settings.resolved_keys_dir
    keys_dir.mkdir(parents=True, exist_ok=True)
    key_filename = f"{user.charity.charity_number}_{secrets.token_hex(8)}.key"
    key_path = keys_dir / key_filename

    try:
        res = cli_keygen(key_path, payload.passphrase)
    except CppCoreError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    key_row = CharityKey(
        charity_id=user.charity_id,
        public_key_b64=res["publicKeyB64"],
        fingerprint=res["fingerprint"],
        status="active",
        key_path=str(key_path),
    )
    db.add(key_row)
    db.commit()
    db.refresh(key_row)

    record_audit(
        db,
        event_type="KEY_GENERATED",
        actor_email=user.email,
        charity_number=user.charity.charity_number,
        key_fingerprint=key_row.fingerprint,
        details={"mode": "server-encrypted-argon2id"},
        ip_address=request.client.host if request.client else None,
    )
    return {"key": serialize_public_key(key_row)}


@router.post("/register", status_code=status.HTTP_201_CREATED)
def register_external_public_key(
    payload: KeyRegisterRequest,
    request: Request,
    user: User = Depends(require_charity_user),
    db: Session = Depends(get_db),
):
    active_key = db.scalar(
        select(CharityKey).where(CharityKey.charity_id == user.charity_id, CharityKey.status == "active")
    )
    if active_key is not None:
        raise HTTPException(
            status_code=409,
            detail="An active signing key already exists. Use Rotate Key or Revoke first.",
        )

    try:
        fp = cli_fingerprint(payload.public_key_b64.strip())
    except CppCoreError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    dup = db.scalar(select(CharityKey).where(CharityKey.fingerprint == fp))
    if dup:
        raise HTTPException(status_code=409, detail="This public key is already registered")

    key_row = CharityKey(
        charity_id=user.charity_id,
        public_key_b64=payload.public_key_b64.strip(),
        fingerprint=fp,
        status="active",
        key_path=None,
    )
    db.add(key_row)
    db.commit()
    db.refresh(key_row)

    record_audit(
        db,
        event_type="KEY_REGISTERED",
        actor_email=user.email,
        charity_number=user.charity.charity_number,
        key_fingerprint=fp,
        details={"mode": "external-public-key"},
        ip_address=request.client.host if request.client else None,
    )
    return {"key": serialize_public_key(key_row)}


@router.post("/{key_id}/rotate")
def rotate_key(
    key_id: int,
    payload: KeyGenerateRequest,
    request: Request,
    user: User = Depends(require_charity_user),
    db: Session = Depends(get_db),
):
    old_key = db.get(CharityKey, key_id)
    if old_key is None or old_key.charity_id != user.charity_id:
        raise HTTPException(status_code=404, detail="Key not found")
    if old_key.status != "active":
        raise HTTPException(status_code=400, detail="Only an active key can be rotated")

    keys_dir = settings.resolved_keys_dir
    keys_dir.mkdir(parents=True, exist_ok=True)
    key_filename = f"{user.charity.charity_number}_{secrets.token_hex(8)}.key"
    key_path = keys_dir / key_filename

    try:
        res = cli_keygen(key_path, payload.passphrase)
    except CppCoreError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    now = datetime.now(timezone.utc)
    old_key.status = "rotated"
    old_key.rotated_at = now

    new_key = CharityKey(
        charity_id=user.charity_id,
        public_key_b64=res["publicKeyB64"],
        fingerprint=res["fingerprint"],
        status="active",
        key_path=str(key_path),
    )
    db.add(new_key)
    db.commit()
    db.refresh(new_key)

    record_audit(
        db,
        event_type="KEY_ROTATED",
        actor_email=user.email,
        charity_number=user.charity.charity_number,
        key_fingerprint=new_key.fingerprint,
        details={"previousFingerprint": old_key.fingerprint},
        ip_address=request.client.host if request.client else None,
    )
    return {"newKey": serialize_public_key(new_key), "rotatedKey": serialize_public_key(old_key)}


@router.post("/{key_id}/revoke")
def revoke_key(
    key_id: int,
    payload: KeyRevokeRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    key_row = db.get(CharityKey, key_id)
    if key_row is None:
        raise HTTPException(status_code=404, detail="Key not found")
    if user.role != "admin" and key_row.charity_id != user.charity_id:
        raise HTTPException(status_code=403, detail="Not authorized to revoke this key")
    if key_row.status == "revoked":
        raise HTTPException(status_code=400, detail="Key is already revoked")

    key_row.status = "revoked"
    key_row.revoked_at = datetime.now(timezone.utc)
    key_row.revocation_reason = payload.reason.strip()
    db.commit()
    db.refresh(key_row)

    record_audit(
        db,
        event_type="KEY_REVOKED",
        actor_email=user.email,
        charity_number=key_row.charity.charity_number,
        key_fingerprint=key_row.fingerprint,
        details={"reason": key_row.revocation_reason},
        ip_address=request.client.host if request.client else None,
    )
    return {"key": serialize_public_key(key_row)}
