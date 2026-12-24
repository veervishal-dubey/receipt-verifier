import base64
import io
from pathlib import Path
import qrcode
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session, joinedload
from ..audit_utils import record_audit
from ..cpp_bridge import CppCoreError, cli_sign
from ..database import get_db
from ..models import CharityKey, ReceiptRecord, User
from ..pdf_gen import build_receipt_pdf
from ..schemas import ReceiptIssueRequest
from ..security import require_charity_user

router = APIRouter(prefix="/api/receipts", tags=["receipts"])


def _make_qr_png_bytes(compact_qr: str) -> bytes:
    qr = qrcode.QRCode(version=None, error_correction=qrcode.constants.ERROR_CORRECT_M, box_size=8, border=2)
    qr.add_data(compact_qr)
    qr.make(fit=True)
    img = qr.make_image(fill_color="#0F3D2E", back_color="white").convert("RGB")
    buf = io.BytesIO()
    img.save(buf, format="PNG")
    return buf.getvalue()


def serialize_receipt(rec: ReceiptRecord, include_qr_png: bool = False) -> dict:
    charity = rec.charity
    out = {
        "id": rec.id,
        "charityNumber": charity.charity_number,
        "charityName": charity.name,
        "registration80g": charity.registration_80g,
        "receiptNumber": rec.receipt_number,
        "donorName": rec.donor_name,
        "amountPaise": rec.amount_paise,
        "donationDate": rec.donation_date,
        "financialYear": rec.financial_year,
        "section": rec.section,
        "payloadB64": rec.payload_b64,
        "signatureB64": rec.signature_b64,
        "keyFingerprint": rec.key_fingerprint,
        "compactQr": rec.compact_qr,
        "envelope": {
            "format": "CR-ENV-v1",
            "payloadB64": rec.payload_b64,
            "signatureB64": rec.signature_b64,
            "keyFingerprint": rec.key_fingerprint,
            "charityNumber": charity.charity_number,
        },
        "createdAt": rec.created_at.isoformat() if rec.created_at else None,
    }
    if include_qr_png:
        out["qrPngB64"] = base64.b64encode(_make_qr_png_bytes(rec.compact_qr)).decode("ascii")
    return out


@router.post("", status_code=status.HTTP_201_CREATED)
def issue_receipt(
    payload: ReceiptIssueRequest,
    request: Request,
    user: User = Depends(require_charity_user),
    db: Session = Depends(get_db),
):
    active_key = db.scalar(
        select(CharityKey).where(CharityKey.charity_id == user.charity_id, CharityKey.status == "active")
    )
    if active_key is None:
        raise HTTPException(
            status_code=400,
            detail="No active signing key found. Generate a signing key in the dashboard first.",
        )
    if not active_key.key_path:
        raise HTTPException(
            status_code=400,
            detail="Active key is externally managed (public-key-only). Sign offline using receipt_cli.",
        )

    dup = db.scalar(
        select(ReceiptRecord).where(
            ReceiptRecord.charity_id == user.charity_id,
            ReceiptRecord.receipt_number == payload.receipt_number,
        )
    )
    if dup is not None:
        raise HTTPException(
            status_code=409,
            detail=f"Receipt number '{payload.receipt_number}' has already been issued by this charity.",
        )

    receipt_struct = {
        "charityNumber": user.charity.charity_number,
        "receiptNumber": payload.receipt_number,
        "donorName": payload.donor_name,
        "amountPaise": payload.amount_paise,
        "donationDate": payload.donation_date,
        "financialYear": payload.financial_year,
        "section": payload.section,
    }

    try:
        signed = cli_sign(Path(active_key.key_path), payload.passphrase, receipt_struct)
    except CppCoreError as exc:
        msg = str(exc)
        status_code = 401 if "passphrase" in msg.lower() else 400
        raise HTTPException(status_code=status_code, detail=msg) from exc

    rec = ReceiptRecord(
        charity_id=user.charity_id,
        key_id=active_key.id,
        receipt_number=payload.receipt_number,
        donor_name=payload.donor_name,
        amount_paise=payload.amount_paise,
        donation_date=payload.donation_date,
        financial_year=payload.financial_year,
        section=payload.section,
        payload_b64=signed["payloadB64"],
        signature_b64=signed["signatureB64"],
        key_fingerprint=signed["keyFingerprint"],
        compact_qr=signed["compactQr"],
    )
    db.add(rec)
    db.commit()
    db.refresh(rec)

    record_audit(
        db,
        event_type="RECEIPT_ISSUED",
        actor_email=user.email,
        charity_number=user.charity.charity_number,
        key_fingerprint=active_key.fingerprint,
        details={
            "receiptNumber": rec.receipt_number,
            "amountPaise": rec.amount_paise,
            "section": rec.section,
            "financialYear": rec.financial_year,
        },
        ip_address=request.client.host if request.client else None,
    )

    return {"receipt": serialize_receipt(rec, include_qr_png=True)}


@router.get("")
def list_receipts(user: User = Depends(require_charity_user), db: Session = Depends(get_db)):
    rows = db.scalars(
        select(ReceiptRecord)
        .options(joinedload(ReceiptRecord.charity))
        .where(ReceiptRecord.charity_id == user.charity_id)
        .order_by(ReceiptRecord.created_at.desc())
    ).all()
    return {"receipts": [serialize_receipt(r, include_qr_png=False) for r in rows]}


@router.get("/{receipt_id}")
def get_receipt(receipt_id: int, user: User = Depends(require_charity_user), db: Session = Depends(get_db)):
    rec = db.scalar(
        select(ReceiptRecord)
        .options(joinedload(ReceiptRecord.charity))
        .where(ReceiptRecord.id == receipt_id)
    )
    if rec is None or rec.charity_id != user.charity_id:
        raise HTTPException(status_code=404, detail="Receipt not found")
    return {"receipt": serialize_receipt(rec, include_qr_png=True)}


@router.get("/{receipt_id}/pdf")
def download_receipt_pdf(receipt_id: int, user: User = Depends(require_charity_user), db: Session = Depends(get_db)):
    rec = db.scalar(
        select(ReceiptRecord)
        .options(joinedload(ReceiptRecord.charity))
        .where(ReceiptRecord.id == receipt_id)
    )
    if rec is None or rec.charity_id != user.charity_id:
        raise HTTPException(status_code=404, detail="Receipt not found")

    pdf_bytes = build_receipt_pdf(
        charity_name=rec.charity.name,
        charity_number=rec.charity.charity_number,
        registration_80g=rec.charity.registration_80g,
        charity_address=rec.charity.address,
        receipt_number=rec.receipt_number,
        donor_name=rec.donor_name,
        amount_paise=rec.amount_paise,
        donation_date=rec.donation_date,
        financial_year=rec.financial_year,
        section=rec.section,
        key_fingerprint=rec.key_fingerprint,
        compact_qr=rec.compact_qr,
        payload_b64=rec.payload_b64,
        signature_b64=rec.signature_b64,
    )
    filename = f"receipt_{rec.charity.charity_number}_{rec.receipt_number}.pdf".replace(" ", "_")
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/{receipt_id}/qr.png")
def download_receipt_qr(receipt_id: int, user: User = Depends(require_charity_user), db: Session = Depends(get_db)):
    rec = db.scalar(select(ReceiptRecord).where(ReceiptRecord.id == receipt_id))
    if rec is None or rec.charity_id != user.charity_id:
        raise HTTPException(status_code=404, detail="Receipt not found")
    return Response(content=_make_qr_png_bytes(rec.compact_qr), media_type="image/png")
