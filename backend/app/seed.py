import secrets
from datetime import datetime, timezone
from pathlib import Path
from sqlalchemy import select
from sqlalchemy.orm import Session
from .config import settings
from .cpp_bridge import cli_keygen, cli_sign
from .models import AuditLog, Charity, CharityKey, ReceiptRecord, User
from .security import hash_password

DEMO_PASSPHRASE = "seva-demo-key-2026"
CIVIC_PASSPHRASE = "civic-demo-key-2026"


def seed_database(db: Session) -> None:
    if db.scalar(select(Charity).limit(1)) is not None:
        return

    keys_dir = settings.resolved_keys_dir
    keys_dir.mkdir(parents=True, exist_ok=True)

    # 1. Admin account
    admin = User(
        email="admin@unforged.in",
        password_hash=hash_password("AdminPassword123!"),
        role="admin",
        charity_id=None,
    )
    db.add(admin)

    # 2. Primary Demo Charity: Seva Foundation India (80G)
    seva = Charity(
        charity_number="AAATS1234F",
        name="Seva Foundation India",
        registration_80g="CIT(E)/DEL/80G/2026-27/4418",
        address="14 Janpath Marg, New Delhi 110001",
        verified_status="verified",
    )
    db.add(seva)
    db.flush()

    seva_user = User(
        email="treasurer@sevafoundation.org",
        password_hash=hash_password("DemoPassword123!"),
        role="charity",
        charity_id=seva.id,
    )
    db.add(seva_user)

    seva_key_path = keys_dir / f"AAATS1234F_seed_{secrets.token_hex(4)}.key"
    seva_kp = cli_keygen(seva_key_path, DEMO_PASSPHRASE)
    seva_key = CharityKey(
        charity_id=seva.id,
        public_key_b64=seva_kp["publicKeyB64"],
        fingerprint=seva_kp["fingerprint"],
        status="active",
        key_path=str(seva_key_path),
    )
    db.add(seva_key)
    db.flush()

    demo_receipts = [
        {
            "receiptNumber": "2026-0042",
            "donorName": "Priya Sharma",
            "amountPaise": 500000,
            "donationDate": "2026-11-30",
            "financialYear": "2026-27",
            "section": "80G",
        },
        {
            "receiptNumber": "2026-0043",
            "donorName": "Rohan Kulkarni",
            "amountPaise": 1250050,
            "donationDate": "2026-10-14",
            "financialYear": "2026-27",
            "section": "80G",
        },
        {
            "receiptNumber": "2026-0044",
            "donorName": "Meera Krishnan",
            "amountPaise": 2500000,
            "donationDate": "2026-08-19",
            "financialYear": "2026-27",
            "section": "80G",
        },
    ]

    for item in demo_receipts:
        struct = {"charityNumber": seva.charity_number, **item}
        signed = cli_sign(Path(seva_key.key_path), DEMO_PASSPHRASE, struct)
        db.add(
            ReceiptRecord(
                charity_id=seva.id,
                key_id=seva_key.id,
                receipt_number=item["receiptNumber"],
                donor_name=item["donorName"],
                amount_paise=item["amountPaise"],
                donation_date=item["donationDate"],
                financial_year=item["financialYear"],
                section=item["section"],
                payload_b64=signed["payloadB64"],
                signature_b64=signed["signatureB64"],
                key_fingerprint=signed["keyFingerprint"],
                compact_qr=signed["compactQr"],
            )
        )

    # 3. Second Demo Entity: Loktantra Civic Party (80GGC + rotated/revoked key history)
    civic = Charity(
        charity_number="AABAL9876K",
        name="Loktantra Civic Party",
        registration_80g="EC/80GGC/2025-26/0192",
        address="42 MG Road, Bengaluru 560001",
        verified_status="verified",
    )
    db.add(civic)
    db.flush()

    civic_user = User(
        email="accounts@loktantracivic.org",
        password_hash=hash_password("DemoPassword123!"),
        role="charity",
        charity_id=civic.id,
    )
    db.add(civic_user)

    old_key_path = keys_dir / f"AABAL9876K_revoked_{secrets.token_hex(4)}.key"
    old_kp = cli_keygen(old_key_path, CIVIC_PASSPHRASE)
    old_key = CharityKey(
        charity_id=civic.id,
        public_key_b64=old_kp["publicKeyB64"],
        fingerprint=old_kp["fingerprint"],
        status="revoked",
        key_path=str(old_key_path),
        revoked_at=datetime.now(timezone.utc),
        revocation_reason="Decommissioned during 2025 key hygiene audit",
    )
    db.add(old_key)

    new_key_path = keys_dir / f"AABAL9876K_active_{secrets.token_hex(4)}.key"
    new_kp = cli_keygen(new_key_path, CIVIC_PASSPHRASE)
    new_key = CharityKey(
        charity_id=civic.id,
        public_key_b64=new_kp["publicKeyB64"],
        fingerprint=new_kp["fingerprint"],
        status="active",
        key_path=str(new_key_path),
    )
    db.add(new_key)
    db.flush()

    civic_struct = {
        "charityNumber": civic.charity_number,
        "receiptNumber": "GGC-2026-0101",
        "donorName": "Ananya Deshmukh",
        "amountPaise": 1000000,
        "donationDate": "2026-09-05",
        "financialYear": "2026-27",
        "section": "80GGC",
    }
    civic_signed = cli_sign(Path(new_key.key_path), CIVIC_PASSPHRASE, civic_struct)
    db.add(
        ReceiptRecord(
            charity_id=civic.id,
            key_id=new_key.id,
            receipt_number=civic_struct["receiptNumber"],
            donor_name=civic_struct["donorName"],
            amount_paise=civic_struct["amountPaise"],
            donation_date=civic_struct["donationDate"],
            financial_year=civic_struct["financialYear"],
            section=civic_struct["section"],
            payload_b64=civic_signed["payloadB64"],
            signature_b64=civic_signed["signatureB64"],
            key_fingerprint=civic_signed["keyFingerprint"],
            compact_qr=civic_signed["compactQr"],
        )
    )

    db.add(
        AuditLog(
            event_type="CHARITY_REGISTERED",
            actor_email=seva_user.email,
            charity_number=seva.charity_number,
            key_fingerprint=seva_key.fingerprint,
            details_json='{"seeded":true,"receiptsSeeded":3}',
        )
    )
    db.add(
        AuditLog(
            event_type="KEY_REVOKED",
            actor_email="admin@unforged.in",
            charity_number=civic.charity_number,
            key_fingerprint=old_key.fingerprint,
            details_json='{"reason":"Decommissioned during 2025 key hygiene audit"}',
        )
    )
    db.commit()
