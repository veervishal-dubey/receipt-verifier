from datetime import datetime, timezone
from sqlalchemy import (
    BigInteger,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship
from .database import Base


def utcnow():
    return datetime.now(timezone.utc)


class Charity(Base):
    __tablename__ = "charities"

    id = Column(Integer, primary_key=True, index=True)
    charity_number = Column(String(64), unique=True, nullable=False, index=True)
    name = Column(String(200), nullable=False)
    registration_80g = Column(String(120), nullable=False)
    address = Column(String(300), nullable=False, default="")
    verified_status = Column(String(32), nullable=False, default="verified")
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    users = relationship("User", back_populates="charity")
    keys = relationship("CharityKey", back_populates="charity", order_by="CharityKey.created_at.desc()")
    receipts = relationship("ReceiptRecord", back_populates="charity", order_by="ReceiptRecord.created_at.desc()")


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    email = Column(String(200), unique=True, nullable=False, index=True)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(32), nullable=False, default="charity")  # "charity" | "admin"
    charity_id = Column(Integer, ForeignKey("charities.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    charity = relationship("Charity", back_populates="users")


class CharityKey(Base):
    __tablename__ = "charity_keys"

    id = Column(Integer, primary_key=True, index=True)
    charity_id = Column(Integer, ForeignKey("charities.id"), nullable=False, index=True)
    public_key_b64 = Column(String(128), nullable=False)
    fingerprint = Column(String(64), unique=True, nullable=False, index=True)
    status = Column(String(32), nullable=False, default="active")  # "active" | "rotated" | "revoked"
    # Stored only for server-generated encrypted keys; NEVER exposed in API responses.
    key_path = Column(String(512), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    rotated_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revocation_reason = Column(String(300), nullable=True)

    charity = relationship("Charity", back_populates="keys")
    receipts = relationship("ReceiptRecord", back_populates="signing_key")


class ReceiptRecord(Base):
    __tablename__ = "receipts"
    __table_args__ = (
        UniqueConstraint("charity_id", "receipt_number", name="uq_charity_receipt_number"),
    )

    id = Column(Integer, primary_key=True, index=True)
    charity_id = Column(Integer, ForeignKey("charities.id"), nullable=False, index=True)
    key_id = Column(Integer, ForeignKey("charity_keys.id"), nullable=False)
    receipt_number = Column(String(120), nullable=False, index=True)
    donor_name = Column(String(200), nullable=False)
    amount_paise = Column(BigInteger, nullable=False)
    donation_date = Column(String(10), nullable=False)
    financial_year = Column(String(7), nullable=False)
    section = Column(String(8), nullable=False)
    payload_b64 = Column(Text, nullable=False)
    signature_b64 = Column(String(128), nullable=False)
    key_fingerprint = Column(String(64), nullable=False, index=True)
    compact_qr = Column(Text, nullable=False)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)

    charity = relationship("Charity", back_populates="receipts")
    signing_key = relationship("CharityKey", back_populates="receipts")


class ClaimedReceipt(Base):
    """Claimed-ID Store per docs/threat-model.md (Adversaries A3 & A5).

    Stores ONLY a keyed HMAC-SHA256 hash of (charityNumber + '\\0' + receiptNumber)
    with an atomic UNIQUE constraint—never raw receipt numbers—to prevent
    both double-claims and offline dictionary enumeration if the DB leaks.
    """

    __tablename__ = "claimed_ids"

    id = Column(Integer, primary_key=True, index=True)
    claim_hash = Column(String(64), unique=True, nullable=False, index=True)
    financial_year = Column(String(7), nullable=False)
    section = Column(String(8), nullable=False)
    key_fingerprint = Column(String(64), nullable=False)
    claimed_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
    claimant_ref = Column(String(64), nullable=False, default="public-verifier")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    event_type = Column(String(64), nullable=False, index=True)
    actor_email = Column(String(200), nullable=True)
    charity_number = Column(String(64), nullable=True, index=True)
    key_fingerprint = Column(String(64), nullable=True)
    details_json = Column(Text, nullable=False, default="{}")
    ip_address = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=utcnow)
