import datetime
import re
import unicodedata
from decimal import Decimal, InvalidOperation
from typing import Literal
from pydantic import BaseModel, Field, field_validator, model_validator


def _ensure_ascii(value: str, field_name: str) -> str:
    try:
        value.encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{field_name} must contain ASCII characters only") from exc
    return value


def _validate_fy(fy: str) -> str:
    _ensure_ascii(fy, "financialYear")
    if not re.fullmatch(r"\d{4}-\d{2}", fy):
        raise ValueError("financialYear must be in yyyy-yy format (e.g. 2026-27)")
    start = int(fy[:4])
    end = int(fy[5:])
    if end != (start + 1) % 100:
        raise ValueError("financialYear second year must follow the first (e.g. 2026-27)")
    return fy


def _validate_date(d: str) -> str:
    _ensure_ascii(d, "donationDate")
    if len(d) != 10 or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", d):
        raise ValueError("donationDate must be strictly YYYY-MM-DD (10 bytes)")
    try:
        datetime.date.fromisoformat(d)
    except ValueError as exc:
        raise ValueError(f"Invalid calendar date: {d}") from exc
    return d


def rupees_to_paise(amount_rupees: str | int | float | Decimal) -> int:
    """Exact decimal conversion from INR rupees string/number to integer paise."""
    try:
        dec = Decimal(str(amount_rupees).strip())
    except InvalidOperation as exc:
        raise ValueError("Invalid rupee amount format") from exc
    if not dec.is_finite() or dec <= 0:
        raise ValueError("Donation amount must be greater than zero")
    scaled = dec * Decimal(100)
    if scaled != scaled.to_integral_value():
        raise ValueError("Amount cannot have more than 2 decimal places (paise)")
    paise = int(scaled)
    if paise <= 0 or paise > 2**63 - 1:
        raise ValueError("Amount out of valid uint64 paise range")
    return paise


class CharityRegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=200)
    password: str = Field(..., min_length=8, max_length=128)
    charity_name: str = Field(..., min_length=2, max_length=200)
    charity_number: str = Field(..., min_length=4, max_length=32)
    registration_80g: str = Field(..., min_length=4, max_length=120)
    address: str = Field(default="", max_length=300)

    @field_validator("email")
    @classmethod
    def check_email(cls, v: str) -> str:
        v = v.strip().lower()
        if "@" not in v or "." not in v.split("@", 1)[1]:
            raise ValueError("Invalid email address")
        return v

    @field_validator("charity_number")
    @classmethod
    def check_charity_num(cls, v: str) -> str:
        v = v.strip().upper()
        _ensure_ascii(v, "charity_number")
        if not re.fullmatch(r"[A-Z0-9\-]+", v):
            raise ValueError("charity_number must be alphanumeric/hyphen ASCII")
        return v


class LoginRequest(BaseModel):
    email: str
    password: str


class AdminRegisterRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=200)
    password: str = Field(..., min_length=8, max_length=128)
    full_name: str = Field(default="", max_length=150)

    @field_validator("email")
    @classmethod
    def check_admin_email(cls, v: str) -> str:
        v = v.strip().lower()
        if "@" not in v or "." not in v.split("@", 1)[1]:
            raise ValueError("Invalid email address")
        return v


class KeyGenerateRequest(BaseModel):
    passphrase: str = Field(..., min_length=8, max_length=256)


class KeyRegisterRequest(BaseModel):
    public_key_b64: str = Field(..., min_length=40, max_length=64)


class KeyRevokeRequest(BaseModel):
    reason: str = Field(..., min_length=3, max_length=300)


class ReceiptIssueRequest(BaseModel):
    receipt_number: str = Field(..., min_length=1, max_length=64)
    donor_name: str = Field(..., min_length=1, max_length=200)
    amount_rupees: str | None = None
    amount_paise: int | None = None
    donation_date: str
    financial_year: str
    section: Literal["80G", "80GGC"]
    passphrase: str = Field(..., min_length=8, max_length=256)

    @field_validator("receipt_number")
    @classmethod
    def check_receipt_number(cls, v: str) -> str:
        v = v.strip()
        _ensure_ascii(v, "receipt_number")
        if not v:
            raise ValueError("receipt_number cannot be empty")
        return v

    @field_validator("donor_name")
    @classmethod
    def check_donor_name(cls, v: str) -> str:
        v = unicodedata.normalize("NFC", v.strip())
        if not v:
            raise ValueError("donor_name cannot be empty")
        return v

    @field_validator("donation_date")
    @classmethod
    def check_date(cls, v: str) -> str:
        return _validate_date(v.strip())

    @field_validator("financial_year")
    @classmethod
    def check_fy(cls, v: str) -> str:
        return _validate_fy(v.strip())

    @model_validator(mode="after")
    def validate_amount_and_fy(self):
        if self.amount_paise is not None:
            if self.amount_paise <= 0:
                raise ValueError("amount_paise must be greater than zero")
        elif self.amount_rupees is not None:
            self.amount_paise = rupees_to_paise(self.amount_rupees)
        else:
            raise ValueError("Either amount_rupees or amount_paise is required")

        # Indian Financial Year consistency check (April 1 of start year to March 31 of next year)
        d = datetime.date.fromisoformat(self.donation_date)
        fy_start_year = int(self.financial_year[:4])
        fy_start = datetime.date(fy_start_year, 4, 1)
        fy_end = datetime.date(fy_start_year + 1, 3, 31)
        if not (fy_start <= d <= fy_end):
            raise ValueError(
                f"donation_date {self.donation_date} falls outside Indian FY {self.financial_year} "
                f"({fy_start.isoformat()} to {fy_end.isoformat()})"
            )
        return self


class VerifyInputRequest(BaseModel):
    compact_qr: str | None = None
    payload_b64: str | None = None
    signature_b64: str | None = None
    key_fingerprint: str | None = None
    envelope: dict | None = None

    @model_validator(mode="after")
    def check_has_payload(self):
        if self.envelope:
            self.payload_b64 = self.envelope.get("payloadB64") or self.payload_b64
            self.signature_b64 = self.envelope.get("signatureB64") or self.signature_b64
            self.key_fingerprint = self.envelope.get("keyFingerprint") or self.key_fingerprint
        if not self.compact_qr and not (self.payload_b64 and self.signature_b64):
            raise ValueError("Provide either compact_qr, envelope, or both payload_b64 and signature_b64")
        return self


class ClaimRequest(VerifyInputRequest):
    claimant_ref: str = Field(default="public-verifier", max_length=64)
