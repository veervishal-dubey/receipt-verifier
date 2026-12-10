import base64
import os
import struct
import tempfile
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

# Configure isolated temp DB and key directory before importing app
_tmp_dir = tempfile.TemporaryDirectory()
os.environ["DATABASE_URL"] = f"sqlite:///{Path(_tmp_dir.name) / 'test_unforged.db'}"
os.environ["KEYS_DIR"] = str(Path(_tmp_dir.name) / "keys")
os.environ["SEED_DEMO_DATA"] = "true"
os.environ["JWT_SECRET"] = "test-jwt-secret-32-bytes-minimum-1234"
os.environ["CLAIM_HMAC_KEY"] = "test-hmac-secret-32-bytes-minimum-1234"

from app.database import SessionLocal  # noqa: E402
from app.main import app  # noqa: E402
from app.models import AuditLog, ClaimedReceipt  # noqa: E402
from sqlalchemy import select  # noqa: E402


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def _tamper_cr_v1_payload(payload_b64: str, field_index: int, mutator) -> str:
    """Decodes CR-v1 binary bytes, mutates one of the 7 fields, and re-encodes raw bytes without re-signing."""
    raw = bytearray(base64.b64decode(payload_b64))
    assert raw[:5] == b"CR-v1"
    pos = 5
    fields = []
    for idx in range(7):
        if idx == 3:
            val = struct.unpack(">Q", raw[pos : pos + 8])[0]
            pos += 8
            fields.append(val)
        else:
            slen = struct.unpack(">I", raw[pos : pos + 4])[0]
            pos += 4
            sval = raw[pos : pos + slen]
            pos += slen
            fields.append(sval)
    assert pos == len(raw)

    fields[field_index] = mutator(fields[field_index])

    out = bytearray(b"CR-v1")
    for idx, val in enumerate(fields):
        if idx == 3:
            out.extend(struct.pack(">Q", val))
        else:
            out.extend(struct.pack(">I", len(val)))
            out.extend(val)
    return base64.b64encode(bytes(out)).decode("ascii")


def _get_admin_headers(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/auth/admin/login",
        json={"email": "admin@unforged.in", "password": "AdminPassword123!"},
    )
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['accessToken']}"}


def test_health_and_seeded_registry(client: TestClient):
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.json()["cliAvailable"] is True

    reg = client.get("/api/registry/charities")
    assert reg.status_code == 200
    charities = reg.json()["charities"]
    assert len(charities) >= 2
    for ch in charities:
        for k in ch["keys"]:
            assert "key_path" not in k
            assert "secretKey" not in k


def test_admin_rbac_and_registration(client: TestClient):
    demo = client.get("/api/registry/demo-sample").json()

    # 1. Unauthenticated verify & claim MUST be rejected (401)
    assert client.post("/api/verify", json={"compact_qr": demo["compactQr"]}).status_code == 401
    assert client.post("/api/claims", json={"compact_qr": demo["compactQr"]}).status_code == 401
    assert client.post("/api/claims/status", json={"compact_qr": demo["compactQr"]}).status_code == 401

    # 2. Charity account cannot verify/claim (403) and cannot use admin login (403)
    charity_login = client.post(
        "/api/auth/login",
        json={"email": "treasurer@sevafoundation.org", "password": "DemoPassword123!"},
    )
    assert charity_login.status_code == 200
    charity_headers = {"Authorization": f"Bearer {charity_login.json()['accessToken']}"}

    assert client.post("/api/verify", json={"compact_qr": demo["compactQr"]}, headers=charity_headers).status_code == 403
    assert client.post("/api/claims", json={"compact_qr": demo["compactQr"]}, headers=charity_headers).status_code == 403
    assert (
        client.post(
            "/api/auth/admin/login",
            json={"email": "treasurer@sevafoundation.org", "password": "DemoPassword123!"},
        ).status_code
        == 403
    )

    # 3. Register a new Admin account via /api/auth/admin/register
    adm_reg = client.post(
        "/api/auth/admin/register",
        json={
            "email": "officer.verma@incometax.gov.in",
            "password": "AdminStrongPass99!",
            "full_name": "Officer Verma",
        },
    )
    assert adm_reg.status_code == 201
    assert adm_reg.json()["user"]["role"] == "admin"
    adm_headers = {"Authorization": f"Bearer {adm_reg.json()['accessToken']}"}

    # 4. Admin cannot login via charity login (403) and cannot access charity issuance endpoints (403)
    assert (
        client.post(
            "/api/auth/login",
            json={"email": "officer.verma@incometax.gov.in", "password": "AdminStrongPass99!"},
        ).status_code
        == 403
    )
    assert client.post("/api/keys/generate", json={"passphrase": "pass-12345"}, headers=adm_headers).status_code == 403
    assert client.get("/api/receipts", headers=adm_headers).status_code == 403

    # 5. Admin CAN verify the seeded demo receipt
    v_res = client.post("/api/verify", json={"compact_qr": demo["compactQr"]}, headers=adm_headers)
    assert v_res.status_code == 200
    assert v_res.json()["valid"] is True


def test_charity_register_keygen_issue_pdf_and_security(client: TestClient):
    admin_headers = _get_admin_headers(client)

    # 1. Register a brand new charity
    reg_res = client.post(
        "/api/auth/register",
        json={
            "email": "finance@akshaypatra-test.org",
            "password": "StrongPassword99!",
            "charity_name": "Akshay Test Foundation",
            "charity_number": "AAATA9999Z",
            "registration_80g": "CIT(E)/BLR/80G/2026-27/9001",
            "address": "Bengaluru, KA",
        },
    )
    assert reg_res.status_code == 201
    token = reg_res.json()["accessToken"]
    headers = {"Authorization": f"Bearer {token}"}

    # 2. Generate keypair
    key_res = client.post("/api/keys/generate", json={"passphrase": "charity-secret-pass"}, headers=headers)
    assert key_res.status_code == 201
    key_obj = key_res.json()["key"]
    assert len(key_obj["fingerprint"]) == 64
    assert "key_path" not in key_obj
    assert "keyPath" not in key_obj

    # 3. Wrong passphrase rejected
    bad_issue = client.post(
        "/api/receipts",
        json={
            "receipt_number": "AK-2026-001",
            "donor_name": "Vikram Rao",
            "amount_rupees": "2500.50",
            "donation_date": "2026-07-15",
            "financial_year": "2026-27",
            "section": "80G",
            "passphrase": "wrong-passphrase-123",
        },
        headers=headers,
    )
    assert bad_issue.status_code == 401

    # 4. Input validation checks (mirroring encodeReceipt + calendar checks)
    bad_section = client.post(
        "/api/receipts",
        json={
            "receipt_number": "AK-2026-001",
            "donor_name": "Vikram Rao",
            "amount_rupees": "2500.50",
            "donation_date": "2026-07-15",
            "financial_year": "2026-27",
            "section": "80D",
            "passphrase": "charity-secret-pass",
        },
        headers=headers,
    )
    assert bad_section.status_code == 422

    bad_date = client.post(
        "/api/receipts",
        json={
            "receipt_number": "AK-2026-001",
            "donor_name": "Vikram Rao",
            "amount_rupees": "2500.50",
            "donation_date": "2026-02-30",
            "financial_year": "2026-27",
            "section": "80G",
            "passphrase": "charity-secret-pass",
        },
        headers=headers,
    )
    assert bad_date.status_code == 422

    # 5. Valid issue (amount converted exactly to 250050 paise)
    issue_res = client.post(
        "/api/receipts",
        json={
            "receipt_number": "AK-2026-001",
            "donor_name": "Vikram Rao",
            "amount_rupees": "2500.50",
            "donation_date": "2026-07-15",
            "financial_year": "2026-27",
            "section": "80G",
            "passphrase": "charity-secret-pass",
        },
        headers=headers,
    )
    assert issue_res.status_code == 201
    receipt_data = issue_res.json()["receipt"]
    assert receipt_data["amountPaise"] == 250050
    receipt_id = receipt_data["id"]

    # 6. Download PDF & QR PNG
    pdf_res = client.get(f"/api/receipts/{receipt_id}/pdf", headers=headers)
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content[:5] == b"%PDF-"

    qr_res = client.get(f"/api/receipts/{receipt_id}/qr.png", headers=headers)
    assert qr_res.status_code == 200
    assert qr_res.content[:4] == b"\x89PNG"

    # 7. Admin verify (envelope & compact QR)
    v_env = client.post("/api/verify", json={"envelope": receipt_data["envelope"]}, headers=admin_headers)
    assert v_env.status_code == 200
    assert v_env.json()["valid"] is True
    assert v_env.json()["receipt"]["amountPaise"] == 250050

    v_qr = client.post("/api/verify", json={"compact_qr": receipt_data["compactQr"]}, headers=admin_headers)
    assert v_qr.status_code == 200
    assert v_qr.json()["valid"] is True

    # 8. Tamper all 7 fields individually and verify API rejects every one
    mutations = [
        (0, lambda _: b"AAATA9999X"),       # charityNumber
        (1, lambda _: b"AK-2026-002"),      # receiptNumber
        (2, lambda _: b"Vikram Tampered"),  # donorName
        (3, lambda amt: amt + 1),           # amountPaise
        (4, lambda _: b"2026-07-16"),       # donationDate
        (5, lambda _: b"2025-26"),          # financialYear
        (6, lambda _: b"80GGC"),            # section
    ]
    for field_idx, mut in mutations:
        tampered_payload = _tamper_cr_v1_payload(receipt_data["payloadB64"], field_idx, mut)
        tv = client.post(
            "/api/verify",
            json={
                "payload_b64": tampered_payload,
                "signature_b64": receipt_data["signatureB64"],
                "key_fingerprint": receipt_data["keyFingerprint"],
            },
            headers=admin_headers,
        )
        assert tv.status_code == 200
        assert tv.json()["valid"] is False

    # 9. Tamper signature bit
    sig_bytes = bytearray(base64.b64decode(receipt_data["signatureB64"]))
    sig_bytes[0] ^= 0x01
    bad_sig_b64 = base64.b64encode(bytes(sig_bytes)).decode("ascii")
    sv = client.post(
        "/api/verify",
        json={
            "payload_b64": receipt_data["payloadB64"],
            "signature_b64": bad_sig_b64,
            "key_fingerprint": receipt_data["keyFingerprint"],
        },
        headers=admin_headers,
    )
    assert sv.status_code == 200
    assert sv.json()["valid"] is False

    # 10. Claimed-ID store (Admin only): 1st claim succeeds, 2nd claim rejected (409)
    c1 = client.post("/api/claims", json={"compact_qr": receipt_data["compactQr"]}, headers=admin_headers)
    assert c1.status_code == 201
    assert c1.json()["claimed"] is True

    c2 = client.post("/api/claims", json={"compact_qr": receipt_data["compactQr"]}, headers=admin_headers)
    assert c2.status_code == 409
    assert c2.json()["detail"]["code"] == "ALREADY_CLAIMED"

    # Verify Claimed-ID store does not store raw receipt_number
    with SessionLocal() as db:
        claims = db.scalars(select(ClaimedReceipt)).all()
        assert len(claims) == 1
        assert len(claims[0].claim_hash) == 64
        logs = db.scalars(select(AuditLog)).all()
        for log in logs:
            assert "charity-secret-pass" not in (log.details_json or "")


def test_wrong_key_substitution_and_revoked_key_rejected(client: TestClient):
    admin_headers = _get_admin_headers(client)

    # Login as seeded Seva Foundation India
    login_res = client.post(
        "/api/auth/login",
        json={"email": "treasurer@sevafoundation.org", "password": "DemoPassword123!"},
    )
    assert login_res.status_code == 200
    seva_headers = {"Authorization": f"Bearer {login_res.json()['accessToken']}"}

    seva_receipts = client.get("/api/receipts", headers=seva_headers).json()["receipts"]
    seva_r = seva_receipts[0]

    # Login as Loktantra Civic Party and verify its key cannot validate Seva's receipt
    civic_login = client.post(
        "/api/auth/login",
        json={"email": "accounts@loktantracivic.org", "password": "DemoPassword123!"},
    )
    civic_headers = {"Authorization": f"Bearer {civic_login.json()['accessToken']}"}
    civic_keys = client.get("/api/keys", headers=civic_headers).json()["keys"]
    civic_active_fp = next(k["fingerprint"] for k in civic_keys if k["status"] == "active")

    wrong_fp_res = client.post(
        "/api/verify",
        json={
            "payload_b64": seva_r["payloadB64"],
            "signature_b64": seva_r["signatureB64"],
            "key_fingerprint": civic_active_fp,
        },
        headers=admin_headers,
    )
    assert wrong_fp_res.status_code == 200
    assert wrong_fp_res.json()["valid"] is False

    # Test key rotation + revocation
    reg2 = client.post(
        "/api/auth/register",
        json={
            "email": "revoke@testcharity.org",
            "password": "StrongPassword99!",
            "charity_name": "Revoke Test Charity",
            "charity_number": "AAATR1111R",
            "registration_80g": "CIT(E)/MUM/80G/2026-27/777",
        },
    )
    h2 = {"Authorization": f"Bearer {reg2.json()['accessToken']}"}
    k2 = client.post("/api/keys/generate", json={"passphrase": "pass-one-1234"}, headers=h2).json()["key"]
    r2 = client.post(
        "/api/receipts",
        json={
            "receipt_number": "REV-001",
            "donor_name": "Kiran Patel",
            "amount_rupees": "1000",
            "donation_date": "2026-05-10",
            "financial_year": "2026-27",
            "section": "80G",
            "passphrase": "pass-one-1234",
        },
        headers=h2,
    ).json()["receipt"]

    # Rotate key -> receipt still verifies as valid (historical rotated key)
    rot_res = client.post(
        f"/api/keys/{k2['id']}/rotate",
        json={"passphrase": "pass-two-1234"},
        headers=h2,
    )
    assert rot_res.status_code == 200
    v_rotated = client.post("/api/verify", json={"compact_qr": r2["compactQr"]}, headers=admin_headers).json()
    assert v_rotated["valid"] is True
    assert v_rotated["key"]["status"] == "rotated"

    # Now revoke the old key -> verification MUST reject with REVOKED reason
    rev_res = client.post(
        f"/api/keys/{k2['id']}/revoke",
        json={"reason": "Key suspected compromised"},
        headers=h2,
    )
    assert rev_res.status_code == 200
    v_revoked = client.post("/api/verify", json={"compact_qr": r2["compactQr"]}, headers=admin_headers).json()
    assert v_revoked["valid"] is False
    assert "REVOKED" in v_revoked["reason"]
