# Unforged — Receipt Verifier (`CR-v1`)

Offline-verifiable, tamper-evident cryptographic donation receipts for Section **80G** and **80GGC** tax deductions in India, powered by a native **C++17 + libsodium (Ed25519 / RFC 8032)** cryptographic core, a **FastAPI** REST backend, and a **React + TypeScript + Tailwind CSS** web application.

---

## Why This Exists

Donation receipts used to claim Section 80G and 80GGC income-tax deductions are routinely issued as static PDFs. Because PDFs carry no cryptographic proof of origin, altered or fabricated receipts look visually identical to genuine ones, and a single genuine receipt can be reused across multiple tax filings.

**Unforged** solves this end-to-end:
1. **Ed25519 Digital Signatures & `CR-v1` Canonical Binary Format (`src/receipt.cpp`, `src/verify.cpp`, `src/keys.cpp`):** Every receipt is serialized deterministically and signed in native C++ using `libsodium`. Any single-bit change to any of the 7 receipt fields or the 64-byte signature fails verification.
2. **Strict C++ Decoder & Transport Envelopes (`src/decoder.cpp`, `src/envelope.cpp`, `src/cli.cpp`):** Bounds-checked binary parser (`decodeReceipt()`), canonical JSON envelope (`CR-ENV-v1`), and compact QR format (`CR1.<payload>.<sig>.<fingerprint>`).
3. **Trusted Public-Key Registry:** Verifiers always pin the charity's 32-byte Ed25519 public key from the registry—never trusting keys bundled inside an unverified receipt—and reject revoked keys.
4. **Encrypted Keys at Rest:** Charity Ed25519 secret keys are encrypted using **Argon2id (`crypto_pwhash`) + XSalsa20-Poly1305 (`crypto_secretbox`)** outside the repository with owner-only (`0600`) permissions, and wiped from process memory via `sodium_memzero()`.
5. **Keyed-HMAC Claimed-ID Store:** Records a keyed HMAC-SHA256 of `(charityNumber, receiptNumber)` with an atomic `UNIQUE` database constraint so duplicate claims of an unmodified receipt are rejected without leaking raw receipt numbers.

---

## Architecture

```text
+-----------------------------------+
|  React + TypeScript + Tailwind    |
|  - Landing & Problem Overview     |
|  - Public Verifier + QR Scanner   |
|  - Interactive Tamper Lab         |
|  - Public Charity Key Registry    |
|  - Charity Dashboard & PDF View   |
+-----------------+-----------------+
                  | REST / JSON / PDF (Vite proxy -> /api)
                  v
+-----------------------------------+       stdin JSON        +--------------------------+
|  FastAPI Backend (Python)         | ----------------------> |  C++17 build/receipt_cli |
|  - JWT Auth (charity / admin)     | <---------------------- |  - receipt.cpp (CR-v1)   |
|  - Public Key Registry            |       stdout JSON       |  - verify.cpp (Ed25519)  |
|  - ReportLab PDF + QR Generator   |                         |  - keys.cpp (Argon2id)   |
|  - HMAC Claimed-ID Store (UNIQUE) |                         |  - decoder.cpp / cli.cpp |
|  - Rate Limiter & Audit Log       |                         +--------------------------+
+-----------------+-----------------+                                     |
                  |                                                       v
                  v                                           ~/.config/receipt-verifier/
         SQLite / PostgreSQL                                  unforged-keys/*.key (0600)
```

---

## Repository Structure

```text
unforged/
├── Makefile                   # Builds C++ CLI, demo, and all 4 C++ test binaries
├── docker-compose.yml         # Full-stack PostgreSQL + FastAPI + Nginx/React setup
├── docs/
│   ├── receipt-format.md      # CR-v1 binary wire specification
│   ├── envelope-format.md     # CR-ENV-v1 JSON & CR1 compact QR specification
│   ├── threat-model.md        # Adversary profiles (A1–A6) & test traceability
│   └── report.md              # Cryptography AAT technical report
├── src/
│   ├── receipt.hpp / .cpp     # Unchanged CR-v1 canonical binary encoder
│   ├── verify.hpp / .cpp      # Unchanged Ed25519 verifyReceipt() core
│   ├── keys.hpp / .cpp        # Unchanged Argon2id + secretbox key encryption
│   ├── decoder.hpp / .cpp     # Strict bounds-checked CR-v1 decoder, Base64/url, SHA-256 fp
│   ├── envelope.hpp / .cpp    # CR1 compact QR parser & encoder
│   ├── json_min.hpp           # Dependency-free strict JSON parser/serializer
│   ├── cli.cpp                # Native C++ CLI (`receipt_cli`) reading JSON via stdin
│   └── main.cpp               # Original Ed25519 PoC demo
├── tests/
│   ├── testEncoding.cpp       # CR-v1 wire layout & validation tests
│   ├── testVerify.cpp         # Valid, wrong-key, and 7-field tamper tests (11/11)
│   ├── testKeys.cpp           # Encrypted key round-trip & overwrite guard tests (10/10)
│   └── testDecoder.cpp        # Decoder round-trip, truncation, T-06, T-08, QR tests (14/14)
├── backend/
│   ├── .env.example
│   ├── requirements.txt
│   ├── pyproject.toml
│   ├── Dockerfile
│   ├── app/
│   │   ├── main.py            # FastAPI entrypoint, CORS, rate limiting, lifespan seeding
│   │   ├── config.py          # Settings
│   │   ├── database.py        # SQLAlchemy engine & session
│   │   ├── models.py          # User, Charity, CharityKey, ReceiptRecord, ClaimedReceipt, AuditLog
│   │   ├── schemas.py         # Strict Pydantic validation + INR rupees -> paise Decimal conversion
│   │   ├── security.py        # PBKDF2 passwords, JWT, Claimed-ID HMAC-SHA256
│   │   ├── cpp_bridge.py      # Subprocess stdin/stdout bridge to build/receipt_cli
│   │   ├── pdf_gen.py         # ReportLab PDF receipt + embedded CR1 QR code
│   │   ├── seed.py            # Seeded demo charities & signed receipts
│   │   └── routers/           # auth.py, keys.py, registry.py, receipts.py, verify.py, audit.py
│   └── tests/
│       └── test_api.py        # End-to-end API, tamper, wrong-key, revoke & double-claim tests
└── frontend/
    ├── package.json
    ├── vite.config.ts
    ├── Dockerfile / nginx.conf
    └── src/                   # React + TypeScript + Tailwind pages & components
```

---

## Prerequisites

- **C++17 compiler** (`g++` or `clang++`) + **`libsodium`** (`brew install libsodium` on macOS, or `libsodium-dev` on Debian/Ubuntu)
- **Python 3.11+** (tested on Python 3.14)
- **Node.js 20+** and `npm`

---

## Quick Start (Local Development)

### 1. Build & Test the C++ Core
```bash
make all
make test
```
This builds `build/receipt_cli`, `build/receipt_demo`, and runs all 4 C++ test suites (`test_encoding`, `test_verify`, `test_keys`, `test_decoder`).

### 2. Set Up & Run the FastAPI Backend
```bash
cd backend
cp .env.example .env
python3 -m venv .venv
source .venv/bin/activate
pip install --prefer-binary -r requirements.txt
pytest -v
uvicorn app.main:app --reload --port 8000
```
The API will start at `http://127.0.0.1:8000` (Swagger docs at `http://127.0.0.1:8000/docs`) and automatically seed the SQLite database (`backend/data/unforged.db`) with demo charities and receipts.

### 3. Run the React Frontend
In a second terminal:
```bash
cd frontend
npm install
npm run dev
```
Open **`http://localhost:5173`** in your browser.

### Optional: Run Everything with Docker Compose (PostgreSQL + Backend + Frontend)
```bash
docker compose up --build
```
Then open **`http://localhost:8080`**.

---

## Seeded Demo Credentials & Full Walkthrough

1. **Admin Verification, Tamper Test & Claiming (Admin Login Required):**
   - Go to `/admin/login` (or register a new verifier at `/admin/register`) and click **Fill Demo Admin** (`admin@unforged.in` / `AdminPassword123!`).
   - On `/verify`, click **Load Demo Signed Receipt** -> **Verify Signature & Check Claims** -> shows **VALID RECEIPT** (`Seva Foundation India`, `₹5,000.00`).
   - Click **Open Tamper Lab**, change `Amount (Paise)` from `500000` to `500001` (or change `Donor Name`), and click **Re-encode Tampered CR-v1 & Verify** -> shows **INVALID RECEIPT**.
   - Reload the genuine demo receipt and click **Claim Tax Deduction** -> succeeds! Click **Attempt Duplicate Claim** -> rejected (`409 Conflict`, duplicate claim).
   - Note: Admin accounts can **only** verify receipts and claim tax deductions (and cannot issue charity receipts or manage charity keys).
2. **Charity Portal Login & PDF/QR Issuance:**
   - Go to `/login` and click **Fill Demo** (`treasurer@sevafoundation.org` / `DemoPassword123!`).
   - In **Issue Receipt**, fill out the 7 fields and enter the demo signing key passphrase **`seva-demo-key-2026`**.
   - Click **Download PDF with QR** or **JSON Envelope**, then verify/claim it while signed in as Admin on `/verify`.
3. **Second Seeded Entity (80GGC & Revoked Key Example):**
   - Check `/registry` for **Loktantra Civic Party (`AABAL9876K`)**, which demonstrates both an `ACTIVE` key and a `REVOKED` historical key.

---

## Offline Verification via C++ CLI

Anyone with `build/receipt_cli` and a charity's 32-byte Base64 public key from `/registry` can verify a receipt completely offline:

```bash
./build/receipt_cli verify <<'EOF'
{
  "compactQr": "CR1.<payload_b64u>.<sig_b64u>.<fingerprint>",
  "publicKeyB64": "<32-byte-base64-public-key>"
}
EOF
```

---

## REST API Reference

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | Health check & `receipt_cli` availability |
| `POST` | `/api/auth/register` | Public | Register a new charity + treasurer user |
| `POST` | `/api/auth/login` | Public | Authenticate charity user & issue JWT |
| `POST` | `/api/auth/admin/register` | Public | Register a new Admin (verifier/claimant) account |
| `POST` | `/api/auth/admin/login` | Public | Authenticate Admin user & issue JWT |
| `GET` | `/api/auth/me` | Bearer | Current user & role profile |
| `GET` | `/api/registry/charities` | Public | Searchable charity & public-key registry |
| `GET` | `/api/registry/keys/{fp}` | Public | Lookup public key by SHA-256 fingerprint |
| `GET` | `/api/keys` | Charity | List charity's keys (`active`/`rotated`/`revoked`) |
| `POST` | `/api/keys/generate` | Charity | Generate Argon2id-encrypted Ed25519 keypair |
| `POST` | `/api/keys/register` | Charity | Register external Ed25519 public key |
| `POST` | `/api/keys/{id}/rotate` | Charity | Rotate active key (old -> `rotated`, new -> `active`) |
| `POST` | `/api/keys/{id}/revoke` | Charity/Admin | Revoke a key with reason |
| `POST` | `/api/receipts` | Charity | Validate, sign CR-v1 receipt, and store record |
| `GET` | `/api/receipts` | Charity | List charity's issued receipts |
| `GET` | `/api/receipts/{id}` | Charity | Get receipt details, envelope & QR PNG |
| `GET` | `/api/receipts/{id}/pdf` | Charity | Download PDF certificate with embedded CR1 QR |
| `POST` | `/api/verify` | Admin (rate-limited) | Decode CR-v1, pin registry key, verify Ed25519 |
| `POST` | `/api/claims` | Admin (rate-limited) | Verify & atomically record HMAC Claimed-ID (`409` on duplicate) |
| `POST` | `/api/claims/status` | Admin (rate-limited) | Read-only verification + claim status check |
| `GET` | `/api/audit-logs` | Charity/Admin | View security & issuance audit log |
