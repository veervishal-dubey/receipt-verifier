# Receipt Verifier (`CR-v1`)

Offline-verifiable, tamper-evident cryptographic donation receipts for Section **80G** and **80GGC** tax deductions, implemented in native **C++17** using **libsodium** (**Ed25519**, RFC 8032).

---

## Why This Exists

Donation receipts used to claim Section 80G and 80GGC tax deductions are commonly issued as static PDFs. Because PDFs carry no cryptographic proof of origin, altered or fabricated receipts look visually identical to genuine ones, and a single valid receipt can be reused across multiple claims.

**Receipt Verifier** addresses this with:
1. **Ed25519 Digital Signatures** (`libsodium`) so only a charity holding its private key can issue a valid receipt, and anyone can verify it offline with the charity's public key.
2. **Canonical Binary Encoding (`CR-v1`)** with fixed field ordering, 4-byte big-endian string length prefixes, and 8-byte big-endian integer paise to prevent ambiguity and floating-point drift.
3. **Claimed-ID Store Design** *(architectural layer)* to catch duplicate reuse of unmodified genuine receipts.

---

## Repository Structure

```text
receipt-verifier/
├── docs/
│   ├── receipt-format.md    # CR-v1 binary wire specification
│   ├── threat-model.md      # Adversary profiles, defences, non-goals & test alignment
│   └── report.md            # Project report & proposal attribute audit
├── src/
│   ├── main.cpp             # Ed25519 keygen, detached sign, verify & PoC tamper demo
│   ├── receipt.hpp          # Receipt struct and encodeReceipt() declaration
│   ├── receipt.cpp          # CR-v1 canonical binary encoder
│   ├── verify.hpp           # VerifyResult & verifyReceipt() declaration (feature/verification)
│   └── verify.cpp           # Offline CR-v1 Ed25519 verification logic (feature/verification)
├── tests/
│   ├── testEncoding.cpp     # Unit checks for CR-v1 prefix, determinism, boundaries & errors
│   └── testVerify.cpp       # Valid receipt, wrong-key & 7-field tamper tests (feature/verification)
└── README.md
```

---

## Canonical Receipt Format (`CR-v1`)

Defined in [`src/receipt.hpp`](src/receipt.hpp) and specified in [`docs/receipt-format.md`](docs/receipt-format.md):

| Order | Field | Type / Encoding | Constraints |
| :--- | :--- | :--- | :--- |
| Prefix | Version tag | `5` ASCII bytes (`"CR-v1"`) | No length prefix |
| 1 | `charityNumber` | `uint32_t` BE length + ASCII bytes | PAN-style charity identifier; ASCII only |
| 2 | `receiptNumber` | `uint32_t` BE length + ASCII bytes | Unique per charity; ASCII only |
| 3 | `donorName` | `uint32_t` BE length + UTF-8 bytes | NFC normalization specified (pending in code) |
| 4 | `amountPaise` | `uint64_t` BE (`8` bytes fixed) | Integer paise (e.g., ₹5,000 = `500000`) |
| 5 | `donationDate` | `uint32_t` BE length + ASCII bytes | Strictly `10` bytes (`YYYY-MM-DD`) |
| 6 | `financialYear` | `uint32_t` BE length + ASCII bytes | `yyyy-yy` format; ASCII only |
| 7 | `section` | `uint32_t` BE length + ASCII bytes | Must be `"80G"` or `"80GGC"` |

---

## Build & Run

### Prerequisites
- C++17 compiler (`g++ 15.2` on Windows **MSYS2 UCRT64**, or `g++ 13+` on Linux)
- `libsodium` (`mingw-w64-ucrt-x86_64-libsodium` on MSYS2, or `libsodium-dev` on Debian/Ubuntu)

### Build the Ed25519 Keypair & Tamper Demo (`src/main.cpp`)
```bash
g++ -std=c++17 -Wall -Wextra src/main.cpp -o build/receipt_demo -lsodium
./build/receipt_demo
```

### Build & Run the `CR-v1` Encoding Tests (`tests/testEncoding.cpp`)
```bash
g++ -std=c++17 -Wall -Wextra -Isrc src/receipt.cpp tests/testEncoding.cpp -o build/test_encoding -lsodium
./build/test_encoding
```

### Build & Run the Verification & 7-Field Tamper Tests (`feature/verification` branch)
```bash
g++ -std=c++17 -Wall -Wextra -Isrc src/receipt.cpp src/verify.cpp tests/testVerify.cpp -o build/test_verify -lsodium
./build/test_verify
```

---

## Security Claims & Explicit Non-Goals

See [`docs/threat-model.md`](docs/threat-model.md) for the complete adversary analysis, proposal attribute audit, and Person C tamper-test traceability matrix.

**Guaranteed by Ed25519 + `CR-v1`:**
- **Authenticity & Tamper-Evidence:** Any single-bit change to `CR-v1` payload bytes or the 64-byte signature fails `crypto_sign_verify_detached()`.
- **Offline Verification:** Requires only the charity's 32-byte public key.
- **Deterministic Nonces & Memory Wipe:** Ed25519 derives signing nonces deterministically (RFC 8032), and `sodium_memzero()` wipes secret keys before exit.

**Explicit Non-Goals (Out of Scope):**
- **Confidentiality / Encryption:** Ed25519 signs plaintext; donor privacy requires separate encryption (e.g., X25519 + AEAD).
- **Standalone Replay Prevention:** Detecting reuse of an unmodified valid receipt requires an online/shared **Claimed-ID store** (local file/SQLite, or cloud store with salted/keyed hashes and atomic `UNIQUE` constraints).
- **PKI, Charity KYC, Payments, & Tax Filing:** Public-key trust distribution, payment reconciliation, e-filing integration, and frontend/web deployment are outside this CLI scope.
- **Donor PAN:** Omitted from `Receipt` to avoid storing unnecessary personal data unless required by a deployment's threat model.

---

## Documentation

- [`docs/receipt-format.md`](docs/receipt-format.md) — Wire format specification for `CR-v1`
- [`docs/threat-model.md`](docs/threat-model.md) — Threat model, attribute claims audit, non-goals, and tamper-test traceability
- [`docs/report.md`](docs/report.md) — Full Cryptography AAT technical report
