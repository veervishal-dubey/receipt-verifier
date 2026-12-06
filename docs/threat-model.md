# Threat Model — Receipt Verifier (`CR-v1`)

**Scope:** Offline-verifiable, tamper-evident donation receipt signing, canonical binary encoding (`CR-v1`), signature verification, and duplicate-claim detection for Section 80G and Section 80GGC charitable/political donation receipts.

**Canonical Format Reference:** [`src/receipt.hpp`](../src/receipt.hpp) and [`docs/receipt-format.md`](receipt-format.md) (unmodified).

---

## 1. System Overview & Assets

### 1.1 Protected Assets
| Asset ID | Asset | Location / Representation | Security Property Required |
| :--- | :--- | :--- | :--- |
| **AST-1** | Charity Ed25519 Secret Key (`sk`) | 64-byte libsodium key (`crypto_sign_ed25519_SECRETKEYBYTES` / `crypto_sign_SECRETKEYBYTES`) | Confidentiality & integrity; zeroed before process exit |
| **AST-2** | Charity Ed25519 Public Key (`pk`) | 32-byte public key (`crypto_sign_PUBLICKEYBYTES`) | Authenticity & integrity (trusted binding to charity identity) |
| **AST-3** | Canonical Receipt Payload (`CR-v1`) | Deterministic byte vector returned by `encodeReceipt(const Receipt&)` | Integrity & unambiguous field boundaries |
| **AST-4** | Detached Ed25519 Signature (`sig`) | 64-byte signature (`crypto_sign_BYTES`) over `CR-v1` bytes | Unforgeability under chosen-message attack (EUF-CMA) |
| **AST-5** | Claimed-ID Registry *(planned store)* | Local file / SQLite `UNIQUE` index (or keyed-hash cloud registry) | Integrity, uniqueness (anti-replay), preimage resistance if hosted |

### 1.2 Trust Boundaries
1. **TB-1 — Charity Signing Environment (Trusted):** Holds `sk` (`AST-1`) and constructs `Receipt` structs. Compromise of TB-1 allows arbitrary valid signatures under `pk`.
2. **TB-2 — Receipt Transport & Claimant (Untrusted):** Receipt files, PDFs, or byte payloads carried by donors or intermediaries may be modified, truncated, re-encoded, forged, or re-submitted.
3. **TB-3 — Offline Verifier (Untrusted Network / Semi-Trusted Host):** Holds only `pk` (`AST-2`), receives `(payload, sig)`, and runs `crypto_sign_verify_detached()`. Needs zero access to `sk`.
4. **TB-4 — Shared Claimed-ID Store (Online / Shared State):** Required solely to stop reuse of an unmodified genuine receipt across multiple tax claims.

---

## 2. Proposal Attribute Claims Audit

Before enumerating adversaries, the table below audits the proposal's claimed security attributes against the current repository state (`main` + `feature/encoding` + `feature/verification`).

| # | Proposal Attribute Claim | Technical Basis | Status in Current Repo | Notes / Conditions |
| :--- | :--- | :--- | :--- | :--- |
| **C-1** | **Unforgeability (only issuer with `sk` can sign)** | Ed25519 (RFC 8032), ~128-bit security via Edwards-curve DLP | **Implemented in PoC & test harness** (`src/main.cpp`, `feature/verification:tests/testVerify.cpp`) | `src/main.cpp` signs `"Hello!"`; `tests/testVerify.cpp` signs `encodeReceipt(validReceipt)`. Split CLI signer pending. |
| **C-2** | **Tamper-evidence across all receipt fields** | Detached Ed25519 over canonical `encodeReceipt()` output | **Implemented in `feature/verification`** (`src/verify.cpp`, `tests/testVerify.cpp`) | `tests/testVerify.cpp` (Tests 3–9) verifies `verifyReceipt()` rejects tampering of each of the 7 `Receipt` fields separately. |
| **C-3** | **Offline verification using only `pk`** | `verifyReceipt()` -> `crypto_sign_verify_detached(sig, msg, len, pk)` | **Implemented in `feature/verification`** (`src/verify.cpp`, `src/verify.hpp`) | Requires `pk` to be distributed via a trusted out-of-band registry (PKI/directory). |
| **C-4** | **Unambiguous field boundaries & exact amounts** | `CR-v1` 5-byte tag, 4-byte BE string lengths, 8-byte BE `uint64_t` `amountPaise` | **Implemented & tested** (`src/receipt.cpp`, `tests/testEncoding.cpp`) | Prevents `"AB"+"C"` vs `"A"+"BC"` ambiguity and float rounding; UTF-8 NFC normalization not yet implemented. |
| **C-5** | **Deterministic nonces (no RNG failure on sign)** | Ed25519 derives per-signature nonce via SHA-512(`sk`, `m`) | **Guaranteed by libsodium Ed25519** | Immune to ECDSA weak/repeated-nonce private key recovery. |
| **C-6** | **Secret key memory erasure on exit** | `sodium_memzero(secretKey.data(), secretKey.size())` | **Implemented in PoC** (`src/main.cpp`) | Currently relies on explicit return paths and `std::vector` heap memory; RAII wrapper + `sodium_malloc()` recommended as hardening. |
| **C-7** | **Duplicate / replay detection** | Claimed-ID store (`receiptNumber` / receipt hash with atomic `UNIQUE` constraint) | **Architectural design only** | Not yet implemented in C++ code; explicitly tracked as next-step deliverable. |
| **C-8** | **Donor PII minimization** | Donor PAN omitted from `Receipt` struct (`src/receipt.hpp`) | **Implemented in schema** (`src/receipt.hpp`) | Reduces PII exposure; leaves cross-taxpayer receipt transfer unmitigated by cryptography alone (see Adversary A3 & Section 5). |

---

## 3. Adversary Profiles

### A1 — Post-Issuance Tamperer (Dishonest Taxpayer)
- **Capability:** Possesses a genuine signed `(Receipt, sig)` pair and full byte-level write access to all fields (`charityNumber`, `receiptNumber`, `donorName`, `amountPaise`, `donationDate`, `financialYear`, `section`) and to `sig`. Does **not** hold `sk`.
- **Goal:** Inflate `amountPaise`, alter `section` (`"80G"` ↔ `"80GGC"`), shift `donationDate` / `financialYear` to a different tax year, or change `donorName` to claim an unearned deduction.
- **Defence:** Every field of `Receipt` is serialized in fixed order by `encodeReceipt()` into a single `CR-v1` byte sequence signed with `crypto_sign_detached()`. Any 1-bit change to the payload or signature causes `crypto_sign_verify_detached()` to return non-zero (reject).

### A2 — Fabricator / Key-Substitution Adversary (Fake Intermediary)
- **Capability:** Generates arbitrary receipts and valid-looking Ed25519 signatures using an attacker-controlled key pair `(pk_atk, sk_atk)`, or supplies random/zeroed/malformed 64-byte signatures alongside forged `CR-v1` receipts.
- **Goal:** Pass off an unauthorized receipt as issued by a legitimate registered charity.
- **Defence:** Verifiers pin the legitimate charity's 32-byte `pk` from a trusted registry (`AST-2`) and never accept an unauthenticated public key bundled inside the receipt. Verification with the charity's real `pk` against a signature created under `sk_atk` fails (`crypto_sign_verify_detached() != 0`).

### A3 — Replay / Double-Claim Adversary
- **Capability:** Holds an unmodified, genuinely signed `(CR-v1 receipt, sig)` pair and submits it multiple times (sequentially or concurrently) across filings, or transfers a receipt bearing a common `donorName` (e.g., `"Priya"`) because Donor PAN is omitted.
- **Goal:** Claim the same Section 80G/80GGC deduction twice without breaking the signature.
- **Defence:**
  1. Offline Ed25519 verification intentionally passes for an authentic copy; therefore signature verification **alone** is insufficient against replay.
  2. A shared **Claimed-ID Store** records each redeemed `(charityNumber, receiptNumber)` or salted/keyed receipt identifier with an atomic `UNIQUE` constraint. The second or concurrent submission collides on the unique key and is rejected.
  3. *Residual Risk Note:* Because `Receipt` omits Donor PAN for PII minimization, two taxpayers sharing the same `donorName` are bounded by the Claimed-ID store's single-redemption rule rather than taxpayer-ID binding.

### A4 — Canonicalization & Parser-Confusion Adversary
- **Capability:** Crafts adversarial `Receipt` field values to exploit ambiguity between fields, integer/float rounding, invalid section strings, truncated dates, or Unicode equivalence differences.
- **Goal:** Produce two semantically different receipts that serialize to the same byte stream (collision/substitution), bypass field constraints, or cause verifier crashes/mis-parsing.
- **Defence:**
  1. `CR-v1` prefixes every string field with a 4-byte big-endian `uint32_t` byte length (`appendUint32BE`), preventing boundary shifting (`"AB"+"C"` vs `"A"+"BC"`).
  2. `amountPaise` uses a fixed 8-byte big-endian `uint64_t` (`appendUint64BE`) instead of floating-point or unvalidated text.
  3. `encodeReceipt()` rejects `donationDate.size() != 10` (`std::length_error`), `section` outside `{"80G", "80GGC"}` (`std::invalid_argument`), non-ASCII bytes in `charityNumber` / `receiptNumber` / `donationDate` / `financialYear` (`std::length_error`), and strings exceeding `UINT32_MAX`.
  4. *Known Gap:* UTF-8 NFC normalization of `donorName` is specified in `docs/receipt-format.md` but not yet implemented; non-NFC inputs remain a documented non-goal/limitation until normalized pre-encoding.

### A5 — Memory & Claimed-Registry Leakage Adversary
- **Capability:** Reads process heap/swap or core dumps after the charity CLI exits, or obtains read access to a hosted Claimed-ID database (e.g., Supabase) and runs offline dictionary/brute-force attacks against predictable `receiptNumber` patterns.
- **Goal:** Recover `sk` to forge future receipts, or enumerate/link donor receipt IDs from a leaked claimed-ID table.
- **Defence:**
  1. `sodium_memzero()` wipes `secretKey` before exit so an optimizing compiler cannot elide zeroing (`src/main.cpp`). *(Recommended hardening: replace `std::vector` with `sodium_malloc()`/`sodium_mlock()` and an RAII destructor.)*
  2. Hosted Claimed-ID stores must store a **salted or keyed hash** (e.g., HMAC-SHA-256 / keyed BLAKE2b) of `(charityNumber, receiptNumber)` rather than raw IDs or unsalted hashes, thwarting dictionary enumeration of sequential receipt numbers like `"2026-0042"`.

### A6 — Colluding / Malicious Registered Charity Insider *(Out of Cryptographic Scope)*
- **Capability:** Holds the genuine `sk` of a registered charity and issues validly signed `CR-v1` receipts for fictitious or inflated cash donations.
- **Goal:** Collude with donors to generate cryptographically authentic receipts for fake deductions.
- **Defence Boundary:** **Not solvable by digital signatures.** Ed25519 proves the key holder signed the bytes, not that money changed hands. Mitigating A6 requires external controls (charity KYC, bank/UPI payment reconciliation, statutory audits), which are explicit non-goals.

---

## 4. Threat-to-Defence & Person C Tamper Test Traceability Matrix

Every claimed defence below is mapped to:
1. **Core implementation** in `main` (`src/main.cpp`, `src/receipt.cpp`, `tests/testEncoding.cpp`), and
2. **Person C's verification & tamper test suite** on branch `feature/verification` (`src/verify.hpp`, `src/verify.cpp` implementing `verifyReceipt(const Receipt&, signature, publicKey) -> VerifyResult`, and `tests/testVerify.cpp`).

> **Verification Status:** `origin/feature/verification` (`0d81ab8`) implements `verifyReceipt()` and 9 tests in `tests/testVerify.cpp` (Test 1: valid receipt; Test 2: wrong public key; Tests 3–9: separate tamper checks across all 7 `Receipt` fields). Code inspection confirms alignment for `T-00`–`T-05` and `T-07`; local MSYS2 UCRT64 compilation/execution of `tests/testVerify.cpp` remains to be run alongside merging `feature/verification` into `main`.

| Threat ID | Adversary & Attack | Claimed Defence | Existing `main` / Encoding Coverage | Person C Verification & Tamper Test (`feature/verification`) | Alignment Status |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **T-00** | **Baseline (Valid Issuer):** Genuine unmodified `CR-v1` receipt | `verifyReceipt(receipt, sig, pk)` accepts valid signature | `src/main.cpp` checks `"Hello!"` verifies (`== 0`) | `tests/testVerify.cpp` Test 1 (`Valid receipt`): expects `res.valid == true` | **Aligned in `feature/verification` (run pending)** |
| **T-01** | **A1:** Alter `amountPaise` (field 4, e.g. `+1` paise) after signing | Ed25519 detached signature over canonical `CR-v1` bytes | `tests/testEncoding.cpp` Check 5 verifies 8-byte BE `amountPaise` offset | `tests/testVerify.cpp` Test 6 (`Tamper amountPaise`): `500000 -> 500001`, expects `false` | **Aligned in `feature/verification` (run pending)** |
| **T-02a** | **A1:** Alter `charityNumber` (field 1) after signing | Ed25519 covers length-prefixed `charityNumber` | `tests/testEncoding.cpp` Check 4 checks `charityNumber` length prefix | `tests/testVerify.cpp` Test 3 (`Tamper charityNumber`): `"AAACT1234A" -> "AAACT1234B"`, expects `false` | **Aligned in `feature/verification` (run pending)** |
| **T-02b** | **A1:** Alter `receiptNumber` (field 2) after signing | Ed25519 covers length-prefixed `receiptNumber` | `src/receipt.cpp` encodes `receiptNumber` | `tests/testVerify.cpp` Test 4 (`Tamper receiptNumber`): `"REC-2026-0001" -> "REC-2026-0002"`, expects `false` | **Aligned in `feature/verification` (run pending)** |
| **T-03** | **A1:** Alter `donorName` (field 3, e.g. transfer receipt) after signing | Ed25519 covers UTF-8 `donorName` bytes | `src/main.cpp` 1-char PoC check (`"Hello!"` -> `"Hallo!"`) | `tests/testVerify.cpp` Test 5 (`Tamper donorName`): `"Aarav Sharma" -> "Aarav Verma"`, expects `false` | **Aligned in `feature/verification` (run pending)** |
| **T-04a** | **A1:** Alter `donationDate` (field 5) after signing | Ed25519 covers `donationDate` | `src/receipt.cpp` encodes `donationDate` | `tests/testVerify.cpp` Test 7 (`Tamper donationDate`): `"2026-04-01" -> "2026-04-02"`, expects `false` | **Aligned in `feature/verification` (run pending)** |
| **T-04b** | **A1:** Alter `financialYear` (field 6) after signing | Ed25519 covers `financialYear` | `src/receipt.cpp` encodes `financialYear` | `tests/testVerify.cpp` Test 8 (`Tamper financialYear`): `"2026-27" -> "2025-26"`, expects `false` | **Aligned in `feature/verification` (run pending)** |
| **T-05** | **A1:** Change `section` (field 7, `"80G"` -> `"80GGC"`) | Ed25519 covers `section` + encoder restricts values | `src/receipt.cpp` restricts `section` to `"80G"` / `"80GGC"` | `tests/testVerify.cpp` Test 9 (`Tamper section`): `"80G" -> "80GGC"`, expects `false` | **Aligned in `feature/verification` (run pending)** |
| **T-06** | **A1/A2:** Modify 1 bit/byte inside the 64-byte `sig` or wrong sig length | `src/verify.cpp` enforces 64B length + `crypto_sign_verify_detached()` | `src/main.cpp` checks valid vs altered message (does not mutate `sig`) | Defence implemented in `src/verify.cpp`; `tests/testVerify.cpp` does not yet flip a bit in `sig` or pass wrong-length `sig` | **Defence in code; unit test recommended** |
| **T-07** | **A2:** Verify receipt using wrong public key (`pk_other` != `pk`) | `verifyReceipt()` checks against trusted charity `pk` (32B) | Not in `src/main.cpp` | `tests/testVerify.cpp` Test 2 (`Wrong public key`): fresh `wrongPk`, expects `false` | **Aligned in `feature/verification` (run pending)** |
| **T-08** | **A4:** Field-boundary collision (`"AB"+"C"` vs `"A"+"BC"`) | 4-byte BE `uint32_t` length prefix (`appendUint32BE`) | **Covered:** `tests/testEncoding.cpp` Check 3 asserts `encodeReceipt(r1) != encodeReceipt(r2)` | `verifyReceipt()` calls `encodeReceipt()`; explicit `verifyReceipt(r2, sig1, pk)` test not yet in `tests/testVerify.cpp` | **Encoding covered; sig test recommended** |
| **T-09** | **A4:** Version-tag spoofing (`"CR-v2"`) or payload truncation | 5-byte `"CR-v1"` prefix + full-length buffer check | **Covered:** `tests/testEncoding.cpp` Check 1 checks `"CR-v1"` prefix | `verifyReceipt()` takes `Receipt` struct (re-encodes `"CR-v1"`); raw-byte check applies once CLI parses serialized files | **Encoding covered; raw-byte check for CLI phase** |
| **T-10** | **A4:** Malformed `donationDate` length, invalid `section`, or non-ASCII metadata | `encodeReceipt()` throws `length_error` / `invalid_argument`; `verifyReceipt()` catches exceptions | **Partial:** `tests/testEncoding.cpp` Check 6 tests `donationDate` length error | `src/verify.cpp` wraps `encodeReceipt()` in `try/catch (const std::exception&)`; negative `verifyReceipt()` test case not yet in `tests/testVerify.cpp` | **Date check & `try/catch` in code; negative test recommended** |
| **T-11** | **A3:** Replay / double-claim of an unmodified valid receipt | Claimed-ID store with atomic `UNIQUE` constraint | None (out of offline crypto scope; next-step store) | Future next-step store test: submit valid `(receipt, sig)` twice; 1st accepted, 2nd rejected | **Future / Next-step test** |
| **T-12** | **A5:** Secret key residue in memory after signing | `sodium_memzero(secretKey.data(), secretKey.size())` | **Code present** in `src/main.cpp` on all exit paths | **Code present** in `tests/testVerify.cpp` (`sodium_memzero(sk.data(), sk.size())` & `wrongSk`) | **Code-review verified** |

---

## 5. Non-Goals & Explicit Out-of-Scope Boundaries

The following items are **explicitly excluded** from the `receipt-verifier` cryptographic scope and must not be claimed as guarantees of `CR-v1` or Ed25519:

1. **Confidentiality / Donor Privacy (No Encryption):** Ed25519 provides authentication and integrity only; receipt contents (`donorName`, `amountPaise`, `charityNumber`) remain plaintext. Protecting donor privacy against passive observers requires a separate primitive (e.g., X25519 key agreement + AEAD), which is out of scope.
2. **Tax-Filing Portal, Charity KYC, & Payment Settlement:** Integration with Income Tax Department e-filing portals, charity registration/KYC verification, UPI/bank payment confirmation, and legal/statutory reforms are out of scope for this native C++ CLI program.
3. **Public-Key Trust Bootstrapping (PKI) & Revocation:** Ed25519 verifies that a signature matches a 32-byte `pk`, not that `pk` legally belongs to a Section 80G/80GGC entity. Secure distribution, rotation, and revocation of charity public keys require an external trusted registry or certificate hierarchy.
4. **Colluding Charity / Fictitious Cash Donation Prevention:** If a compromised or colluding charity signs a receipt for money never received using its real `sk`, the signature is mathematically valid. External financial auditing is required.
5. **Calendar & Fiscal Consistency Validation:** As documented in [`docs/receipt-format.md`](receipt-format.md), `encodeReceipt()` checks only that `donationDate` is 10 ASCII bytes (`YYYY-MM-DD`); rejecting impossible calendar dates (e.g., `"2026-13-45"`) or mismatched `financialYear` values is the caller's responsibility.
6. **UTF-8 NFC Normalization (Current Implementation Gap):** Specified in `docs/receipt-format.md` for `donorName`, but explicitly noted as not yet implemented in `src/receipt.cpp`.
7. **Donor PAN Inclusion:** Intentionally omitted from `Receipt` (`src/receipt.hpp`) to minimize personal data collection unless a deployment's threat model explicitly mandates taxpayer-ID binding inside the signed payload.
8. **Frontend / Web Deployment:** The deliverable is a native C++ command-line tool built with libsodium; web UIs and production cloud deployment are out of scope.
