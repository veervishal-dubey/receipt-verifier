# Technical Report: Tamper-Evident Donation Receipts Using Ed25519 and Canonical `CR-v1` Encoding

**Project:** `receipt-verifier` (Cryptography AAT — 4-Member Group Project)  
**Repository:** `https://github.com/veervishal-dubey/receipt-verifier`  
**Cryptographic Primitive:** Ed25519 (RFC 8032) via `libsodium` in C++17  

---

## Abstract

Donation receipts are used by taxpayers to claim income-tax deductions under Section **80G** (charitable institutions) and Section **80GGC** (political parties). Conventional PDF receipts provide no cryptographic proof of authenticity: an altered or fabricated PDF appears visually identical to a genuine receipt, and a single genuine receipt can be reused across multiple claims.

This project designs and prototypes a native C++17 command-line receipt verification system using **Ed25519** detached digital signatures (`libsodium`) over a deterministic binary wire format (**`CR-v1`**). The charity signs the canonical `CR-v1` byte encoding of a receipt using its 64-byte secret key, and any auditor or taxpayer can verify the receipt offline using only the charity's 32-byte public key. Any single-bit change to the receipt fields or signature invalidates verification. To address duplicate reuse of unmodified receipts without leaking sequential receipt numbers, the architecture pairs offline signature verification with an online/shared **Claimed-ID store** backed by salted/keyed hashes and atomic uniqueness constraints. This report documents the problem context, cryptographic foundation, `CR-v1` encoding specification, engineering design decisions, proposal attribute-claim audit, threat model and tamper-test alignment, and current implementation gaps.

---

## 1. Problem Statement & Evidence Context

### 1.1 The Problem
Digital donation receipts are routinely exchanged as PDFs or plain text. Standard checksums (e.g., CRC32) and unkeyed cryptographic hashes (e.g., SHA-256) detect accidental corruption but fail against deliberate forgery, because an attacker who modifies an amount or donor name can trivially recompute a plain hash. Consequently:
1. A forged or post-issuance-modified PDF looks identical to an authentic receipt.
2. Without a shared redemption registry, one genuine receipt can be submitted more than once for duplicate tax claims.
3. Tax authorities have responded with reactive enforcement (raids and refund holds), creating delays for honest donors and charities without solving root authenticity.

### 1.2 Research Evidence & Reporting Discipline
- **Verified enforcement context:** The Central Board of Direct Taxes (CBDT) has flagged Section 80G and 80GGC claims as high-risk deduction categories, with enforcement actions involving raids and intermediaries issuing fabricated receipts.
- **Secondary-estimate discipline:** While secondary blogs and news summaries cite large aggregate fake-claim totals, this report avoids quoting unverified secondary figures and focuses on the verified structural vulnerability—the absence of issuer-bound, tamper-evident receipt authentication.

---

## 2. Project Objectives & Scope Boundaries

### 2.1 Objectives
1. **Generate Ed25519 keys safely** using `libsodium`'s OS-backed CSPRNG (`crypto_sign_keypair()`).
2. **Encode receipts deterministically** in `CR-v1` canonical binary format (`encodeReceipt()`).
3. **Sign receipts offline** with the charity's secret key (`crypto_sign_detached()`).
4. **Verify authenticity offline** using only the charity's public key (`crypto_sign_verify_detached()`).
5. **Detect tampering** across every field and signature byte, and document **reuse detection** via a Claimed-ID store.
6. **Handle secrets responsibly** by checking all `libsodium` return codes and wiping secret key buffers with `sodium_memzero()` before exit.

### 2.2 In-Scope vs. Out-of-Scope
- **In Scope:** `CR-v1` receipt format, Ed25519 signing, offline verification, tamper detection, Claimed-ID reuse-detection design, and threat modeling within a native C++ CLI program.
- **Out of Scope:** Tax e-filing portal integration, charity KYC onboarding, payment gateway settlement, statutory/legal policy changes, web frontend, production cloud deployment, and receipt encryption.

---

## 3. Cryptographic Foundation

### 3.1 Why Ed25519 (RFC 8032)
Ed25519 is an Edwards-curve Digital Signature Algorithm (EdDSA) instantiated over the twisted Edwards curve birationally equivalent to Curve25519, standardized in IETF RFC 8032. Its security rests on the hardness of the **Elliptic Curve Discrete Logarithm Problem (ECDLP)** at roughly a **128-bit security level** (comparable to 3072-bit RSA) with compact artifacts:

| Artifact | Size in `libsodium` | Purpose |
| :--- | :--- | :--- |
| Public Key (`pk`) | 32 bytes (`crypto_sign_PUBLICKEYBYTES`) | Shared openly / via trusted registry for offline verification |
| Secret Key (`sk`) | 64 bytes (`crypto_sign_SECRETKEYBYTES`, seed + `pk`) | Retained strictly by the issuing charity for signing |
| Detached Signature (`sig`) | 64 bytes (`crypto_sign_BYTES`) | Travels alongside the `CR-v1` receipt payload |

Key engineering advantages of Ed25519 over classical ECDSA include:
- **Deterministic Nonce Generation:** Ed25519 hashes `(sk, message)` with SHA-512 to derive the per-signature nonce, eliminating weak-RNG or repeated-nonce key-recovery failures (such as the 2010 Sony PS3 ECDSA breach).
- **Constant-Time Execution:** Reference implementations in `libsodium` avoid secret-dependent branches and table lookups, mitigating timing side-channel leaks.
- **Memory Erasure:** `sodium_memzero()` prevents optimizing compilers from dead-store-eliminating secret key wipes on exit paths.

### 3.2 Authentication vs. Confidentiality
Ed25519 provides **authenticity and integrity**, **not confidentiality**. Receipt fields remain plaintext so verifiers and auditors can inspect amounts and charity identifiers. Donor privacy against unauthorized observers would require an independent confidentiality layer (e.g., X25519 key agreement paired with AEAD encryption), which is explicitly outside the `CR-v1` scope.

---

## 4. Canonical Binary Receipt Format (`CR-v1`)

### 4.1 Schema Definition (`src/receipt.hpp`)
The receipt data model is defined in [`src/receipt.hpp`](../src/receipt.hpp) (frozen and unchanged):

```cpp
struct Receipt {
    std::string charityNumber;   // PAN-style charity number
    std::string receiptNumber;
    std::string donorName;
    std::uint64_t amountPaise;
    std::string donationDate;    // strictly yyyy-mm-dd
    std::string financialYear;   // yyyy-yy
    std::string section;         // "80G" or "80GGC"
};

std::vector<std::uint8_t> encodeReceipt(const Receipt& receipt);
```

### 4.2 Wire Serialization Rules (`src/receipt.cpp` & `docs/receipt-format.md`)
1. **Version Tag:** `"CR-v1"` (5 ASCII bytes, no length prefix), always at byte offsets `0..4`.
2. **Fixed Field Order:** `charityNumber`, `receiptNumber`, `donorName`, `amountPaise`, `donationDate`, `financialYear`, `section`.
3. **Strings:** 4-byte `uint32_t` big-endian length prefix (`appendUint32BE`) followed by raw bytes (no NUL terminator). Length prefixes prevent field-boundary collisions (e.g., `"AB" + "C"` vs. `"A" + "BC"`).
4. **Amounts:** `amountPaise` serialized as an exact 8-byte `uint64_t` big-endian integer (`appendUint64BE`), no length prefix.
5. **Input Guards Enforced by `encodeReceipt()`:**
   - `donationDate.size() != 10` throws `std::length_error`.
   - `section != "80G" && section != "80GGC"` throws `std::invalid_argument`.
   - Non-ASCII bytes (`>= 128`) in `charityNumber`, `receiptNumber`, `donationDate`, or `financialYear` throw `std::length_error`.
   - Strings exceeding `UINT32_MAX` throw `std::length_error`.

### 4.3 Worked End-to-End Example (Keygen → `CR-v1` → Sign → Verify)
Using `makeSample()` from [`tests/testEncoding.cpp`](../tests/testEncoding.cpp):
- `charityNumber = "AAATS1234F"`, `receiptNumber = "2026-0042"`, `donorName = "Priya"`, `amountPaise = 500000` (₹5,000.00), `donationDate = "2026-11-30"`, `financialYear = "2026-27"`, `section = "80G"`.
- `encodeReceipt(makeSample())` produces **81 deterministic bytes**:
  - `0..4`: `43 52 2D 76 31` (`"CR-v1"`)
  - `5..8`: `00 00 00 0A` (len 10) + `9..18`: `"AAATS1234F"`
  - `19..22`: `00 00 00 09` (len 9) + `23..31`: `"2026-0042"`
  - `32..35`: `00 00 00 05` (len 5) + `36..40`: `"Priya"`
  - `41..48`: `00 00 00 00 00 07 A1 20` (`500000` paise in `uint64_t` BE)
  - `49..52`: `00 00 00 0A` (len 10) + `53..62`: `"2026-11-30"`
  - `63..66`: `00 00 00 07` (len 7) + `67..73`: `"2026-27"`
  - `74..77`: `00 00 00 03` (len 3) + `78..80`: `"80G"`
- **Signing & Verification:**
  1. Charity calls `crypto_sign_keypair(pk, sk)` once to obtain a 32-byte `pk` and 64-byte `sk`.
  2. Charity calls `crypto_sign_detached(sig, nullptr, payload.data(), payload.size(), sk)` to emit a 64-byte `sig`.
  3. Verifier runs `crypto_sign_verify_detached(sig, payload.data(), payload.size(), pk)` offline → returns `0` (**valid**).
  4. If an attacker flips the least-significant byte of `amountPaise` (`0x20` → `0x21`, changing `500000` to `500001` paise), `crypto_sign_verify_detached()` returns non-zero (**rejected**).

---

## 5. Engineering Design Decisions

| Decision Area | Chosen Approach | Rationale & Rejected Alternative |
| :--- | :--- | :--- |
| **Language & Toolchain** | Native C++17 with `libsodium` (MSYS2 UCRT64, `g++ 15.2`) | Selected for fast delivery on an existing working toolchain within a 20-day schedule; Rust was considered and rejected for schedule risk. |
| **Monetary Representation** | `uint64_t` integer paise (`8` bytes BE), parsed from separate rupee & paise inputs | Eliminates IEEE-754 floating-point rounding bugs and decimal separator ambiguity. |
| **Date Normalization** | Canonical `YYYY-MM-DD` (`10` ASCII bytes) | `dd-mm-yyyy` is accepted only at user input and normalized to `YYYY-MM-DD` prior to `encodeReceipt()`. Calendar validity (e.g. `2026-13-45`) remains the caller's responsibility. |
| **Donor PAN Omission** | Omitted from `Receipt` (`src/receipt.hpp`) | Minimizes PII stored in plaintext signed receipts unless the threat model requires taxpayer-level binding. |
| **Claimed-ID Store** | Start with local file or SQLite; optional cloud path (Supabase) | Catches duplicate claims of identical valid receipts. Cloud storage requires **salted/keyed hashes** (against dictionary attacks on sequential IDs) and an **atomic `UNIQUE` constraint** (against concurrent race conditions). |

---

## 6. Proposal Attribute Claims & Threat Model Alignment

A complete adversary analysis, proposal attribute-claim audit (`C-1` to `C-8`), non-goals list, and **Threat-to-Defence & Tamper-Test Traceability Matrix (`T-00` to `T-12`)** are maintained in [`docs/threat-model.md`](threat-model.md).

Key takeaways from the audit:
- **What is implemented across `main` and `feature/verification`:**
  - `src/main.cpp` demonstrates Ed25519 key generation, detached signing, positive verification, negative tamper rejection (`"Hello!"` → `"Hallo!"`), return-code checks, and `sodium_memzero()` cleanup.
  - `tests/testEncoding.cpp` checks 6 structural properties of `encodeReceipt()`: `"CR-v1"` prefix, determinism, length-prefix boundary collision resistance (`"AB"+"C"` vs `"A"+"BC"`), 4-byte BE length encoding, 8-byte BE `amountPaise` offset, and `donationDate` length exception.
  - `feature/verification` (`src/verify.hpp`, `src/verify.cpp`, `tests/testVerify.cpp`) implements `verifyReceipt(const Receipt&, signature, publicKey) -> VerifyResult` with 64B signature / 32B public-key length guards, `encodeReceipt()` exception catching, and 9 tests covering valid acceptance (`T-00`), wrong public key rejection (`T-07`), and separate tampering of all 7 `Receipt` fields (`T-01`–`T-05`).
- **Recommended follow-up tests & execution:**
  - Compile and execute `tests/testEncoding.cpp` and `tests/testVerify.cpp` on MSYS2 UCRT64 (`g++` + `libsodium`) when merging `feature/verification` into `main`, and optionally add explicit tests in `tests/testVerify.cpp` for signature bit-flips/bad lengths (`T-06`), boundary-swap signature mismatch (`T-08`), and unencodable `Receipt` error returns (`T-10`).

---

## 7. Implementation Status, Prior PoC Benchmarks & Code Observations

### 7.1 Current Branch Status (`main` + `feature/verification`)
- `main` already includes `CR-v1` encoding (`src/receipt.hpp`, `src/receipt.cpp`, `tests/testEncoding.cpp`), the PoC demo (`src/main.cpp`), and the documentation suite (`docs/`).
- `feature/verification` (`0d81ab8`) adds `src/verify.hpp`, `src/verify.cpp`, and `tests/testVerify.cpp` (ready for compilation/testing and PR merge into `main`).
- Split `sign` / `verify` CLI subcommands with persistent keys, UTF-8 NFC normalization for `donorName`, and the Claimed-ID store (local file / SQLite) remain next-step deliverables.

### 7.2 Prior PoC Experimental Results (Reference Baseline)
In the team's earlier PoC evaluation (Ubuntu 24.04, `g++ 13.3.0`, `libsodium 1.0.18`, `-O2` on a 2.1 GHz Intel Xeon, testing the 80-line Ed25519 core):
- Exhaustive single-bit tampering rejected **48 of 48** single-bit message mutations (`"Hello!"`) and **512 of 512** single-bit signature mutations, as well as verification under a fresh wrong public key.
- Average per-call timings over 10,000 iterations were **19.5 µs** (keygen), **20.1 µs** (sign), and **55.4 µs** (verify), corresponding to ~18,000 verifications/sec per core.
- *(Note: These baseline measurements apply to the Ed25519 primitive PoC; local MSYS2 test execution of `tests/testEncoding.cpp` and `tests/testVerify.cpp` should be recorded after merging `feature/verification`.)*

### 7.3 Code-Level Hardening Recommendations (`src/main.cpp` & `src/receipt.cpp`)
1. **Matching key-size constant:** `src/main.cpp` allocates `secretKey` with `crypto_sign_ed25519_SECRETKEYBYTES` while calling `crypto_sign_keypair()`; use `crypto_sign_SECRETKEYBYTES` consistently (already followed in `tests/testVerify.cpp`).
2. **Swappable heap & exception safety:** `std::vector` heap memory can be paged to swap. Use `sodium_malloc()` / `sodium_mlock()` wrapped in an RAII destructor that calls `sodium_memzero()` even on exceptions.
3. **Standard exit codes & headers:** Replace `-1` exit returns with `EXIT_FAILURE`, add explicit `#include <string>` in `src/main.cpp`, and fix minor stdout typos (`"succesful"`, `"verififed"`).
4. **Unused header & error wording in `src/receipt.cpp`:** Remove unused `#include <sodium.h>` / `#include <iostream>` if not needed in encoding-only builds, and clarify the non-ASCII error string (`"Some of the fields exceed 128 bytes."` currently triggers on any byte `>= 128`).
5. **NFC normalization:** Integrate UTF-8 NFC normalization for `donorName` prior to `encodeReceipt()` as specified in `docs/receipt-format.md`.

---

## 8. Future Roadmap & Conclusion

1. **Immediate (within 20-day scope):** Merge `feature/verification`, run `tests/testEncoding.cpp` and `tests/testVerify.cpp` on MSYS2 UCRT64, and integrate `encodeReceipt()` + `verifyReceipt()` into split `sign` / `verify` CLI commands with password-encrypted charity keys (`crypto_pwhash` + `crypto_secretbox`).
2. **Short Term:** Implement the local SQLite Claimed-ID store (`T-11`) with atomic `UNIQUE` enforcement and complete `donorName` NFC normalization.
3. **Long Term (External / Production):** Establish a trusted charity public-key registry (PKI/revocation), evaluate keyed-hash Supabase synchronization for multi-node verification, and add X25519 + AEAD encryption if donor confidentiality is mandated.

**Conclusion:** Grounding `receipt-verifier` in RFC 8032 Ed25519 signatures and the deterministic `CR-v1` binary layout provides strong, offline-verifiable tamper evidence in minimal C++ code—while an explicit threat model ensures clear boundaries around key distribution, replay prevention, and non-cryptographic tax compliance.

---

## References
1. D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, and B.-Y. Yang, *"High-speed high-security signatures,"* Journal of Cryptographic Engineering, vol. 2, pp. 77–89, 2012.
2. S. Josefsson and I. Liusvaara, *"Edwards-Curve Digital Signature Algorithm (EdDSA),"* IETF RFC 8032, January 2017. https://www.rfc-editor.org/rfc/rfc8032
3. F. Denis, *The Sodium Cryptography Library — Public-key signatures & Memory management.* https://doc.libsodium.org/
4. W. Stallings, *Cryptography and Network Security: Principles and Practice*, 8th ed., Pearson, 2020.
5. Project repository: https://github.com/veervishal-dubey/receipt-verifier
