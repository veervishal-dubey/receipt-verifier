# Receipt Transport Envelope & QR Format (`CR-ENV-v1` & `CR1`)

The `CR-v1` binary payload (`docs/receipt-format.md`) defines **what** is signed. To transport a signed receipt safely across JSON files, APIs, and printed PDF QR codes without relying on untrusted bundled public keys (Adversary A2), this repository defines two transport representations over the exact `CR-v1` bytes:

## 1. JSON Envelope (`CR-ENV-v1`)

Used for `.crv1.json` downloads and REST verification payloads:

```json
{
  "format": "CR-ENV-v1",
  "payloadB64": "<standard Base64 of canonical CR-v1 binary bytes>",
  "signatureB64": "<standard Base64 of 64-byte Ed25519 detached signature>",
  "keyFingerprint": "<64-char lowercase hex SHA-256 of the 32-byte Ed25519 public key>",
  "charityNumber": "<untrusted routing hint; must match decoded CR-v1 charityNumber>"
}
```

### Security Invariants
- **No Trusted Public Key Inside Envelope:** Even if an envelope carries an extra `publicKeyB64` field, verifiers MUST ignore it and resolve the 32-byte `pk` from the trusted Charity Public Key Registry using `(decoded.charityNumber, keyFingerprint)`.
- **Strict Decoding:** `payloadB64` is decoded into raw bytes and parsed by `decodeReceipt()` (`src/decoder.cpp`), which checks the `"CR-v1"` 5-byte prefix, big-endian field lengths, UTF-8 validity, ASCII constraints, no trailing bytes, and canonical re-encoding equality (`encodeReceipt(decoded) == rawBytes`).

## 2. Compact QR String (`CR1`)

Used inside the PDF QR code so the entire cryptographic receipt fits into a single scannable QR code with Error Correction Level `M`:

```text
CR1.<base64url_no_pad(CR-v1_bytes)>.<base64url_no_pad(64B_signature)>.<64-hex_keyFingerprint>
```

- Segment 0: literal `"CR1"`
- Segment 1: unpadded Base64url of `encodeReceipt(receipt)`
- Segment 2: unpadded Base64url of the 64-byte Ed25519 detached signature
- Segment 3: 64-character lowercase hex SHA-256 fingerprint of the signing public key

Typical length: ~240–300 ASCII characters.
