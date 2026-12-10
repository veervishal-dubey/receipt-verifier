#include "../src/decoder.hpp"
#include "../src/envelope.hpp"
#include "../src/keys.hpp"
#include "../src/receipt.hpp"
#include "../src/verify.hpp"
#include <sodium.h>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

int main() {
    if (sodium_init() < 0) {
        std::cerr << "Failed to initialize libsodium\n";
        return 1;
    }

    int total = 0;
    int failed = 0;
    auto check = [&](const std::string& name, bool ok) {
        total++;
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << "\n";
        if (!ok) failed++;
    };

    Receipt sample{
        "AAATS1234F",
        "2026-0042",
        "Priya Nair",
        500000,
        "2026-11-30",
        "2026-27",
        "80G"
    };

    std::vector<std::uint8_t> encoded = encodeReceipt(sample);

    // 1. Round-trip decode
    DecodeResult dr = decodeReceipt(encoded);
    check("Decoder round-trip succeeds",
          dr.ok &&
          dr.receipt.charityNumber == sample.charityNumber &&
          dr.receipt.receiptNumber == sample.receiptNumber &&
          dr.receipt.donorName == sample.donorName &&
          dr.receipt.amountPaise == sample.amountPaise &&
          dr.receipt.donationDate == sample.donationDate &&
          dr.receipt.financialYear == sample.financialYear &&
          dr.receipt.section == sample.section &&
          encodeReceipt(dr.receipt) == encoded);

    // 2. Every truncated prefix must fail safely
    bool allTruncatedRejected = true;
    for (std::size_t len = 0; len < encoded.size(); ++len) {
        std::vector<std::uint8_t> trunc(encoded.begin(), encoded.begin() + len);
        if (decodeReceipt(trunc).ok) {
            allTruncatedRejected = false;
            break;
        }
    }
    check("All truncated prefixes rejected", allTruncatedRejected);

    // 3. Trailing bytes rejected
    auto withTrailing = encoded;
    withTrailing.push_back(0x00);
    check("Trailing bytes rejected", !decodeReceipt(withTrailing).ok);

    // 4. Version tag spoofing ("CR-v2") rejected
    auto spoofedVersion = encoded;
    spoofedVersion[4] = '2';
    check("Spoofed version CR-v2 rejected", !decodeReceipt(spoofedVersion).ok);

    // 5. Malicious huge length prefix (0xFFFFFFFF) rejected without OOM/crash
    auto hugeLen = encoded;
    hugeLen[5] = 0xFF;
    hugeLen[6] = 0xFF;
    hugeLen[7] = 0xFF;
    hugeLen[8] = 0xFF;
    check("Huge length prefix 0xFFFFFFFF rejected safely", !decodeReceipt(hugeLen).ok);

    // 6. Non-ASCII byte in ASCII-only field (charityNumber) rejected
    auto nonAscii = encoded;
    nonAscii[9] = 0x80;
    check("Non-ASCII byte in charityNumber rejected", !decodeReceipt(nonAscii).ok);

    // 7. Invalid UTF-8 in donorName rejected
    Receipt badUtf8 = sample;
    badUtf8.donorName = std::string("\xFF\xFE");
    // encodeReceipt accepts raw bytes in donorName, so decodeReceipt must catch invalid UTF-8
    auto badUtf8Bytes = encodeReceipt(badUtf8);
    check("Invalid UTF-8 in donorName rejected", !decodeReceipt(badUtf8Bytes).ok);

    // 8. Sign + compact QR round trip + verify
    std::vector<std::uint8_t> pk(crypto_sign_PUBLICKEYBYTES), sk(crypto_sign_SECRETKEYBYTES);
    crypto_sign_keypair(pk.data(), sk.data());
    std::vector<std::uint8_t> sig = signReceipt(sample, sk);
    sodium_memzero(sk.data(), sk.size());

    std::string fp = computeKeyFingerprintHex(pk);
    check("Fingerprint is 64 hex chars", fp.size() == 64);

    std::string qr = encodeCompactQr(encoded, sig, fp);
    ParsedQrEnvelope parsed = parseCompactQr(qr);
    check("Compact QR round-trip parses",
          parsed.ok && parsed.payload == encoded && parsed.signature == sig && parsed.keyFingerprint == fp);

    DecodeResult qrDecoded = decodeReceipt(parsed.payload);
    check("Decoded QR receipt verifies with pk",
          qrDecoded.ok && verifyReceipt(qrDecoded.receipt, parsed.signature, pk).valid);

    // 9. T-06: Bit-flip in signature rejected (test all 64 bytes)
    bool allSigBitFlipsRejected = true;
    for (std::size_t i = 0; i < sig.size(); ++i) {
        auto badSig = sig;
        badSig[i] ^= 0x01;
        if (verifyReceipt(sample, badSig, pk).valid) {
            allSigBitFlipsRejected = false;
            break;
        }
    }
    check("T-06: Signature byte bit-flips rejected (64/64)", allSigBitFlipsRejected);

    // 10. T-08: Boundary swap ("AB"+"C" vs "A"+"BC") signature mismatch
    Receipt b1 = sample;
    b1.charityNumber = "AB";
    b1.receiptNumber = "C";
    Receipt b2 = sample;
    b2.charityNumber = "A";
    b2.receiptNumber = "BC";
    std::vector<std::uint8_t> pk2(crypto_sign_PUBLICKEYBYTES), sk2(crypto_sign_SECRETKEYBYTES);
    crypto_sign_keypair(pk2.data(), sk2.data());
    auto sigB1 = signReceipt(b1, sk2);
    sodium_memzero(sk2.data(), sk2.size());
    check("T-08: Field boundary swap rejected by verifyReceipt", !verifyReceipt(b2, sigB1, pk2).valid);

    // 11. Malformed compact QR rejected
    check("Malformed compact QR rejected", !parseCompactQr("CR1.abc.def").ok);
    check("Wrong prefix compact QR rejected", !parseCompactQr("CR2.abc.def." + fp).ok);

    std::cout << "\nSummary: " << (total - failed) << "/" << total << " tests passed.\n";
    return failed == 0 ? 0 : 1;
}
