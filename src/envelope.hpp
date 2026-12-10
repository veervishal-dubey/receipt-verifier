#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct ReceiptEnvelope {
    std::string format = "CR-ENV-v1";
    std::string payloadB64;
    std::string signatureB64;
    std::string keyFingerprint;
    std::string charityNumber;
};

struct ParsedQrEnvelope {
    bool ok;
    std::string reason;
    std::vector<std::uint8_t> payload;
    std::vector<std::uint8_t> signature;
    std::string keyFingerprint;
};

// Encodes compact QR string: "CR1.<base64url(payload)>.<base64url(sig)>.<fingerprintHex>"
std::string encodeCompactQr(
    const std::vector<std::uint8_t>& payload,
    const std::vector<std::uint8_t>& signature,
    const std::string& keyFingerprintHex);

// Strictly parses compact QR string and validates lengths/hex format.
ParsedQrEnvelope parseCompactQr(const std::string& qrText);
