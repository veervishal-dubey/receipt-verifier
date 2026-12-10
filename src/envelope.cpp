#include "envelope.hpp"
#include "decoder.hpp"
#include <sodium.h>
#include <cctype>
#include <stdexcept>

namespace {

bool isLowerHex64(const std::string& s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            return false;
        }
    }
    return true;
}

} // namespace

std::string encodeCompactQr(
    const std::vector<std::uint8_t>& payload,
    const std::vector<std::uint8_t>& signature,
    const std::string& keyFingerprintHex) {
    if (signature.size() != crypto_sign_BYTES) {
        throw std::invalid_argument("Invalid signature length for compact QR");
    }
    if (!isLowerHex64(keyFingerprintHex)) {
        throw std::invalid_argument("Invalid key fingerprint hex (expected 64 lowercase hex chars)");
    }
    return "CR1." + toBase64Url(payload) + "." + toBase64Url(signature) + "." + keyFingerprintHex;
}

ParsedQrEnvelope parseCompactQr(const std::string& qrText) {
    if (qrText.size() > 16384) {
        return {false, "QR payload exceeds maximum allowed size", {}, {}, ""};
    }

    std::vector<std::string> parts;
    std::size_t start = 0;
    while (true) {
        std::size_t dot = qrText.find('.', start);
        if (dot == std::string::npos) {
            parts.push_back(qrText.substr(start));
            break;
        }
        parts.push_back(qrText.substr(start, dot - start));
        start = dot + 1;
        if (parts.size() > 4) {
            return {false, "Malformed compact QR (too many segments)", {}, {}, ""};
        }
    }

    if (parts.size() != 4 || parts[0] != "CR1") {
        return {false, "Malformed compact QR (expected CR1.<payload>.<sig>.<fingerprint>)", {}, {}, ""};
    }
    if (parts[1].empty() || parts[2].empty() || !isLowerHex64(parts[3])) {
        return {false, "Invalid compact QR fields or fingerprint format", {}, {}, ""};
    }

    std::vector<std::uint8_t> payload;
    std::vector<std::uint8_t> sig;
    try {
        payload = fromBase64Url(parts[1]);
        sig = fromBase64Url(parts[2]);
    } catch (const std::exception& e) {
        return {false, std::string("Invalid Base64url in compact QR: ") + e.what(), {}, {}, ""};
    }

    if (sig.size() != crypto_sign_BYTES) {
        return {false, "Invalid signature length in compact QR (expected 64 bytes)", {}, {}, ""};
    }

    return {true, "Parsed compact QR", std::move(payload), std::move(sig), parts[3]};
}
