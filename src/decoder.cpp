#include "decoder.hpp"
#include <sodium.h>
#include <cctype>
#include <stdexcept>

namespace {

constexpr std::size_t kMaxFieldBytes = 4096; // Defensive cap for receipt fields

void ensureSodium() {
    if (sodium_init() < 0) {
        throw std::runtime_error("Failed to initialize libsodium");
    }
}

bool isAsciiString(const std::string& s) {
    for (unsigned char c : s) {
        if (c >= 128) return false;
    }
    return true;
}

bool isValidUtf8(const std::string& s) {
    const std::size_t n = s.size();
    std::size_t i = 0;
    while (i < n) {
        unsigned char c = static_cast<unsigned char>(s[i]);
        if (c <= 0x7F) {
            ++i;
        } else if ((c & 0xE0) == 0xC0) {
            if (i + 1 >= n) return false;
            unsigned char c1 = static_cast<unsigned char>(s[i + 1]);
            if ((c1 & 0xC0) != 0x80) return false;
            std::uint32_t cp = ((c & 0x1F) << 6) | (c1 & 0x3F);
            if (cp < 0x80) return false; // overlong
            i += 2;
        } else if ((c & 0xF0) == 0xE0) {
            if (i + 2 >= n) return false;
            unsigned char c1 = static_cast<unsigned char>(s[i + 1]);
            unsigned char c2 = static_cast<unsigned char>(s[i + 2]);
            if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80) return false;
            std::uint32_t cp = ((c & 0x0F) << 12) | ((c1 & 0x3F) << 6) | (c2 & 0x3F);
            if (cp < 0x800 || (cp >= 0xD800 && cp <= 0xDFFF)) return false;
            i += 3;
        } else if ((c & 0xF8) == 0xF0) {
            if (i + 3 >= n) return false;
            unsigned char c1 = static_cast<unsigned char>(s[i + 1]);
            unsigned char c2 = static_cast<unsigned char>(s[i + 2]);
            unsigned char c3 = static_cast<unsigned char>(s[i + 3]);
            if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80 || (c3 & 0xC0) != 0x80) return false;
            std::uint32_t cp = ((c & 0x07) << 18) | ((c1 & 0x3F) << 12) | ((c2 & 0x3F) << 6) | (c3 & 0x3F);
            if (cp < 0x10000 || cp > 0x10FFFF) return false;
            i += 4;
        } else {
            return false;
        }
    }
    return true;
}

bool readUint32BE(const std::vector<std::uint8_t>& buf, std::size_t& offset, std::uint32_t& out) {
    if (offset > buf.size() || buf.size() - offset < 4) return false;
    out = (static_cast<std::uint32_t>(buf[offset]) << 24) |
          (static_cast<std::uint32_t>(buf[offset + 1]) << 16) |
          (static_cast<std::uint32_t>(buf[offset + 2]) << 8) |
          static_cast<std::uint32_t>(buf[offset + 3]);
    offset += 4;
    return true;
}

bool readUint64BE(const std::vector<std::uint8_t>& buf, std::size_t& offset, std::uint64_t& out) {
    if (offset > buf.size() || buf.size() - offset < 8) return false;
    out = (static_cast<std::uint64_t>(buf[offset]) << 56) |
          (static_cast<std::uint64_t>(buf[offset + 1]) << 48) |
          (static_cast<std::uint64_t>(buf[offset + 2]) << 40) |
          (static_cast<std::uint64_t>(buf[offset + 3]) << 32) |
          (static_cast<std::uint64_t>(buf[offset + 4]) << 24) |
          (static_cast<std::uint64_t>(buf[offset + 5]) << 16) |
          (static_cast<std::uint64_t>(buf[offset + 6]) << 8) |
          static_cast<std::uint64_t>(buf[offset + 7]);
    offset += 8;
    return true;
}

bool readLengthPrefixedString(const std::vector<std::uint8_t>& buf, std::size_t& offset, std::string& out) {
    std::uint32_t len = 0;
    if (!readUint32BE(buf, offset, len)) return false;
    if (len > kMaxFieldBytes) return false;
    if (offset > buf.size() || buf.size() - offset < len) return false;
    out.assign(reinterpret_cast<const char*>(buf.data() + offset), len);
    offset += len;
    return true;
}

} // namespace

DecodeResult decodeReceipt(const std::vector<std::uint8_t>& bytes) {
    if (bytes.size() < 5) {
        return {false, "Payload too short for CR-v1 header", {}};
    }
    if (std::string(bytes.begin(), bytes.begin() + 5) != "CR-v1") {
        return {false, "Invalid version tag (expected CR-v1)", {}};
    }

    std::size_t offset = 5;
    Receipt r;

    if (!readLengthPrefixedString(bytes, offset, r.charityNumber)) {
        return {false, "Truncated or oversized charityNumber field", {}};
    }
    if (!readLengthPrefixedString(bytes, offset, r.receiptNumber)) {
        return {false, "Truncated or oversized receiptNumber field", {}};
    }
    if (!readLengthPrefixedString(bytes, offset, r.donorName)) {
        return {false, "Truncated or oversized donorName field", {}};
    }
    if (!readUint64BE(bytes, offset, r.amountPaise)) {
        return {false, "Truncated amountPaise field", {}};
    }
    if (!readLengthPrefixedString(bytes, offset, r.donationDate)) {
        return {false, "Truncated or oversized donationDate field", {}};
    }
    if (!readLengthPrefixedString(bytes, offset, r.financialYear)) {
        return {false, "Truncated or oversized financialYear field", {}};
    }
    if (!readLengthPrefixedString(bytes, offset, r.section)) {
        return {false, "Truncated or oversized section field", {}};
    }

    if (offset != bytes.size()) {
        return {false, "Unexpected trailing bytes after CR-v1 payload", {}};
    }

    if (!isAsciiString(r.charityNumber) || !isAsciiString(r.receiptNumber) ||
        !isAsciiString(r.donationDate) || !isAsciiString(r.financialYear) ||
        !isAsciiString(r.section)) {
        return {false, "Non-ASCII characters in ASCII-only receipt field", {}};
    }
    if (!isValidUtf8(r.donorName)) {
        return {false, "Invalid UTF-8 encoding in donorName", {}};
    }

    try {
        std::vector<std::uint8_t> reencoded = encodeReceipt(r);
        if (reencoded != bytes) {
            return {false, "Non-canonical CR-v1 encoding", {}};
        }
    } catch (const std::exception& e) {
        return {false, std::string("CR-v1 validation failed: ") + e.what(), {}};
    }

    return {true, "Decoded CR-v1 payload successfully", r};
}

std::string toBase64(const std::vector<std::uint8_t>& bytes) {
    ensureSodium();
    std::size_t b64Len = sodium_base64_encoded_len(bytes.size(), sodium_base64_VARIANT_ORIGINAL);
    std::string out(b64Len, '\0');
    sodium_bin2base64(out.data(), b64Len, bytes.data(), bytes.size(), sodium_base64_VARIANT_ORIGINAL);
    if (!out.empty() && out.back() == '\0') out.pop_back();
    return out;
}

std::vector<std::uint8_t> fromBase64(const std::string& b64) {
    ensureSodium();
    if (b64.empty()) return {};
    std::vector<std::uint8_t> out(b64.size());
    std::size_t binLen = 0;
    const char* end = nullptr;
    if (sodium_base642bin(out.data(), out.size(), b64.data(), b64.size(), nullptr, &binLen, &end,
                          sodium_base64_VARIANT_ORIGINAL) != 0 ||
        end != b64.data() + b64.size()) {
        throw std::invalid_argument("Invalid standard Base64 input");
    }
    out.resize(binLen);
    return out;
}

std::string toBase64Url(const std::vector<std::uint8_t>& bytes) {
    ensureSodium();
    std::size_t b64Len = sodium_base64_encoded_len(bytes.size(), sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    std::string out(b64Len, '\0');
    sodium_bin2base64(out.data(), b64Len, bytes.data(), bytes.size(), sodium_base64_VARIANT_URLSAFE_NO_PADDING);
    if (!out.empty() && out.back() == '\0') out.pop_back();
    return out;
}

std::vector<std::uint8_t> fromBase64Url(const std::string& b64u) {
    ensureSodium();
    if (b64u.empty()) return {};
    std::vector<std::uint8_t> out(b64u.size());
    std::size_t binLen = 0;
    const char* end = nullptr;
    if (sodium_base642bin(out.data(), out.size(), b64u.data(), b64u.size(), nullptr, &binLen, &end,
                          sodium_base64_VARIANT_URLSAFE_NO_PADDING) != 0 ||
        end != b64u.data() + b64u.size()) {
        throw std::invalid_argument("Invalid Base64url input");
    }
    out.resize(binLen);
    return out;
}

std::string computeKeyFingerprintHex(const std::vector<std::uint8_t>& publicKey) {
    ensureSodium();
    if (publicKey.size() != crypto_sign_PUBLICKEYBYTES) {
        throw std::invalid_argument("Invalid public key length (expected 32 bytes)");
    }
    unsigned char hash[crypto_hash_sha256_BYTES];
    crypto_hash_sha256(hash, publicKey.data(), publicKey.size());
    char hex[crypto_hash_sha256_BYTES * 2 + 1];
    sodium_bin2hex(hex, sizeof(hex), hash, sizeof(hash));
    return std::string(hex);
}
