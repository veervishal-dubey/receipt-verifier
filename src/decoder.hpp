#pragma once
#include "receipt.hpp"
#include <cstdint>
#include <string>
#include <vector>

struct DecodeResult {
    bool ok;
    std::string reason;
    Receipt receipt;
};

// Strictly parses canonical CR-v1 bytes into a Receipt struct.
// Enforces version tag, bounds checking, UTF-8 validity, ASCII constraints,
// section allowlist, financialYear consistency, no trailing bytes, and
// canonical re-encoding equality.
DecodeResult decodeReceipt(const std::vector<std::uint8_t>& bytes);

// Base64 helpers backed by libsodium (constant-time, strict validation).
std::string toBase64(const std::vector<std::uint8_t>& bytes);
std::vector<std::uint8_t> fromBase64(const std::string& b64);

std::string toBase64Url(const std::vector<std::uint8_t>& bytes);
std::vector<std::uint8_t> fromBase64Url(const std::string& b64u);

// Computes lowercase hex SHA-256 fingerprint of a 32-byte Ed25519 public key.
std::string computeKeyFingerprintHex(const std::vector<std::uint8_t>& publicKey);
