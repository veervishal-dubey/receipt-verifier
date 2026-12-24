#pragma once
#include "receipt.hpp"
#include <cstdint>
#include <string>
#include <vector>

// encodeReceipt(receipt) then crypto_sign_detached. Returns the 64-byte signature.
// Throws std::invalid_argument on a wrong-size key, std::runtime_error if signing fails.
std::vector<std::uint8_t> signReceipt(const Receipt &receipt, const std::vector<std::uint8_t> &secretKey);

// <XDG_CONFIG_HOME or APPDATA or ~/.config>/receipt-verifier/signing.key, i.e. outside the repo.
std::string defaultKeyPath();

// Makes a new keypair, encrypts the secret key with the passphrase (Argon2id + XSalsa20-Poly1305)
// and writes it to `path` (owner-only perms). Returns the 32-byte public key to publish.
// The secret key is wiped before returning.
std::vector<std::uint8_t> generateAndStoreKey(const std::string &path, const std::string &passphrase);

// Decrypts the stored key. Caller must sodium_memzero() the result when done.
// Throws on a missing/corrupt file or wrong passphrase.
std::vector<std::uint8_t> loadSecretKey(const std::string &path, const std::string &passphrase);
