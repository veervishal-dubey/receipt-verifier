#include "../src/keys.hpp"
#include "../src/verify.hpp"
#include <sodium.h>
#include <cstdio>
#include <iostream>
#include <stdexcept>

int main()
{
    if (sodium_init() < 0)
    {
        std::cerr << "Failed to initialize libsodium\n";
        return 1;
    }

    int failed = 0, total = 0;
    auto check = [&](const std::string &name, bool ok)
    {
        total++;
        std::cout << (ok ? "[PASS] " : "[FAIL] ") << name << "\n";
        if (!ok) failed++;
    };

    Receipt known{"AAACT1234A", "REC-2026-0001", "Aarav Sharma", 500000, "2026-04-01", "2026-27", "80G"};

    // Fixed seed -> fixed keypair, so the known receipt always gets the same signature.
    unsigned char seed[crypto_sign_SEEDBYTES];
    for (std::size_t i = 0; i < sizeof seed; i++) seed[i] = static_cast<unsigned char>(i);
    std::vector<std::uint8_t> pk(crypto_sign_PUBLICKEYBYTES), sk(crypto_sign_SECRETKEYBYTES);
    crypto_sign_seed_keypair(pk.data(), sk.data(), seed);
    sodium_memzero(seed, sizeof seed);

    std::vector<std::uint8_t> sig = signReceipt(known, sk);
    check("Signature is 64 bytes", sig.size() == 64);
    check("Signing is deterministic", signReceipt(known, sk) == sig);
    check("Signature verifies", verifyReceipt(known, sig, pk).valid);
    Receipt tampered = known;
    tampered.amountPaise = 500001;
    check("Tampered receipt rejected", !verifyReceipt(tampered, sig, pk).valid);

    bool threw = false;
    try { signReceipt(known, std::vector<std::uint8_t>(10)); } catch (const std::invalid_argument &) { threw = true; }
    check("Wrong-size secret key rejected", threw);

    sodium_memzero(sk.data(), sk.size());
    // Note: this only shows sodium_memzero works. It does not prove signReceipt wipes its inputs.
    check("sodium_memzero clears a buffer", sodium_is_zero(sk.data(), sk.size()) == 1);

    // Encrypted key file round trip. Clear any leftover file from an earlier crashed run first.
    const std::string path = "build/test_signing.key";
    std::remove(path.c_str());

    std::vector<std::uint8_t> storedPk = generateAndStoreKey(path, "correct horse");
    std::vector<std::uint8_t> loaded = loadSecretKey(path, "correct horse");
    std::vector<std::uint8_t> sig2 = signReceipt(known, loaded);
    sodium_memzero(loaded.data(), loaded.size());
    check("Stored key signs, stored pk verifies", verifyReceipt(known, sig2, storedPk).valid);

    threw = false;
    try { loadSecretKey(path, "wrong passphrase"); } catch (const std::runtime_error &) { threw = true; }
    check("Wrong passphrase rejected", threw);

    threw = false;
    try { generateAndStoreKey(path, "another"); } catch (const std::runtime_error &) { threw = true; }
    check("Overwrite of existing key refused", threw);

    // The refused overwrite must leave the original key intact.
    std::vector<std::uint8_t> stillLoaded = loadSecretKey(path, "correct horse");
    std::vector<std::uint8_t> sig3 = signReceipt(known, stillLoaded);
    sodium_memzero(stillLoaded.data(), stillLoaded.size());
    check("Original key survives refused overwrite", verifyReceipt(known, sig3, storedPk).valid);

    std::remove(path.c_str());

    std::cout << "\nSummary: " << (total - failed) << "/" << total << " tests passed.\n";
    return failed == 0 ? 0 : 1;
}