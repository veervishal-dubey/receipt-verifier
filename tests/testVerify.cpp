#include "../src/receipt.hpp"
#include "../src/verify.hpp"
#include <sodium.h>
#include <iostream>
#include <vector>
#include <string>

int main()
{
    if (sodium_init() < 0)
    {
        std::cerr << "Failed to initialize libsodium\n";
        return 1;
    }

    // Generate issuer keypair
    std::vector<std::uint8_t> pk(crypto_sign_PUBLICKEYBYTES);
    std::vector<std::uint8_t> sk(crypto_sign_SECRETKEYBYTES);
    crypto_sign_keypair(pk.data(), sk.data());

    // Valid baseline receipt
    Receipt validReceipt{
        "AAACT1234A",    // 1. charityNumber
        "REC-2026-0001", // 2. receiptNumber
        "Aarav Sharma",  // 3. donorName
        500000,          // 4. amountPaise (Rs. 5000.00)
        "2026-04-01",    // 5. donationDate
        "2026-27",       // 6. financialYear
        "80G"            // 7. section
    };

    // Sign the baseline receipt
    std::vector<std::uint8_t> encoded = encodeReceipt(validReceipt);
    std::vector<std::uint8_t> sig(crypto_sign_BYTES);
    crypto_sign_detached(sig.data(), nullptr, encoded.data(), encoded.size(), sk.data());
    sodium_memzero(sk.data(), sk.size());

    int total = 0;
    int failed = 0;
    auto check = [&](const std::string &name, const VerifyResult &res, bool expectedValid, bool expectEncodingRejection = false)
    {
        total++;
        bool isEncodingFailure = res.reason.find("encoding failed") != std::string::npos;
        bool ok = (res.valid == expectedValid) && (isEncodingFailure == expectEncodingRejection);

        if (ok)
        {
            std::cout << "[PASS] " << name << " -> " << res.reason << "\n";
        }
        else
        {
            std::cerr << "[FAIL] " << name << " -> " << res.reason << "\n";
            failed++;
        }
    };

    // Test 1: Valid receipt
    check("Valid receipt", verifyReceipt(validReceipt, sig, pk), true);

    // Test 2: Wrong public key
    std::vector<std::uint8_t> wrongPk(crypto_sign_PUBLICKEYBYTES);
    std::vector<std::uint8_t> wrongSk(crypto_sign_SECRETKEYBYTES);
    crypto_sign_keypair(wrongPk.data(), wrongSk.data());
    sodium_memzero(wrongSk.data(), wrongSk.size());
    check("Wrong public key", verifyReceipt(validReceipt, sig, wrongPk), false);

    // Tests 3-9: Tamper each of the 7 fields individually
    Receipt r1 = validReceipt;
    r1.charityNumber = "AAACT1234B";
    check("Tamper charityNumber", verifyReceipt(r1, sig, pk), false);

    Receipt r2 = validReceipt;
    r2.receiptNumber = "REC-2026-0002";
    check("Tamper receiptNumber", verifyReceipt(r2, sig, pk), false);

    Receipt r3 = validReceipt;
    r3.donorName = "Aarav Verma";
    check("Tamper donorName", verifyReceipt(r3, sig, pk), false);

    Receipt r4 = validReceipt;
    r4.amountPaise = 500001;
    check("Tamper amountPaise", verifyReceipt(r4, sig, pk), false);

    Receipt r5 = validReceipt;
    r5.donationDate = "2026-04-02";
    check("Tamper donationDate", verifyReceipt(r5, sig, pk), false);

    Receipt r6 = validReceipt;
    r6.financialYear = "2025-26";
    check("Tamper financialYear", verifyReceipt(r6, sig, pk), false);

    Receipt r7 = validReceipt;
    r7.section = "80GGC";
    check("Tamper section", verifyReceipt(r7, sig, pk), false);

    // Tests 10-11: malformed financialYear must be rejected by encoding
    Receipt r8 = validReceipt;
    r8.financialYear = "2026-2027";
    check("Malformed financialYear", verifyReceipt(r8, sig, pk), false, true);

    Receipt r9 = validReceipt;
    r9.financialYear = "2026-28"; // second year should be 27
    check("Inconsistent financialYear", verifyReceipt(r9, sig, pk), false, true);

    std::cout << "\nSummary: " << (total - failed) << "/" << total << " tests passed.\n";
    return failed == 0 ? 0 : 1;
}