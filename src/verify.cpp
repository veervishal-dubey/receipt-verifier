#include "verify.hpp"
#include <sodium.h>
#include <exception>

VerifyResult verifyReceipt(
    const Receipt &receipt,
    const std::vector<std::uint8_t> &signature,
    const std::vector<std::uint8_t> &publicKey)
{
    if (signature.size() != crypto_sign_BYTES)
    {
        return {false, "Invalid signature length (expected 64 bytes)"};
    }
    if (publicKey.size() != crypto_sign_PUBLICKEYBYTES)
    {
        return {false, "Invalid public key length (expected 32 bytes)"};
    }

    std::vector<std::uint8_t> encoded;
    try
    {
        encoded = encodeReceipt(receipt);
    }
    catch (const std::exception &e)
    {
        return {false, std::string("Receipt encoding failed: ") + e.what()};
    }

    int status = crypto_sign_verify_detached(
        signature.data(),
        encoded.data(),
        encoded.size(),
        publicKey.data());

    if (status != 0)
    {
        return {false, "Signature verification failed (tampered receipt or wrong public key)"};
    }

    return {true, "Receipt verified successfully"};
}