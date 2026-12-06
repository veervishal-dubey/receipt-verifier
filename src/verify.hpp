#pragma once
#include "receipt.hpp"
#include <cstdint>
#include <string>
#include <vector>

struct VerifyResult
{
    bool valid;
    std::string reason;
};

VerifyResult verifyReceipt(
    const Receipt &receipt,
    const std::vector<std::uint8_t> &signature,
    const std::vector<std::uint8_t> &publicKey);