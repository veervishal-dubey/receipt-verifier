#pragma once
#include <cstdint>
#include <string>
#include <vector>

struct Receipt {
    std::string charityNumber;   // PAN-style charity number
    std::string receiptNumber;
    std::string donorName;
    std::uint64_t amountPaise;
    std::string donationDate;    // strictly yyyy-mm-dd
    std::string financialYear;   // yyyy-yy
    std::string section;         // "80G" or "80GGC"
};

std::vector<std::uint8_t> encodeReceipt(const Receipt& receipt);