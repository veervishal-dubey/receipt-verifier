#include "receipt.hpp"
#include <vector>
#include <iostream>
#include <sodium.h>
#include <stdexcept>
#include <cctype>
using namespace std;

// helper to check valid financial years

static bool isValidFinancialYear(const std::string &fy)
{
    if (fy.size() != 7 || fy[4] != '-')
        return false;
    for (std::size_t i : {0, 1, 2, 3, 5, 6})
    {
        if (!std::isdigit(static_cast<unsigned char>(fy[i])))
            return false;
    }
    int start = std::stoi(fy.substr(0, 4));
    int end = std::stoi(fy.substr(5, 2));
    return end == (start + 1) % 100;
}
// helper functions to convert uint32_t to bigendian
// big endian conversion: right shift by ((n-1)*8) and mask with 0xFF
void appendUint32BE(uint32_t value, vector <uint8_t> &bytes){
    bytes.push_back((value>>24) & 0xFF);
    bytes.push_back((value>>16) & 0xFF);
    bytes.push_back((value>>8) & 0xFF);
    bytes.push_back((value) & 0xFF);
}

void appendUint64BE(uint64_t value, vector <uint8_t> &bytes){
    bytes.push_back((value>>56) & 0xFF);
    bytes.push_back((value>>48) & 0xFF);
    bytes.push_back((value>>40) & 0xFF);
    bytes.push_back((value>>32) & 0xFF);
    bytes.push_back((value>>24) & 0xFF);
    bytes.push_back((value>>16) & 0xFF);
    bytes.push_back((value>>8) & 0xFF);
    bytes.push_back((value) & 0xFF);
}

// helper function to encode strings
// in memory, a string is a sequence of characters, and a character and uint8 are the same thing because both are 1 byte
void appendString(const string & str, vector <uint8_t> & bytes){
    if (str.size() > UINT32_MAX)
    {
        throw length_error("String exceeds the uint32 max limit");
    }
    appendUint32BE(static_cast<uint32_t>(str.size()), bytes);
    bytes.insert(bytes.end(), str.begin(), str.end());
}

// for test purposes 
// void appendStringNoLength(const string& str, vector<uint8_t>& bytes){
//     bytes.insert(bytes.end(), str.begin(), str.end());
// }

vector <uint8_t> encodeReceipt(const Receipt &receipt){
    vector <uint8_t> encoderOutput;
    string versionTag = "CR-v1";
    string charityNumber = receipt.charityNumber; //Pan style charity number
    string receiptNumber = receipt.receiptNumber;
    string donorName = receipt.donorName;
    uint64_t amountPaise = receipt.amountPaise;
    string donationDate = receipt.donationDate; //strictly in yyyy-mm-dd format

    // check here to see if donationDate is the correct lenght
    if (donationDate.size() != 10)
    {
        throw length_error("The donation date is not 10 bytes long");
        return {};
    }
    string financialYear = receipt.financialYear; //in yyyy-yy format
    string section = receipt.section;
    // check the receipt section

    if (section != "80G" && section != "80GGC")
    {
        throw invalid_argument("Section should be 80G or 80GGC");
        return {};
    }

    // lambda helper to find ascii sizes
    auto isAscii = [](const string & str){
        for (unsigned char c : str)
        {
            if (c >= 128) return false;
        }
        return true;
    };

    if(!isAscii(charityNumber) || !isAscii(receiptNumber) || !isAscii(donationDate) || !isAscii(financialYear))
    {
        throw length_error("Some of the fields exceed 128 bytes.");
        return {};
    }

    if (!isValidFinancialYear(financialYear))
    {
        throw invalid_argument("financialYear must be yyyy-yy with the second year following the first");
    }

    // encode the reciept into the output vector

    encoderOutput.insert(encoderOutput.end(), versionTag.begin(), versionTag.end());
    appendString(charityNumber, encoderOutput);
    appendString(receiptNumber, encoderOutput);
    appendString(donorName, encoderOutput);
    appendUint64BE(amountPaise, encoderOutput);
    appendString(donationDate, encoderOutput);
    appendString(financialYear, encoderOutput);
    appendString(section, encoderOutput);
    
    return encoderOutput;
}