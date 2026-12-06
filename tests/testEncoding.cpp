#include "receipt.hpp"
#include <cassert>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

using namespace std;
// A known-good receipt to test against
Receipt makeSample() {
    return Receipt{
        "AAATS1234F",   // charityNumber
        "2026-0042",    // receiptNumber
        "Priya",        // donorName
        500000,         // amountPaise (Rs 5,000)
        "2026-11-30",   // donationDate
        "2026-27",      // financialYear
        "80G"           // section
    };
}


// =========================================================================================
// Byte-by-Byte Wire Layout for makeSample() (Total: 81 bytes, indices 0..80)
// =========================================================================================
// Indices | Size | Field             | Hex Bytes                        | Notes
// --------+------+-------------------+----------------------------------+------------------
//  0 -  4 |  5 B | versionTag        | 43 52 2D 76 31                   | "CR-v1" (no len)
//  5 -  8 |  4 B | charityNumber len | 00 00 00 0A                      | 10 (uint32 BE)
//  9 - 18 | 10 B | charityNumber val | 41 41 41 54 53 31 32 33 34 46    | "AAATS1234F"
// 19 - 22 |  4 B | receiptNumber len | 00 00 00 09                      | 9 (uint32 BE)
// 23 - 31 |  9 B | receiptNumber val | 32 30 32 36 2D 30 30 34 32       | "2026-0042"
// 32 - 35 |  4 B | donorName len     | 00 00 00 05                      | 5 (uint32 BE)
// 36 - 40 |  5 B | donorName val     | 50 72 69 79 61                   | "Priya"
// 41 - 48 |  8 B | amountPaise       | 00 00 00 00 00 07 A1 20          | 500000 (uint64 BE)
// 49 - 52 |  4 B | donationDate len  | 00 00 00 0A                      | 10 (uint32 BE)
// 53 - 62 | 10 B | donationDate val  | 32 30 32 36 2D 31 31 2D 33 30    | "2026-11-30"
// 63 - 66 |  4 B | financialYear len | 00 00 00 07                      | 7 (uint32 BE)
// 67 - 73 |  7 B | financialYear val | 32 30 32 36 2D 32 37             | "2026-27"
// 74 - 77 |  4 B | section len       | 00 00 00 03                      | 3 (uint32 BE)
// 78 - 80 |  3 B | section val       | 38 30 47                         | "80G"
// =========================================================================================

int main() {

    vector <uint8_t> encodedReceipt = encodeReceipt(makeSample());

    // Check 1: version tag is the first five bytes
    string tag = "CR-v1";
    string versionTag(encodedReceipt.begin(), encodedReceipt.begin() + tag.size());
    assert(versionTag == tag);

    // Check 2: same input gives identical bytes
    vector <uint8_t> encodedAgain = encodeReceipt(makeSample());
    assert(encodedReceipt == encodedAgain);

    // Check 3: "A,B" and "A" produce different bytes   
    Receipt r1 = makeSample();
    r1.charityNumber = "AB";
    r1.receiptNumber = "C";
    Receipt r2 = makeSample();
    r2.charityNumber = "A";
    r2.receiptNumber = "BC";
    assert(encodeReceipt(r1) != encodeReceipt(r2));

    // Check 4: first string's length prefix is 4 bytes big-endian, and equals the charity number's length (10)
    
    assert(encodedReceipt[5] == 0x00);
    assert(encodedReceipt[6] == 0x00);
    assert(encodedReceipt[7] == 0x00);
    assert(encodedReceipt[8] == 0x0A);

    // Check 5: amount occupies exactly 8 bytes after donor name
    int amountOffset = 41;
    vector <uint8_t> amountBytes(encodedReceipt.begin() + amountOffset, encodedReceipt.begin() + amountOffset + 8);
    vector <uint8_t> expectedAmount = {0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0xA1, 0x20};
    assert(amountBytes == expectedAmount);

    // Check 6: a date that isn't 10 bytes throws length_error
    Receipt r3 = makeSample();
    r3.donationDate = "2023-1-04";
    bool threwLengthError = false;
    try {
        (void)encodeReceipt(r3);
    } catch (const length_error&) {
        threwLengthError = true;
    }
    assert(threwLengthError);

    // check 7: check financial year as yyyy-yy with the second year as successor of first
    Receipt r4 = makeSample();
    r4.financialYear = "2026-28";
    bool threwYearError = false;
    try{
        (void)encodeReceipt(r4);
    } catch(const invalid_argument&){
        threwYearError = true;
    }
    assert(threwYearError);
    cout << "all encoding checks passed\n";
    return 0;
}