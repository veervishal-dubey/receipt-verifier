Receipt encoding format (CR-v1)

Version tag:
  "CR-v1", 5 ASCII bytes, no length prefix. Always the first bytes of the output.

Fields, in this fixed order:
  1. charityNumber    string, ASCII
  2. receiptNumber    string, ASCII
  3. donorName        string, UTF-8, NFC-normalised before encoding
  4. amountPaise      uint64, big-endian, exactly 8 bytes, no length prefix
  5. donationDate     string, ASCII, exactly 10 bytes, YYYY-MM-DD
  6. financialYear    string, ASCII
  7. section          string, ASCII, "80G" or "80GGC"

String encoding:
  length  uint32, big-endian, 4 bytes, equal to the number of bytes in the value
  value   the bytes of the string, no terminator

Errors:
  - donationDate not exactly 10 bytes: reject (length_error)
  - section not "80G" or "80GGC": reject (invalid_argument)
  - ASCII-only fields containing non-ASCII bytes: reject (length_error)
  - Any string longer than UINT32_MAX bytes: reject (length_error)
  - financialYear not yyyy-yy, or second year not first year + 1: reject (invalid_argument)

Non-goals:
  - Date validity (e.g. 2026-13-45) is the caller's responsibility, not checked by the encoder.
  - NFC normalisation is specified but not yet implemented.