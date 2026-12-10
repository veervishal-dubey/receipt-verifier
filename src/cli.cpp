#include "decoder.hpp"
#include "envelope.hpp"
#include "json_min.hpp"
#include "keys.hpp"
#include "receipt.hpp"
#include "verify.hpp"
#include <sodium.h>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

struct StringZeroGuard {
    std::string& ref;
    ~StringZeroGuard() {
        if (!ref.empty()) {
            sodium_memzero(ref.data(), ref.size());
        }
    }
};

struct BytesZeroGuard {
    std::vector<std::uint8_t>& ref;
    ~BytesZeroGuard() {
        if (!ref.empty()) {
            sodium_memzero(ref.data(), ref.size());
        }
    }
};

std::string readStdinAll() {
    std::ostringstream oss;
    oss << std::cin.rdbuf();
    return oss.str();
}

const std::string& reqString(const json_min::Value& obj, const std::string& key) {
    const json_min::Value* v = obj.find(key);
    if (!v || !v->isString()) {
        throw std::invalid_argument("Missing or invalid string field: " + key);
    }
    return v->asString();
}

Receipt receiptFromJson(const json_min::Value& obj) {
    const json_min::Value* rv = obj.find("receipt");
    const json_min::Value& r = rv ? *rv : obj;
    if (!r.isObject()) {
        throw std::invalid_argument("Expected receipt object");
    }
    Receipt out;
    out.charityNumber = reqString(r, "charityNumber");
    out.receiptNumber = reqString(r, "receiptNumber");
    out.donorName = reqString(r, "donorName");
    const json_min::Value* amt = r.find("amountPaise");
    if (!amt) throw std::invalid_argument("Missing field: amountPaise");
    out.amountPaise = amt->asUInt64();
    out.donationDate = reqString(r, "donationDate");
    out.financialYear = reqString(r, "financialYear");
    out.section = reqString(r, "section");
    return out;
}

json_min::Object receiptToJson(const Receipt& r) {
    json_min::Object obj;
    obj["charityNumber"] = json_min::Value(r.charityNumber);
    obj["receiptNumber"] = json_min::Value(r.receiptNumber);
    obj["donorName"] = json_min::Value(r.donorName);
    obj["amountPaise"] = json_min::Value(r.amountPaise);
    obj["donationDate"] = json_min::Value(r.donationDate);
    obj["financialYear"] = json_min::Value(r.financialYear);
    obj["section"] = json_min::Value(r.section);
    return obj;
}

void writeError(const std::string& msg) {
    json_min::Object err;
    err["ok"] = json_min::Value(false);
    err["error"] = json_min::Value(msg);
    std::cout << json_min::stringify(json_min::Value(err)) << "\n";
}

} // namespace

int main(int argc, char** argv) {
    if (sodium_init() < 0) {
        writeError("Failed to initialize libsodium");
        return 1;
    }

    if (argc != 2) {
        writeError("Usage: receipt_cli <keygen|fingerprint|encode|decode|sign|verify|parse-qr> (JSON via stdin)");
        return 2;
    }

    std::string cmd = argv[1];
    std::string rawInput = readStdinAll();
    StringZeroGuard inputGuard{rawInput};

    try {
        json_min::Value req = json_min::Parser(rawInput).parse();
        if (!req.isObject()) {
            throw std::invalid_argument("Input JSON must be an object");
        }

        if (cmd == "keygen") {
            std::string keyPath = reqString(req, "keyPath");
            std::string passphrase = reqString(req, "passphrase");
            StringZeroGuard passGuard{passphrase};
            if (passphrase.size() < 8) {
                throw std::invalid_argument("Passphrase must be at least 8 characters");
            }

            std::vector<std::uint8_t> pk = generateAndStoreKey(keyPath, passphrase);
            std::string fp = computeKeyFingerprintHex(pk);

            json_min::Object res;
            res["ok"] = json_min::Value(true);
            res["publicKeyB64"] = json_min::Value(toBase64(pk));
            res["fingerprint"] = json_min::Value(fp);
            std::cout << json_min::stringify(json_min::Value(res)) << "\n";
            return 0;
        }

        if (cmd == "fingerprint") {
            std::vector<std::uint8_t> pk = fromBase64(reqString(req, "publicKeyB64"));
            std::string fp = computeKeyFingerprintHex(pk);
            json_min::Object res;
            res["ok"] = json_min::Value(true);
            res["fingerprint"] = json_min::Value(fp);
            std::cout << json_min::stringify(json_min::Value(res)) << "\n";
            return 0;
        }

        if (cmd == "encode") {
            Receipt r = receiptFromJson(req);
            std::vector<std::uint8_t> encoded = encodeReceipt(r);
            json_min::Object res;
            res["ok"] = json_min::Value(true);
            res["payloadB64"] = json_min::Value(toBase64(encoded));
            std::cout << json_min::stringify(json_min::Value(res)) << "\n";
            return 0;
        }

        if (cmd == "decode") {
            std::vector<std::uint8_t> raw = fromBase64(reqString(req, "payloadB64"));
            DecodeResult dr = decodeReceipt(raw);
            if (!dr.ok) {
                json_min::Object res;
                res["ok"] = json_min::Value(false);
                res["error"] = json_min::Value(dr.reason);
                std::cout << json_min::stringify(json_min::Value(res)) << "\n";
                return 1;
            }
            json_min::Object res;
            res["ok"] = json_min::Value(true);
            res["receipt"] = json_min::Value(receiptToJson(dr.receipt));
            std::cout << json_min::stringify(json_min::Value(res)) << "\n";
            return 0;
        }

        if (cmd == "sign") {
            std::string keyPath = reqString(req, "keyPath");
            std::string passphrase = reqString(req, "passphrase");
            StringZeroGuard passGuard{passphrase};
            Receipt r = receiptFromJson(req);

            std::vector<std::uint8_t> sk = loadSecretKey(keyPath, passphrase);
            BytesZeroGuard skGuard{sk};

            // Derive public key directly from Ed25519 64-byte sk (last 32 bytes in libsodium).
            std::vector<std::uint8_t> pk(crypto_sign_PUBLICKEYBYTES);
            if (crypto_sign_ed25519_sk_to_pk(pk.data(), sk.data()) != 0) {
                throw std::runtime_error("Failed to extract public key from secret key");
            }
            std::string fp = computeKeyFingerprintHex(pk);

            std::vector<std::uint8_t> payload = encodeReceipt(r);
            std::vector<std::uint8_t> sig = signReceipt(r, sk);

            std::string payloadB64 = toBase64(payload);
            std::string sigB64 = toBase64(sig);
            std::string compactQr = encodeCompactQr(payload, sig, fp);

            json_min::Object env;
            env["format"] = json_min::Value("CR-ENV-v1");
            env["payloadB64"] = json_min::Value(payloadB64);
            env["signatureB64"] = json_min::Value(sigB64);
            env["keyFingerprint"] = json_min::Value(fp);
            env["charityNumber"] = json_min::Value(r.charityNumber);

            json_min::Object res;
            res["ok"] = json_min::Value(true);
            res["payloadB64"] = json_min::Value(payloadB64);
            res["signatureB64"] = json_min::Value(sigB64);
            res["keyFingerprint"] = json_min::Value(fp);
            res["publicKeyB64"] = json_min::Value(toBase64(pk));
            res["compactQr"] = json_min::Value(compactQr);
            res["envelope"] = json_min::Value(env);
            res["receipt"] = json_min::Value(receiptToJson(r));
            std::cout << json_min::stringify(json_min::Value(res)) << "\n";
            return 0;
        }

        if (cmd == "parse-qr") {
            ParsedQrEnvelope parsed = parseCompactQr(reqString(req, "compactQr"));
            if (!parsed.ok) {
                writeError(parsed.reason);
                return 1;
            }
            DecodeResult dr = decodeReceipt(parsed.payload);
            if (!dr.ok) {
                writeError(dr.reason);
                return 1;
            }
            json_min::Object res;
            res["ok"] = json_min::Value(true);
            res["payloadB64"] = json_min::Value(toBase64(parsed.payload));
            res["signatureB64"] = json_min::Value(toBase64(parsed.signature));
            res["keyFingerprint"] = json_min::Value(parsed.keyFingerprint);
            res["receipt"] = json_min::Value(receiptToJson(dr.receipt));
            std::cout << json_min::stringify(json_min::Value(res)) << "\n";
            return 0;
        }

        if (cmd == "verify") {
            std::vector<std::uint8_t> pk = fromBase64(reqString(req, "publicKeyB64"));
            std::vector<std::uint8_t> payload;
            std::vector<std::uint8_t> sig;
            std::string qrFp;

            if (const json_min::Value* qr = req.find("compactQr")) {
                if (!qr->isString()) throw std::invalid_argument("compactQr must be a string");
                ParsedQrEnvelope parsed = parseCompactQr(qr->asString());
                if (!parsed.ok) {
                    json_min::Object res;
                    res["ok"] = json_min::Value(true);
                    res["valid"] = json_min::Value(false);
                    res["reason"] = json_min::Value(parsed.reason);
                    std::cout << json_min::stringify(json_min::Value(res)) << "\n";
                    return 0;
                }
                payload = std::move(parsed.payload);
                sig = std::move(parsed.signature);
                qrFp = parsed.keyFingerprint;
            } else {
                payload = fromBase64(reqString(req, "payloadB64"));
                sig = fromBase64(reqString(req, "signatureB64"));
            }

            DecodeResult dr = decodeReceipt(payload);
            if (!dr.ok) {
                json_min::Object res;
                res["ok"] = json_min::Value(true);
                res["valid"] = json_min::Value(false);
                res["reason"] = json_min::Value("CR-v1 decode failed: " + dr.reason);
                std::cout << json_min::stringify(json_min::Value(res)) << "\n";
                return 0;
            }

            VerifyResult vr = verifyReceipt(dr.receipt, sig, pk);
            std::string fp = (pk.size() == crypto_sign_PUBLICKEYBYTES) ? computeKeyFingerprintHex(pk) : "";

            json_min::Object res;
            res["ok"] = json_min::Value(true);
            res["valid"] = json_min::Value(vr.valid);
            res["reason"] = json_min::Value(vr.reason);
            res["fingerprint"] = json_min::Value(fp);
            if (!qrFp.empty()) res["qrFingerprint"] = json_min::Value(qrFp);
            res["receipt"] = json_min::Value(receiptToJson(dr.receipt));
            std::cout << json_min::stringify(json_min::Value(res)) << "\n";
            return 0;
        }

        writeError("Unknown subcommand: " + cmd);
        return 2;
    } catch (const std::exception& e) {
        writeError(e.what());
        return 1;
    }
}
