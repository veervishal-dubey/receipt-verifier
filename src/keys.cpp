#include "keys.hpp"
#include <sodium.h>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <stdexcept>

namespace fs = std::filesystem;

namespace
{
// Key file layout: salt (16) | nonce (24) | secretbox(sk) (16 MAC + 64)
constexpr std::size_t SALT = crypto_pwhash_SALTBYTES;
constexpr std::size_t NONCE = crypto_secretbox_NONCEBYTES;
constexpr std::size_t BOX = crypto_secretbox_MACBYTES + crypto_sign_SECRETKEYBYTES;
constexpr std::size_t FILE_SIZE = SALT + NONCE + BOX;

void initSodium()
{
    if (sodium_init() < 0)
        throw std::runtime_error("Failed to initialize libsodium");
}

// Throws only after wiping `key`.
void deriveKey(unsigned char *key, const std::string &passphrase, const unsigned char *salt)
{
    if (crypto_pwhash(key, crypto_secretbox_KEYBYTES, passphrase.data(), passphrase.size(), salt,
                      crypto_pwhash_OPSLIMIT_INTERACTIVE, crypto_pwhash_MEMLIMIT_INTERACTIVE,
                      crypto_pwhash_ALG_ARGON2ID13) != 0)
    {
        sodium_memzero(key, crypto_secretbox_KEYBYTES);
        throw std::runtime_error("Key derivation failed (out of memory)");
    }
}
} // namespace

std::vector<std::uint8_t> signReceipt(const Receipt &receipt, const std::vector<std::uint8_t> &secretKey)
{
    initSodium();
    if (secretKey.size() != crypto_sign_SECRETKEYBYTES)
        throw std::invalid_argument("Invalid secret key length (expected 64 bytes)");

    std::vector<std::uint8_t> encoded = encodeReceipt(receipt); // may throw on a malformed receipt
    std::vector<std::uint8_t> signature(crypto_sign_BYTES);
    if (crypto_sign_detached(signature.data(), nullptr, encoded.data(), encoded.size(), secretKey.data()) != 0)
        throw std::runtime_error("Signing failed");
    return signature;
}

std::string defaultKeyPath()
{
    const char *base = std::getenv("XDG_CONFIG_HOME");
    std::string dir;
    if (base)
        dir = base;
    else if ((base = std::getenv("APPDATA"))) // Windows
        dir = base;
    else if ((base = std::getenv("HOME")))
        dir = std::string(base) + "/.config";
    else
        throw std::runtime_error("No XDG_CONFIG_HOME, APPDATA or HOME set; pass a key path explicitly");
    return (fs::path(dir) / "receipt-verifier" / "signing.key").string();
}

std::vector<std::uint8_t> generateAndStoreKey(const std::string &path, const std::string &passphrase)
{
    initSodium();

    // Never overwrite an existing key: that would make every receipt signed with it unverifiable.
    if (fs::exists(path))
        throw std::runtime_error("Key file already exists, refusing to overwrite: " + path);

    std::vector<std::uint8_t> publicKey(crypto_sign_PUBLICKEYBYTES);
    std::vector<std::uint8_t> secretKey(crypto_sign_SECRETKEYBYTES);
    unsigned char key[crypto_secretbox_KEYBYTES];
    unsigned char file[FILE_SIZE];

    if (crypto_sign_keypair(publicKey.data(), secretKey.data()) != 0)
    {
        sodium_memzero(secretKey.data(), secretKey.size());
        throw std::runtime_error("Cannot generate the keypair");
    }
    randombytes_buf(file, SALT + NONCE);
    try
    {
        deriveKey(key, passphrase, file);
    }
    catch (...)
    {
        sodium_memzero(secretKey.data(), secretKey.size());
        throw;
    }
    crypto_secretbox_easy(file + SALT + NONCE, secretKey.data(), secretKey.size(), file + SALT, key);
    sodium_memzero(secretKey.data(), secretKey.size());
    sodium_memzero(key, sizeof key);

    // Create the file empty and lock perms down before any key bytes go in.
    fs::path p(path);
    if (p.has_parent_path())
        fs::create_directories(p.parent_path());
    std::ofstream(p, std::ios::binary | std::ios::trunc).close();
    fs::permissions(p, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace);

    std::ofstream out(p, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char *>(file), sizeof file);
    out.close();
    if (!out)
        throw std::runtime_error("Could not write key file: " + path);
    return publicKey;
}

std::vector<std::uint8_t> loadSecretKey(const std::string &path, const std::string &passphrase)
{
    initSodium();
    unsigned char file[FILE_SIZE];
    unsigned char key[crypto_secretbox_KEYBYTES];

    std::ifstream in(path, std::ios::binary);
    if (!in.read(reinterpret_cast<char *>(file), sizeof file) || in.peek() != EOF)
        throw std::runtime_error("Key file missing or wrong size: " + path);

    deriveKey(key, passphrase, file);
    std::vector<std::uint8_t> secretKey(crypto_sign_SECRETKEYBYTES);
    int rc = crypto_secretbox_open_easy(secretKey.data(), file + SALT + NONCE, BOX, file + SALT, key);
    sodium_memzero(key, sizeof key);
    if (rc != 0)
    {
        sodium_memzero(secretKey.data(), secretKey.size());
        throw std::runtime_error("Wrong passphrase or corrupt key file");
    }
    return secretKey;
}