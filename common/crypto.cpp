#include "crypto.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <memory>
#include <stdexcept>

namespace crypto {
namespace {
struct CtxFree { void operator()(EVP_CIPHER_CTX *c) const { EVP_CIPHER_CTX_free(c); } };
struct PkeyFree { void operator()(EVP_PKEY *k) const { EVP_PKEY_free(k); } };
struct PctxFree { void operator()(EVP_PKEY_CTX *c) const { EVP_PKEY_CTX_free(c); } };
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, CtxFree>;
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;
using PkeyCtx = std::unique_ptr<EVP_PKEY_CTX, PctxFree>;
void check(bool ok, const char *what) { if (!ok) throw std::runtime_error(std::string("openssl: ") + what); }
const char *B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
}

Bytes random_bytes(size_t n) {
    Bytes b(n);
    check(RAND_bytes(b.data(), (int)n) == 1, "RAND_bytes");
    return b;
}
void wipe(Bytes &b) { if (!b.empty()) OPENSSL_cleanse(b.data(), b.size()); b.clear(); }

std::string b64url_encode(const Bytes &b) {
    std::string s;
    size_t i = 0;
    for (; i + 2 < b.size(); i += 3) {
        unsigned v = b[i] << 16 | b[i + 1] << 8 | b[i + 2];
        s += B64[v >> 18]; s += B64[v >> 12 & 63]; s += B64[v >> 6 & 63]; s += B64[v & 63];
    }
    if (i + 1 == b.size()) { unsigned v = b[i] << 16; s += B64[v >> 18]; s += B64[v >> 12 & 63]; }
    else if (i + 2 == b.size()) { unsigned v = b[i] << 16 | b[i + 1] << 8; s += B64[v >> 18]; s += B64[v >> 12 & 63]; s += B64[v >> 6 & 63]; }
    return s;
}
Bytes b64url_decode(const std::string &s) {
    if (s.size() % 4 == 1) throw std::invalid_argument("base64url");
    Bytes out;
    unsigned v = 0; int bits = 0;
    for (char ch : s) {
        const char *p = (ch == 0) ? nullptr : std::char_traits<char>::find(B64, 64, ch);
        if (!p) throw std::invalid_argument("base64url");
        v = v << 6 | (unsigned)(p - B64); bits += 6;
        if (bits >= 8) { bits -= 8; out.push_back((unsigned char)(v >> bits & 0xFF)); }
    }
    return out;
}
Bytes to_bytes(const std::string &s) { return Bytes(s.begin(), s.end()); }
std::string to_string(const Bytes &b) { return std::string(b.begin(), b.end()); }

Bytes sha256(const Bytes &d) {
    Bytes out(32); unsigned n = 32;
    check(EVP_Digest(d.data(), d.size(), out.data(), &n, EVP_sha256(), nullptr) == 1, "sha256");
    return out;
}
Bytes hmac_sha256(const Bytes &key, const Bytes &d) {
    Bytes out(32); unsigned n = 32;
    check(HMAC(EVP_sha256(), key.data(), (int)key.size(), d.data(), d.size(), out.data(), &n) != nullptr, "hmac");
    return out;
}
Bytes pbkdf2_sha256(const std::string &pw, const Bytes &salt, int iter) {
    Bytes out(32);
    check(PKCS5_PBKDF2_HMAC(pw.data(), (int)pw.size(), salt.data(), (int)salt.size(), iter, EVP_sha256(), 32, out.data()) == 1, "pbkdf2");
    return out;
}
Bytes hkdf_sha256(const Bytes &ikm, const std::string &info, size_t len) {
    PkeyCtx c(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr));
    check(c && EVP_PKEY_derive_init(c.get()) == 1 && EVP_PKEY_CTX_set_hkdf_md(c.get(), EVP_sha256()) == 1 &&
          EVP_PKEY_CTX_set1_hkdf_key(c.get(), ikm.data(), (int)ikm.size()) == 1 &&
          EVP_PKEY_CTX_add1_hkdf_info(c.get(), (const unsigned char *)info.data(), (int)info.size()) == 1, "hkdf init");
    Bytes out(len);
    check(EVP_PKEY_derive(c.get(), out.data(), &len) == 1, "hkdf");
    return out;
}
bool equal_ct(const Bytes &a, const Bytes &b) {
    return a.size() == b.size() && CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

Bytes aes_gcm_encrypt(const Bytes &key, const Bytes &pt, const std::string &aad) {
    if (key.size() != 32) throw std::invalid_argument("key must be 32 bytes");
    Bytes out = random_bytes(12);
    CipherCtx c(EVP_CIPHER_CTX_new());
    int len = 0;
    check(c && EVP_EncryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, key.data(), out.data()) == 1, "enc init");
    check(EVP_EncryptUpdate(c.get(), nullptr, &len, (const unsigned char *)aad.data(), (int)aad.size()) == 1, "aad");
    out.resize(12 + pt.size() + 16);
    check(EVP_EncryptUpdate(c.get(), out.data() + 12, &len, pt.data(), (int)pt.size()) == 1, "enc");
    check(EVP_EncryptFinal_ex(c.get(), out.data() + 12 + len, &len) == 1, "enc final");
    check(EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_GET_TAG, 16, out.data() + 12 + pt.size()) == 1, "tag");
    return out;
}
bool aes_gcm_decrypt(const Bytes &key, const Bytes &blob, const std::string &aad, Bytes &pt) {
    pt.clear();
    if (key.size() != 32 || blob.size() < 28) return false;
    size_t n = blob.size() - 28;
    CipherCtx c(EVP_CIPHER_CTX_new());
    int len = 0;
    if (!c || EVP_DecryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, key.data(), blob.data()) != 1) return false;
    if (EVP_DecryptUpdate(c.get(), nullptr, &len, (const unsigned char *)aad.data(), (int)aad.size()) != 1) return false;
    Bytes tmp(n);
    if (EVP_DecryptUpdate(c.get(), tmp.data(), &len, blob.data() + 12, (int)n) != 1) { wipe(tmp); return false; }
    Bytes tag(blob.end() - 16, blob.end());
    EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_TAG, 16, tag.data());
    if (EVP_DecryptFinal_ex(c.get(), tmp.data() + len, &len) != 1) { wipe(tmp); return false; }
    pt.swap(tmp);
    return true;
}

KeyPair x25519_keygen() {
    PkeyCtx c(EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, nullptr));
    EVP_PKEY *raw = nullptr;
    check(c && EVP_PKEY_keygen_init(c.get()) == 1 && EVP_PKEY_keygen(c.get(), &raw) == 1, "x25519 keygen");
    Pkey k(raw);
    KeyPair kp{Bytes(32), Bytes(32)};
    size_t n = 32;
    check(EVP_PKEY_get_raw_private_key(k.get(), kp.priv.data(), &n) == 1, "priv"); n = 32;
    check(EVP_PKEY_get_raw_public_key(k.get(), kp.pub.data(), &n) == 1, "pub");
    return kp;
}
Bytes x25519_shared(const Bytes &priv, const Bytes &peer_pub) {
    if (priv.size() != 32 || peer_pub.size() != 32) throw std::invalid_argument("x25519 key size");
    Pkey a(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, priv.data(), 32));
    Pkey b(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer_pub.data(), 32));
    check(a && b, "x25519 load");
    PkeyCtx c(EVP_PKEY_CTX_new(a.get(), nullptr));
    Bytes s(32); size_t n = 32;
    check(c && EVP_PKEY_derive_init(c.get()) == 1 && EVP_PKEY_derive_set_peer(c.get(), b.get()) == 1 &&
          EVP_PKEY_derive(c.get(), s.data(), &n) == 1, "x25519 derive");
    return s;
}

UserKeys derive_user_keys(const std::string &username, const std::string &password, int iter) {
    Bytes salt = sha256(to_bytes("lab02|" + username));
    Bytes base = pbkdf2_sha256(password, salt, iter);
    UserKeys k{hkdf_sha256(base, "lab02 auth"), hkdf_sha256(base, "lab02 master")};
    wipe(base);
    return k;
}

Bytes e2e_session_key(const Bytes &my_priv, const Bytes &peer_pub, const std::string &context) {
    Bytes ss = x25519_shared(my_priv, peer_pub);
    Bytes session = hkdf_sha256(ss, "lab02 e2e|" + context);
    wipe(ss);
    return session;
}

E2EPacket e2e_seal(const Bytes &k_note, const Bytes &recipient_pub, const std::string &context) {
    KeyPair eph = x25519_keygen();
    Bytes session = e2e_session_key(eph.priv, recipient_pub, context);
    E2EPacket p{eph.pub, aes_gcm_encrypt(session, k_note, context)};
    wipe(eph.priv); wipe(session);     // huy khoa tam va khoa phien ngay sau khi dung
    return p;
}
bool e2e_open(const E2EPacket &p, const Bytes &recipient_priv, const std::string &context, Bytes &k_note) {
    Bytes session = e2e_session_key(recipient_priv, p.eph_pub, context);
    bool ok = aes_gcm_decrypt(session, p.wrapped, context, k_note);
    wipe(session);
    return ok;
}
}
