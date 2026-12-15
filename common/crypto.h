#pragma once
#include <string>
#include <vector>

using Bytes = std::vector<unsigned char>;

namespace crypto {
Bytes random_bytes(size_t n);
void wipe(Bytes &b);                       // OPENSSL_cleanse roi clear

std::string b64url_encode(const Bytes &b);
Bytes b64url_decode(const std::string &s); // nem std::invalid_argument neu sai
Bytes to_bytes(const std::string &s);
std::string to_string(const Bytes &b);

Bytes sha256(const Bytes &data);
Bytes hmac_sha256(const Bytes &key, const Bytes &data);
Bytes pbkdf2_sha256(const std::string &pw, const Bytes &salt, int iter);
Bytes hkdf_sha256(const Bytes &ikm, const std::string &info, size_t len = 32);
bool equal_ct(const Bytes &a, const Bytes &b);   // so sanh thoi gian hang

// AES-256-GCM. Dau ra = nonce(12) | ban ma | tag(16)
Bytes aes_gcm_encrypt(const Bytes &key, const Bytes &pt, const std::string &aad);
bool aes_gcm_decrypt(const Bytes &key, const Bytes &blob, const std::string &aad, Bytes &pt);

struct KeyPair { Bytes priv, pub; };
KeyPair x25519_keygen();
Bytes x25519_shared(const Bytes &priv, const Bytes &peer_pub);

// Khoa phia client tu mat khau
struct UserKeys { Bytes auth_key, master_key; };
UserKeys derive_user_keys(const std::string &username, const std::string &password, int iter = 600000);

// Chia se E2E: boc K_note cho nguoi nhan
struct E2EPacket { Bytes eph_pub, wrapped; };
E2EPacket e2e_seal(const Bytes &k_note, const Bytes &recipient_pub, const std::string &context);
// Khoa phien = HKDF(X25519(priv, peer_pub)); ca 2 ben tinh ra cung 1 khoa. Nguoi goi phai wipe sau khi dung
Bytes e2e_session_key(const Bytes &my_priv, const Bytes &peer_pub, const std::string &context);
bool e2e_open(const E2EPacket &p, const Bytes &recipient_priv, const std::string &context, Bytes &k_note);
}
