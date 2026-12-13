#include "auth.h"
#include "json.hpp"
#include <chrono>
#include <cstdlib>
#include <iostream>
#include <stdexcept>

namespace {

Bytes env_or_random(const char *name) {
    const char *v = std::getenv(name);
    if (v && v[0] != '\0') {
        return crypto::to_bytes(v);
    }
    std::cerr << "[auth] canh bao: chua dat bien moi truong " << name
              << ", dung gia tri ngau nhien tam thoi\n";
    return crypto::random_bytes(32);
}

} // namespace

AuthConfig load_auth_config() {
    AuthConfig cfg;
    cfg.pepper = env_or_random("PEPPER");
    cfg.jwt_secret = env_or_random("JWT_SECRET");
    return cfg;
}

PasswordRecord hash_password(const AuthConfig &cfg, const std::string &auth_key) {
    if (cfg.pepper.empty()) throw std::invalid_argument("pepper must not be empty");
    if (cfg.pw_iter <= 0) throw std::invalid_argument("pw_iter must be positive");

    Bytes salt = crypto::random_bytes(16);
    Bytes dk = crypto::pbkdf2_sha256(auth_key, salt, cfg.pw_iter);
    Bytes hash = crypto::hmac_sha256(cfg.pepper, dk);
    crypto::wipe(dk);
    return PasswordRecord{std::move(salt), std::move(hash)};
}

bool verify_password(const AuthConfig &cfg, const std::string &auth_key, const PasswordRecord &rec) {
    if (cfg.pepper.empty() || cfg.pw_iter <= 0 || rec.salt.empty() || rec.hash.size() != 32) {
        return false;
    }
    Bytes dk = crypto::pbkdf2_sha256(auth_key, rec.salt, cfg.pw_iter);
    Bytes expected = crypto::hmac_sha256(cfg.pepper, dk);
    bool ok = crypto::equal_ct(expected, rec.hash);
    crypto::wipe(dk);
    crypto::wipe(expected);
    return ok;
}

std::string jwt_issue(const AuthConfig &cfg, const std::string &username, int64_t now) {
    if (cfg.jwt_secret.empty()) throw std::invalid_argument("jwt_secret must not be empty");

    nlohmann::json header = {{"alg", "HS256"}, {"typ", "JWT"}};
    nlohmann::json payload = {
        {"sub", username},
        {"iat", now},
        {"exp", now + cfg.jwt_ttl}
    };

    std::string h_b64 = crypto::b64url_encode(crypto::to_bytes(header.dump()));
    std::string p_b64 = crypto::b64url_encode(crypto::to_bytes(payload.dump()));
    std::string signing_input = h_b64 + "." + p_b64;

    Bytes sig = crypto::hmac_sha256(cfg.jwt_secret, crypto::to_bytes(signing_input));
    return signing_input + "." + crypto::b64url_encode(sig);
}

std::optional<std::string> jwt_verify(const AuthConfig &cfg, const std::string &token, int64_t now) {
    if (cfg.jwt_secret.empty()) return std::nullopt;

    size_t d1 = token.find('.');
    if (d1 == std::string::npos || d1 == 0) return std::nullopt;
    size_t d2 = token.find('.', d1 + 1);
    if (d2 == std::string::npos || d2 == d1 + 1 || d2 + 1 >= token.size()) return std::nullopt;
    if (token.find('.', d2 + 1) != std::string::npos) return std::nullopt;

    std::string h_b64 = token.substr(0, d1);
    std::string p_b64 = token.substr(d1 + 1, d2 - d1 - 1);
    std::string s_b64 = token.substr(d2 + 1);

    try {
        Bytes sig = crypto::b64url_decode(s_b64);
        std::string signing_input = token.substr(0, d2);
        Bytes expected = crypto::hmac_sha256(cfg.jwt_secret, crypto::to_bytes(signing_input));
        if (!crypto::equal_ct(sig, expected)) return std::nullopt;

        auto header = nlohmann::json::parse(crypto::to_string(crypto::b64url_decode(h_b64)));
        if (!header.is_object()) return std::nullopt;
        if (!header.contains("alg") || !header["alg"].is_string() || header["alg"] != "HS256") {
            return std::nullopt;
        }
        if (header.contains("typ") && (!header["typ"].is_string() || header["typ"] != "JWT")) {
            return std::nullopt;
        }

        auto payload = nlohmann::json::parse(crypto::to_string(crypto::b64url_decode(p_b64)));
        if (!payload.is_object()) return std::nullopt;
        if (!payload.contains("sub") || !payload["sub"].is_string()) return std::nullopt;
        if (!payload.contains("exp") || !payload["exp"].is_number_integer()) return std::nullopt;

        int64_t exp = payload["exp"].get<int64_t>();
        if (now >= exp) return std::nullopt;

        std::string sub = payload["sub"].get<std::string>();
        if (sub.empty()) return std::nullopt;
        return sub;
    } catch (...) {
        return std::nullopt;
    }
}

bool valid_username(const std::string &u) {
    if (u.size() < 3 || u.size() > 32) return false;
    for (unsigned char c : u) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
        if (!ok) return false;
    }
    return true;
}

int64_t now_seconds() {
    auto dur = std::chrono::system_clock::now().time_since_epoch();
    return std::chrono::duration_cast<std::chrono::seconds>(dur).count();
}
