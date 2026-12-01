#pragma once
#include "crypto.h"
#include <cstdint>
#include <optional>
#include <string>

struct AuthConfig { Bytes pepper, jwt_secret; int pw_iter = 600000; int64_t jwt_ttl = 3600; };
AuthConfig load_auth_config();            // doc PEPPER, JWT_SECRET tu bien moi truong

struct PasswordRecord { Bytes salt, hash; };
PasswordRecord hash_password(const AuthConfig &cfg, const std::string &auth_key);
bool verify_password(const AuthConfig &cfg, const std::string &auth_key, const PasswordRecord &rec);

std::string jwt_issue(const AuthConfig &cfg, const std::string &username, int64_t now);
std::optional<std::string> jwt_verify(const AuthConfig &cfg, const std::string &token, int64_t now);
bool valid_username(const std::string &u);   // 3-32 ky tu [a-z0-9_]
int64_t now_seconds();
