#pragma once
#include "crypto.h"
#include <optional>
#include <string>
// Luu khoa bi mat X25519 cua user o ~/.securenotes/<user>.key, da ma hoa bang master_key
bool keystore_save(const std::string &user, const Bytes &master_key, const Bytes &x25519_priv);
std::optional<Bytes> keystore_load(const std::string &user, const Bytes &master_key);
// Luu phien dang nhap (user + JWT) o ~/.securenotes/session.json, quyen 600
bool session_save(const std::string &user, const std::string &jwt);
std::optional<std::pair<std::string, std::string>> session_load();
