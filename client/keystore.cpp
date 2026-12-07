#include "keystore.h"
#include "json.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>

namespace fs = std::filesystem;

namespace {

bool valid_key_user(const std::string &user) {
    if (user.empty() || user == "." || user == "..") return false;
    for (char c : user) {
        if (c == '/' || c == '\\' || c == '\0') return false;
    }
    return true;
}

fs::path keystore_dir() {
    const char *home = std::getenv("HOME");
    if (!home || !*home) home = std::getenv("USERPROFILE");
    if (!home || !*home) return {};
    return fs::path(home) / ".securenotes";
}

fs::path key_file_path(const std::string &user) {
    fs::path dir = keystore_dir();
    if (dir.empty()) return {};
    return dir / (user + ".key");
}

fs::path session_file_path() {
    fs::path dir = keystore_dir();
    if (dir.empty()) return {};
    return dir / "session.json";
}

bool ensure_keystore_dir(const fs::path &dir) {
    std::error_code ec;
    fs::create_directories(dir, ec);
    if (ec) return false;
    fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace, ec);
    return !ec;
}

bool set_owner_rw_only(const fs::path &path) {
    std::error_code ec;
    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
    return !ec;
}

std::string key_aad(const std::string &user) {
    return "keystore|" + user;
}

} // namespace

bool keystore_save(const std::string &user, const Bytes &master_key, const Bytes &x25519_priv) {
    if (!valid_key_user(user) || master_key.size() != 32 || x25519_priv.size() != 32) {
        return false;
    }

    fs::path path = key_file_path(user);
    if (path.empty() || !ensure_keystore_dir(path.parent_path())) return false;

    Bytes blob;
    try {
        blob = crypto::aes_gcm_encrypt(master_key, x25519_priv, key_aad(user));
    } catch (...) {
        return false;
    }

    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(reinterpret_cast<const char *>(blob.data()), static_cast<std::streamsize>(blob.size()));
    ofs.close();
    if (!ofs) return false;

    return set_owner_rw_only(path);
}

std::optional<Bytes> keystore_load(const std::string &user, const Bytes &master_key) {
    if (!valid_key_user(user) || master_key.size() != 32) {
        return std::nullopt;
    }

    fs::path path = key_file_path(user);
    if (path.empty()) return std::nullopt;

    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return std::nullopt;

    Bytes blob((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
    if (blob.empty()) return std::nullopt;

    Bytes priv;
    if (!crypto::aes_gcm_decrypt(master_key, blob, key_aad(user), priv)) {
        crypto::wipe(priv);
        return std::nullopt;
    }
    if (priv.size() != 32) {
        crypto::wipe(priv);
        return std::nullopt;
    }
    return priv;
}

bool session_save(const std::string &user, const std::string &jwt) {
    if (user.empty() || jwt.empty()) return false;

    fs::path path = session_file_path();
    if (path.empty() || !ensure_keystore_dir(path.parent_path())) return false;

    nlohmann::json j = {{"user", user}, {"jwt", jwt}};
    std::string payload = j.dump(2) + "\n";

    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (!ofs) return false;
    ofs.write(payload.data(), static_cast<std::streamsize>(payload.size()));
    ofs.close();
    if (!ofs) return false;

    return set_owner_rw_only(path);
}

std::optional<std::pair<std::string, std::string>> session_load() {
    fs::path path = session_file_path();
    if (path.empty()) return std::nullopt;

    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) return std::nullopt;

    try {
        nlohmann::json j = nlohmann::json::parse(ifs);
        if (!j.is_object() || !j.contains("user") || !j.contains("jwt")) return std::nullopt;
        if (!j["user"].is_string() || !j["jwt"].is_string()) return std::nullopt;

        std::string user = j["user"].get<std::string>();
        std::string jwt = j["jwt"].get<std::string>();
        if (user.empty() || jwt.empty()) return std::nullopt;
        return std::make_pair(std::move(user), std::move(jwt));
    } catch (...) {
        return std::nullopt;
    }
}
