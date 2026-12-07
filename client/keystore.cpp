#include "keystore.h"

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

std::string key_aad(const std::string &user) {
    return "keystore|" + user;
}

} // namespace

bool keystore_save(const std::string &user, const Bytes &master_key, const Bytes &x25519_priv) {
    if (!valid_key_user(user) || master_key.size() != 32 || x25519_priv.size() != 32) {
        return false;
    }

    fs::path path = key_file_path(user);
    if (path.empty()) return false;

    std::error_code ec;
    fs::path dir = path.parent_path();
    fs::create_directories(dir, ec);
    if (ec) return false;
    fs::permissions(dir, fs::perms::owner_all, fs::perm_options::replace, ec);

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

    fs::permissions(path, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec);
    return !ec;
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

// TODO: Cai dat session_save va session_load o buoc tiep theo
bool session_save(const std::string & /*user*/, const std::string & /*jwt*/) {
    return false;
}

std::optional<std::pair<std::string, std::string>> session_load() {
    return std::nullopt;
}
