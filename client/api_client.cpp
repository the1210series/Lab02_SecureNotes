#include "api_client.h"
#include "httplib.h"
#include "json.hpp"

#include <cctype>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <utility>

namespace {

bool has_whitespace(const std::string &s) {
    for (unsigned char c : s) {
        if (std::isspace(c)) return true;
    }
    return false;
}

bool parse_port(const std::string &s, int &port_out) {
    if (s.empty() || s.size() > 5) return false;
    int val = 0;
    for (unsigned char c : s) {
        if (!std::isdigit(c)) return false;
        val = val * 10 + (c - '0');
    }
    if (val < 1 || val > 65535) return false;
    port_out = val;
    return true;
}

bool parse_authority(const std::string &auth, std::string &host_out, int &port_out) {
    if (auth.empty() || has_whitespace(auth)) return false;

    if (auth.front() == '[') {
        size_t close = auth.find(']');
        if (close == std::string::npos || close == 1) return false;
        std::string h = auth.substr(1, close - 1);
        std::string rest = auth.substr(close + 1);
        if (rest.empty()) {
            host_out = h;
            port_out = 80;
            return true;
        }
        if (rest.front() != ':' || !parse_port(rest.substr(1), port_out)) return false;
        host_out = h;
        return true;
    }

    size_t colon = auth.find(':');
    if (colon == std::string::npos) {
        host_out = auth;
        port_out = 80;
        return true;
    }
    // Khong chap nhan nhieu dau ':' ngoai IPv6 da boc [...]
    if (auth.find(':', colon + 1) != std::string::npos) return false;
    std::string h = auth.substr(0, colon);
    if (h.empty() || !parse_port(auth.substr(colon + 1), port_out)) return false;
    host_out = h;
    return true;
}

bool valid_token(const std::string &tok) {
    if (tok.empty() || has_whitespace(tok)) return false;
    return tok.find('/') == std::string::npos && tok.find('?') == std::string::npos;
}

std::string format_http_error(const httplib::Result &res) {
    if (!res) {
        return "ket noi server that bai (" + httplib::to_string(res.error()) + ")";
    }
    try {
        auto j = nlohmann::json::parse(res->body);
        if (j.is_object() && j.contains("error") && j["error"].is_string()) {
            return j["error"].get<std::string>();
        }
    } catch (...) {
    }
    if (!res->body.empty()) return "HTTP " + std::to_string(res->status) + ": " + res->body;
    return "HTTP " + std::to_string(res->status);
}

httplib::Headers bearer_headers(const std::string &token) {
    return {{"Authorization", "Bearer " + token}};
}

} // namespace

bool parse_share_url(const std::string &url, std::string &host, int &port, std::string &token, std::string &key_b64) {
    host.clear();
    port = 0;
    token.clear();
    key_b64.clear();

    const std::string prefix = "http://";
    if (url.compare(0, prefix.size(), prefix) != 0) return false;

    std::string rest = url.substr(prefix.size());
    std::string parsed_key;
    size_t hash_pos = rest.find('#');
    if (hash_pos != std::string::npos) {
        parsed_key = rest.substr(hash_pos + 1);
        if (parsed_key.empty() || has_whitespace(parsed_key)) return false;
        rest.resize(hash_pos);
    }

    size_t slash_pos = rest.find('/');
    if (slash_pos == std::string::npos) return false;

    std::string authority = rest.substr(0, slash_pos);
    std::string path = rest.substr(slash_pos);

    const std::string share_prefix = "/s/";
    if (path.compare(0, share_prefix.size(), share_prefix) != 0) return false;

    std::string parsed_token = path.substr(share_prefix.size());
    if (!valid_token(parsed_token)) return false;

    std::string parsed_host;
    int parsed_port = 0;
    if (!parse_authority(authority, parsed_host, parsed_port)) return false;

    host = std::move(parsed_host);
    port = parsed_port;
    token = std::move(parsed_token);
    key_b64 = std::move(parsed_key);
    return true;
}

ApiClient::ApiClient(std::string host, int port) : host_(std::move(host)), port_(port) {}

void ApiClient::set_session(const std::string &user, const std::string &jwt) {
    user_ = user;
    token_ = jwt;
}

void ApiClient::unlock(const std::string &password) {
    crypto::UserKeys keys = crypto::derive_user_keys(user_, password);
    crypto::wipe(keys.auth_key);
    crypto::wipe(master_key_);
    master_key_ = std::move(keys.master_key);
}

bool ApiClient::register_user(const std::string &user, const std::string &password, Bytes &x25519_priv_out) {
    last_error.clear();
    crypto::wipe(x25519_priv_out);

    if (user.empty() || password.empty()) {
        last_error = "username va password khong duoc rong";
        return false;
    }

    crypto::UserKeys keys = crypto::derive_user_keys(user, password);
    crypto::KeyPair kp = crypto::x25519_keygen();

    nlohmann::json body = {
        {"username", user},
        {"auth_key", crypto::b64url_encode(keys.auth_key)},
        {"pubkey", crypto::b64url_encode(kp.pub)}
    };
    crypto::wipe(keys.auth_key);
    crypto::wipe(keys.master_key);

    httplib::Client cli(host_, port_);
    auto res = cli.Post("/register", body.dump(), "application/json");
    if (!res || (res->status != 200 && res->status != 201)) {
        crypto::wipe(kp.priv);
        last_error = format_http_error(res);
        return false;
    }

    x25519_priv_out = std::move(kp.priv);
    return true;
}

bool ApiClient::login(const std::string &user, const std::string &password) {
    last_error.clear();
    if (user.empty() || password.empty()) {
        last_error = "username va password khong duoc rong";
        return false;
    }

    crypto::UserKeys keys = crypto::derive_user_keys(user, password);
    nlohmann::json body = {
        {"username", user},
        {"auth_key", crypto::b64url_encode(keys.auth_key)}
    };
    crypto::wipe(keys.auth_key);

    httplib::Client cli(host_, port_);
    auto res = cli.Post("/login", body.dump(), "application/json");
    if (!res || res->status != 200) {
        crypto::wipe(keys.master_key);
        last_error = format_http_error(res);
        return false;
    }

    try {
        auto j = nlohmann::json::parse(res->body);
        std::string jwt;
        if (j.is_object() && j.contains("token") && j["token"].is_string()) {
            jwt = j["token"].get<std::string>();
        } else if (j.is_object() && j.contains("jwt") && j["jwt"].is_string()) {
            jwt = j["jwt"].get<std::string>();
        }
        if (jwt.empty()) {
            crypto::wipe(keys.master_key);
            last_error = "phan hoi dang nhap thieu token";
            return false;
        }
        user_ = user;
        token_ = std::move(jwt);
        crypto::wipe(master_key_);
        master_key_ = std::move(keys.master_key);
        return true;
    } catch (...) {
        crypto::wipe(keys.master_key);
        last_error = "phan hoi JSON khong hop le";
        return false;
    }
}

bool ApiClient::upload(const std::string &path, int64_t &note_id) {
    last_error.clear();
    if (token_.empty()) {
        last_error = "chua dang nhap";
        return false;
    }
    if (master_key_.size() != 32) {
        last_error = "chua co master_key (can login hoac unlock)";
        return false;
    }

    std::filesystem::path p(path);
    std::string filename = p.filename().string();
    if (filename.empty()) {
        last_error = "duong dan tep khong hop le";
        return false;
    }

    std::ifstream ifs(p, std::ios::binary);
    if (!ifs) {
        last_error = "khong mo duoc tep: " + path;
        return false;
    }
    Bytes plaintext((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());

    Bytes k_note = crypto::random_bytes(32);
    Bytes blob = crypto::aes_gcm_encrypt(k_note, plaintext, filename);
    Bytes wrapped_key = crypto::aes_gcm_encrypt(master_key_, k_note, "wrap|" + user_);
    crypto::wipe(plaintext);
    crypto::wipe(k_note);

    nlohmann::json body = {
        {"filename", filename},
        {"blob", crypto::b64url_encode(blob)},
        {"wrapped_key", crypto::b64url_encode(wrapped_key)}
    };

    httplib::Client cli(host_, port_);
    auto res = cli.Post("/notes", bearer_headers(token_), body.dump(), "application/json");
    if (!res || (res->status != 200 && res->status != 201)) {
        last_error = format_http_error(res);
        return false;
    }

    try {
        auto j = nlohmann::json::parse(res->body);
        if (j.is_object() && j.contains("id") && j["id"].is_number_integer()) {
            note_id = j["id"].get<int64_t>();
            return true;
        }
        if (j.is_object() && j.contains("note_id") && j["note_id"].is_number_integer()) {
            note_id = j["note_id"].get<int64_t>();
            return true;
        }
        last_error = "phan hoi upload thieu note id";
        return false;
    } catch (...) {
        last_error = "phan hoi JSON khong hop le";
        return false;
    }
}

bool ApiClient::download(int64_t note_id, const std::string &out_path) {
    last_error.clear();
    if (token_.empty()) {
        last_error = "chua dang nhap";
        return false;
    }
    if (master_key_.size() != 32) {
        last_error = "chua co master_key (can login hoac unlock)";
        return false;
    }

    httplib::Client cli(host_, port_);
    auto res = cli.Get("/notes/" + std::to_string(note_id), bearer_headers(token_));
    if (!res || res->status != 200) {
        last_error = format_http_error(res);
        return false;
    }

    Bytes plaintext;
    try {
        auto j = nlohmann::json::parse(res->body);
        if (!j.is_object() || !j.contains("filename") || !j.contains("blob") || !j.contains("wrapped_key") ||
            !j["filename"].is_string() || !j["blob"].is_string() || !j["wrapped_key"].is_string()) {
            last_error = "phan hoi ghi chu thieu truong du lieu";
            return false;
        }

        std::string filename = j["filename"].get<std::string>();
        Bytes blob = crypto::b64url_decode(j["blob"].get<std::string>());
        Bytes wrapped_key = crypto::b64url_decode(j["wrapped_key"].get<std::string>());

        Bytes k_note;
        if (!crypto::aes_gcm_decrypt(master_key_, wrapped_key, "wrap|" + user_, k_note)) {
            crypto::wipe(k_note);
            last_error = "khong giai ma duoc khoa ghi chu";
            return false;
        }

        bool ok = crypto::aes_gcm_decrypt(k_note, blob, filename, plaintext);
        crypto::wipe(k_note);
        if (!ok) {
            crypto::wipe(plaintext);
            last_error = "du lieu ghi chu bi hong hoac xac thuc that bai";
            return false;
        }
    } catch (...) {
        crypto::wipe(plaintext);
        last_error = "du lieu phan hoi khong hop le";
        return false;
    }

    std::ofstream ofs(out_path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        crypto::wipe(plaintext);
        last_error = "khong ghi duoc tep: " + out_path;
        return false;
    }
    ofs.write(reinterpret_cast<const char *>(plaintext.data()), static_cast<std::streamsize>(plaintext.size()));
    ofs.close();
    crypto::wipe(plaintext);
    if (!ofs) {
        last_error = "loi khi ghi tep: " + out_path;
        return false;
    }
    return true;
}

std::optional<std::vector<NoteInfo>> ApiClient::list() {
    last_error.clear();
    if (token_.empty()) {
        last_error = "chua dang nhap";
        return std::nullopt;
    }

    httplib::Client cli(host_, port_);
    auto res = cli.Get("/notes", bearer_headers(token_));
    if (!res || res->status != 200) {
        last_error = format_http_error(res);
        return std::nullopt;
    }

    try {
        auto j = nlohmann::json::parse(res->body);
        const nlohmann::json *arr = nullptr;
        if (j.is_array()) {
            arr = &j;
        } else if (j.is_object() && j.contains("notes") && j["notes"].is_array()) {
            arr = &j["notes"];
        } else {
            last_error = "phan hoi danh sach ghi chu khong hop le";
            return std::nullopt;
        }

        std::vector<NoteInfo> out;
        out.reserve(arr->size());
        for (const auto &item : *arr) {
            if (!item.is_object() || !item.contains("id") || !item.contains("filename") || !item.contains("created_at")) {
                last_error = "phan tu ghi chu thieu truong du lieu";
                return std::nullopt;
            }
            NoteInfo info;
            info.id = item["id"].get<int64_t>();
            info.filename = item["filename"].get<std::string>();
            info.created_at = item["created_at"].get<int64_t>();
            out.push_back(std::move(info));
        }
        return out;
    } catch (...) {
        last_error = "phan hoi JSON khong hop le";
        return std::nullopt;
    }
}

bool ApiClient::remove(int64_t note_id) {
    last_error.clear();
    if (token_.empty()) {
        last_error = "chua dang nhap";
        return false;
    }

    httplib::Client cli(host_, port_);
    auto res = cli.Delete("/notes/" + std::to_string(note_id), bearer_headers(token_));
    if (!res || (res->status != 200 && res->status != 204)) {
        last_error = format_http_error(res);
        return false;
    }
    return true;
}

bool ApiClient::unshare(int64_t share_id) {
    last_error.clear();
    if (token_.empty()) {
        last_error = "chua dang nhap";
        return false;
    }

    httplib::Client cli(host_, port_);
    auto res = cli.Delete("/shares/" + std::to_string(share_id), bearer_headers(token_));
    if (!res || (res->status != 200 && res->status != 204)) {
        last_error = format_http_error(res);
        return false;
    }
    return true;
}
