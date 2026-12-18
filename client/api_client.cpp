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

std::string note_aad(const std::string &owner, const std::string &filename) {
    return owner + "|" + filename;
}

bool write_file_bytes(const std::string &out_path, const Bytes &data, std::string &err_out) {
    std::ofstream ofs(out_path, std::ios::binary | std::ios::trunc);
    if (!ofs) {
        err_out = "khong ghi duoc tep: " + out_path;
        return false;
    }
    ofs.write(reinterpret_cast<const char *>(data.data()), static_cast<std::streamsize>(data.size()));
    ofs.close();
    if (!ofs) {
        err_out = "loi khi ghi tep: " + out_path;
        return false;
    }
    return true;
}

bool unwrap_note_key_from_server(const std::string &host, int port, const std::string &token,
                                 const std::string &user, const Bytes &master_key,
                                 int64_t note_id, Bytes &k_note_out, std::string &err_out) {
    httplib::Client cli(host, port);
    auto res = cli.Get("/notes/" + std::to_string(note_id), bearer_headers(token));
    if (!res || res->status != 200) {
        err_out = format_http_error(res);
        return false;
    }

    try {
        auto j = nlohmann::json::parse(res->body);
        if (!j.is_object() || !j.contains("wrapped_key") || !j["wrapped_key"].is_string()) {
            err_out = "phan hoi ghi chu thieu wrapped_key";
            return false;
        }
        Bytes wrapped_key = crypto::b64url_decode(j["wrapped_key"].get<std::string>());
        if (!crypto::aes_gcm_decrypt(master_key, wrapped_key, "wrap|" + user, k_note_out)) {
            crypto::wipe(k_note_out);
            err_out = "khong giai ma duoc khoa ghi chu";
            return false;
        }
        return true;
    } catch (...) {
        crypto::wipe(k_note_out);
        err_out = "du lieu phan hoi khong hop le";
        return false;
    }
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
    Bytes blob = crypto::aes_gcm_encrypt(k_note, plaintext, note_aad(user_, filename));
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

        bool ok = crypto::aes_gcm_decrypt(k_note, blob, note_aad(user_, filename), plaintext);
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

    bool ok_write = write_file_bytes(out_path, plaintext, last_error);
    crypto::wipe(plaintext);
    return ok_write;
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

std::optional<std::string> ApiClient::share_link(int64_t note_id, int64_t expires_in, int max_views, bool require_auth) {
    last_error.clear();
    if (token_.empty()) {
        last_error = "chua dang nhap";
        return std::nullopt;
    }
    if (master_key_.size() != 32) {
        last_error = "chua co master_key (can login hoac unlock)";
        return std::nullopt;
    }

    Bytes k_note;
    if (!unwrap_note_key_from_server(host_, port_, token_, user_, master_key_, note_id, k_note, last_error)) {
        return std::nullopt;
    }

    nlohmann::json body = {
        {"expires_in", expires_in},
        {"max_views", max_views},
        {"require_auth", require_auth}
    };

    httplib::Client cli(host_, port_);
    auto res = cli.Post("/notes/" + std::to_string(note_id) + "/share",
                        bearer_headers(token_), body.dump(), "application/json");
    if (!res || (res->status != 200 && res->status != 201)) {
        crypto::wipe(k_note);
        last_error = format_http_error(res);
        return std::nullopt;
    }

    try {
        auto j = nlohmann::json::parse(res->body);
        if (!j.is_object() || !j.contains("token") || !j["token"].is_string()) {
            crypto::wipe(k_note);
            last_error = "phan hoi tao link thieu token";
            return std::nullopt;
        }
        std::string share_token = j["token"].get<std::string>();
        std::string key_b64 = crypto::b64url_encode(k_note);
        crypto::wipe(k_note);
        return "http://" + host_ + ":" + std::to_string(port_) + "/s/" + share_token + "#" + key_b64;
    } catch (...) {
        crypto::wipe(k_note);
        last_error = "phan hoi JSON khong hop le";
        return std::nullopt;
    }
}

std::optional<std::string> ApiClient::share_to(int64_t note_id, const std::string &recipient, int64_t expires_in, int max_views) {
    last_error.clear();
    if (token_.empty()) {
        last_error = "chua dang nhap";
        return std::nullopt;
    }
    if (master_key_.size() != 32) {
        last_error = "chua co master_key (can login hoac unlock)";
        return std::nullopt;
    }
    if (recipient.empty()) {
        last_error = "thieu ten nguoi nhan";
        return std::nullopt;
    }

    Bytes k_note;
    if (!unwrap_note_key_from_server(host_, port_, token_, user_, master_key_, note_id, k_note, last_error)) {
        return std::nullopt;
    }

    httplib::Client cli(host_, port_);
    auto pub_res = cli.Get("/users/" + recipient + "/pubkey", bearer_headers(token_));
    if (!pub_res || pub_res->status != 200) {
        crypto::wipe(k_note);
        last_error = format_http_error(pub_res);
        return std::nullopt;
    }

    Bytes recipient_pub;
    try {
        auto jp = nlohmann::json::parse(pub_res->body);
        if (!jp.is_object() || !jp.contains("pubkey") || !jp["pubkey"].is_string()) {
            crypto::wipe(k_note);
            last_error = "phan hoi thieu pubkey nguoi nhan";
            return std::nullopt;
        }
        recipient_pub = crypto::b64url_decode(jp["pubkey"].get<std::string>());
        if (recipient_pub.size() != 32) {
            crypto::wipe(k_note);
            last_error = "pubkey nguoi nhan khong hop le";
            return std::nullopt;
        }
    } catch (...) {
        crypto::wipe(k_note);
        last_error = "du lieu pubkey khong hop le";
        return std::nullopt;
    }

    std::string context = user_ + "->" + recipient + "|note:" + std::to_string(note_id);
    crypto::E2EPacket pkt = crypto::e2e_seal(k_note, recipient_pub, context);
    crypto::wipe(k_note);

    nlohmann::json body = {
        {"expires_in", expires_in},
        {"max_views", max_views},
        {"require_auth", true},
        {"recipient", recipient},
        {"eph_pub", crypto::b64url_encode(pkt.eph_pub)},
        {"e2e_wrapped", crypto::b64url_encode(pkt.wrapped)}
    };

    auto res = cli.Post("/notes/" + std::to_string(note_id) + "/share",
                        bearer_headers(token_), body.dump(), "application/json");
    if (!res || (res->status != 200 && res->status != 201)) {
        last_error = format_http_error(res);
        return std::nullopt;
    }

    try {
        auto j = nlohmann::json::parse(res->body);
        if (!j.is_object() || !j.contains("token") || !j["token"].is_string()) {
            last_error = "phan hoi chia se E2E thieu token";
            return std::nullopt;
        }
        return "http://" + host_ + ":" + std::to_string(port_) + "/s/" + j["token"].get<std::string>();
    } catch (...) {
        last_error = "phan hoi JSON khong hop le";
        return std::nullopt;
    }
}

bool ApiClient::open(const std::string &url, const std::string &out_path, const Bytes *my_priv) {
    last_error.clear();
    std::string h, share_token, key_b64;
    int p = 0;
    if (!parse_share_url(url, h, p, share_token, key_b64)) {
        last_error = "link chia se khong hop le";
        return false;
    }

    httplib::Client cli(h, p);
    httplib::Result res = token_.empty()
        ? cli.Get("/s/" + share_token)
        : cli.Get("/s/" + share_token, bearer_headers(token_));
    if (!res || res->status != 200) {
        last_error = format_http_error(res);
        return false;
    }

    Bytes plaintext;
    try {
        auto j = nlohmann::json::parse(res->body);
        if (!j.is_object() || !j.contains("owner") || !j.contains("filename") || !j.contains("blob") ||
            !j["owner"].is_string() || !j["filename"].is_string() || !j["blob"].is_string()) {
            last_error = "phan hoi link chia se thieu du lieu";
            return false;
        }

        std::string owner = j["owner"].get<std::string>();
        std::string filename = j["filename"].get<std::string>();
        Bytes blob = crypto::b64url_decode(j["blob"].get<std::string>());
        Bytes k_note;

        if (!key_b64.empty()) {
            k_note = crypto::b64url_decode(key_b64);
        } else {
            if (!my_priv || my_priv->size() != 32 || user_.empty()) {
                last_error = "thieu khoa bi mat X25519 hoac phien dang nhap de mo link E2E";
                return false;
            }
            if (!j.contains("note_id") || !j.contains("eph_pub") || !j.contains("e2e_wrapped") ||
                !j["note_id"].is_number_integer() ||
                !j["eph_pub"].is_string() || !j["e2e_wrapped"].is_string()) {
                last_error = "phan hoi E2E thieu truong du lieu";
                return false;
            }

            int64_t note_id = j["note_id"].get<int64_t>();
            crypto::E2EPacket pkt{
                crypto::b64url_decode(j["eph_pub"].get<std::string>()),
                crypto::b64url_decode(j["e2e_wrapped"].get<std::string>())
            };
            std::string context = owner + "->" + user_ + "|note:" + std::to_string(note_id);
            if (!crypto::e2e_open(pkt, *my_priv, context, k_note)) {
                crypto::wipe(k_note);
                last_error = "khong giai ma duoc khoa E2E";
                return false;
            }
        }

        bool ok = crypto::aes_gcm_decrypt(k_note, blob, note_aad(owner, filename), plaintext);
        crypto::wipe(k_note);
        if (!ok) {
            crypto::wipe(plaintext);
            last_error = "giai ma noi dung chia se that bai";
            return false;
        }
    } catch (...) {
        crypto::wipe(plaintext);
        last_error = "du lieu chia se khong hop le";
        return false;
    }

    bool ok_write = write_file_bytes(out_path, plaintext, last_error);
    crypto::wipe(plaintext);
    return ok_write;
}
