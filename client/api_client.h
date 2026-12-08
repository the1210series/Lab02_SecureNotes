#pragma once
#include "crypto.h"
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

struct NoteInfo  { int64_t id; std::string filename; int64_t created_at; };
struct ShareInfo { int64_t id; std::string token; };
struct OpenedShare { int64_t note_id; std::string owner, filename; Bytes blob, eph_pub, e2e_wrapped; };

// Tach link http://host:port/s/<token>#<khoa> ; key_b64 rong neu link E2E (khong co #)
bool parse_share_url(const std::string &url, std::string &host, int &port, std::string &token, std::string &key_b64);

class ApiClient {
public:
    ApiClient(std::string host, int port);
    std::string last_error;                 // thong bao loi de in ra man hinh
    bool register_user(const std::string &user, const std::string &password, Bytes &x25519_priv_out);
    bool login(const std::string &user, const std::string &password);  // luu token_ + master_key_
    void set_session(const std::string &user, const std::string &jwt); // dung lai JWT da luu
    void unlock(const std::string &password);   // tinh lai master_key tu mat khau, khong goi mang
    const std::string &token() const { return token_; }
    bool upload(const std::string &path, int64_t &note_id);
    bool download(int64_t note_id, const std::string &out_path);
    std::optional<std::vector<NoteInfo>> list();
    bool remove(int64_t note_id);
    std::optional<std::string> share_link(int64_t note_id, int64_t expires_in, int max_views, bool require_auth);
    std::optional<std::string> share_to(int64_t note_id, const std::string &recipient, int64_t expires_in, int max_views);
    bool open(const std::string &url, const std::string &out_path, const Bytes *my_priv);
    bool unshare(int64_t share_id);
private:
    std::string host_; int port_;
    std::string user_, token_;
    Bytes master_key_;
};
