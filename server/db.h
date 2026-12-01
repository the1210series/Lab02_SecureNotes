#pragma once
#include "crypto.h"
#include <cstdint>
#include <mutex>
#include <optional>
#include <string>
#include <vector>
struct sqlite3;

struct User  { int64_t id = 0; std::string username; Bytes salt, pw_hash, pubkey; };
struct Note  { int64_t id = 0; std::string owner, filename; Bytes blob, wrapped_key; int64_t created_at = 0; };
struct Share {
    int64_t id = 0, note_id = 0, expires_at = 0;
    Bytes token_hash;            // SHA-256(token), khong luu token goc
    int max_views = 0, views = 0;   // max_views = 0 nghia la khong gioi han
    bool require_auth = false;
    std::string recipient;       // rong = link cong khai
    Bytes eph_pub, e2e_wrapped;  // chi co khi chia se E2E
};

class Db {
public:
    explicit Db(const std::string &path);   // ":memory:" khi test
    ~Db();
    bool add_user(const User &u);           // false neu trung username
    std::optional<User> find_user(const std::string &username);
    int64_t add_note(const Note &n);
    std::optional<Note> get_note(int64_t id);
    std::vector<Note> list_notes(const std::string &owner);   // blob de rong cho nhe
    bool delete_note(int64_t id, const std::string &owner);   // xoa luon cac share
    int64_t add_share(const Share &s);
    std::optional<Share> find_share(const Bytes &token_hash);
    std::vector<Share> list_shares(int64_t note_id);
    bool add_view(int64_t share_id);
    bool delete_share(int64_t share_id);
    int delete_expired(int64_t now);        // tra ve so dong da xoa
private:
    sqlite3 *db_ = nullptr;
    std::mutex mu_;
};
