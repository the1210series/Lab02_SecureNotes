#include "db.h"
#include <sqlite3.h>
#include <stdexcept>
#include <string>

namespace {

struct Stmt {
    sqlite3_stmt *s = nullptr;
    Stmt(sqlite3 *db, const char *sql) {
        if (sqlite3_prepare_v2(db, sql, -1, &s, nullptr) != SQLITE_OK) {
            throw std::runtime_error(std::string("sqlite prepare: ") + sqlite3_errmsg(db));
        }
    }
    ~Stmt() {
        if (s) sqlite3_finalize(s);
    }
    Stmt(const Stmt &) = delete;
    Stmt &operator=(const Stmt &) = delete;
};

void exec_sql(sqlite3 *db, const char *sql) {
    char *err = nullptr;
    int rc = sqlite3_exec(db, sql, nullptr, nullptr, &err);
    if (rc != SQLITE_OK) {
        std::string msg = err ? err : sqlite3_errmsg(db);
        if (err) sqlite3_free(err);
        throw std::runtime_error("sqlite exec: " + msg);
    }
}

void bind_text(sqlite3_stmt *s, int idx, const std::string &v) {
    if (sqlite3_bind_text(s, idx, v.data(), static_cast<int>(v.size()), SQLITE_TRANSIENT) != SQLITE_OK) {
        throw std::runtime_error("sqlite bind_text");
    }
}

void bind_blob(sqlite3_stmt *s, int idx, const Bytes &v) {
    const void *ptr = v.empty() ? "" : static_cast<const void *>(v.data());
    if (sqlite3_bind_blob(s, idx, ptr, static_cast<int>(v.size()), SQLITE_TRANSIENT) != SQLITE_OK) {
        throw std::runtime_error("sqlite bind_blob");
    }
}

std::string col_text(sqlite3_stmt *s, int idx) {
    const unsigned char *p = sqlite3_column_text(s, idx);
    int n = sqlite3_column_bytes(s, idx);
    if (!p || n <= 0) return {};
    return std::string(reinterpret_cast<const char *>(p), static_cast<size_t>(n));
}

Bytes col_blob(sqlite3_stmt *s, int idx) {
    const void *p = sqlite3_column_blob(s, idx);
    int n = sqlite3_column_bytes(s, idx);
    if (!p || n <= 0) return {};
    const auto *b = static_cast<const unsigned char *>(p);
    return Bytes(b, b + n);
}

Share read_share_row(sqlite3_stmt *s) {
    Share sh;
    sh.id = sqlite3_column_int64(s, 0);
    sh.note_id = sqlite3_column_int64(s, 1);
    sh.token_hash = col_blob(s, 2);
    sh.expires_at = sqlite3_column_int64(s, 3);
    sh.max_views = sqlite3_column_int(s, 4);
    sh.views = sqlite3_column_int(s, 5);
    sh.require_auth = sqlite3_column_int(s, 6) != 0;
    sh.recipient = col_text(s, 7);
    sh.eph_pub = col_blob(s, 8);
    sh.e2e_wrapped = col_blob(s, 9);
    return sh;
}

} // namespace

Db::Db(const std::string &path) {
    if (sqlite3_open(path.c_str(), &db_) != SQLITE_OK) {
        std::string msg = db_ ? sqlite3_errmsg(db_) : "out of memory";
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        throw std::runtime_error("sqlite open: " + msg);
    }

    try {
        sqlite3_busy_timeout(db_, 5000);
        exec_sql(db_, "PRAGMA foreign_keys = ON;");
        if (path != ":memory:") {
            exec_sql(db_, "PRAGMA journal_mode = WAL;");
        }

        exec_sql(db_, R"SQL(
            CREATE TABLE IF NOT EXISTS users (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                salt     BLOB NOT NULL,
                pw_hash  BLOB NOT NULL,
                pubkey   BLOB NOT NULL
            );

            CREATE TABLE IF NOT EXISTS notes (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                owner       TEXT NOT NULL,
                filename    TEXT NOT NULL,
                blob        BLOB NOT NULL,
                wrapped_key BLOB NOT NULL,
                created_at  INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_notes_owner ON notes(owner);

            CREATE TABLE IF NOT EXISTS shares (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                note_id      INTEGER NOT NULL,
                token_hash   BLOB NOT NULL UNIQUE,
                expires_at   INTEGER NOT NULL,
                max_views    INTEGER NOT NULL DEFAULT 0,
                views        INTEGER NOT NULL DEFAULT 0,
                require_auth INTEGER NOT NULL DEFAULT 0,
                recipient    TEXT NOT NULL DEFAULT '',
                eph_pub      BLOB NOT NULL,
                e2e_wrapped  BLOB NOT NULL,
                FOREIGN KEY(note_id) REFERENCES notes(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_shares_note_id ON shares(note_id);
            CREATE INDEX IF NOT EXISTS idx_shares_expires_at ON shares(expires_at);
        )SQL");
    } catch (...) {
        sqlite3_close(db_);
        db_ = nullptr;
        throw;
    }
}

Db::~Db() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

bool Db::add_user(const User &u) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt st(db_, "INSERT INTO users (username, salt, pw_hash, pubkey) VALUES (?, ?, ?, ?);");
    bind_text(st.s, 1, u.username);
    bind_blob(st.s, 2, u.salt);
    bind_blob(st.s, 3, u.pw_hash);
    bind_blob(st.s, 4, u.pubkey);

    int rc = sqlite3_step(st.s);
    if (rc == SQLITE_DONE) return true;
    if (rc == SQLITE_CONSTRAINT || (rc & 0xFF) == SQLITE_CONSTRAINT) return false;
    throw std::runtime_error(std::string("sqlite add_user: ") + sqlite3_errmsg(db_));
}

std::optional<User> Db::find_user(const std::string &username) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt st(db_, "SELECT id, username, salt, pw_hash, pubkey FROM users WHERE username = ?;");
    bind_text(st.s, 1, username);

    int rc = sqlite3_step(st.s);
    if (rc == SQLITE_ROW) {
        User u;
        u.id = sqlite3_column_int64(st.s, 0);
        u.username = col_text(st.s, 1);
        u.salt = col_blob(st.s, 2);
        u.pw_hash = col_blob(st.s, 3);
        u.pubkey = col_blob(st.s, 4);
        return u;
    }
    if (rc == SQLITE_DONE) return std::nullopt;
    throw std::runtime_error(std::string("sqlite find_user: ") + sqlite3_errmsg(db_));
}

int64_t Db::add_note(const Note &n) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt st(db_, "INSERT INTO notes (owner, filename, blob, wrapped_key, created_at) VALUES (?, ?, ?, ?, ?);");
    bind_text(st.s, 1, n.owner);
    bind_text(st.s, 2, n.filename);
    bind_blob(st.s, 3, n.blob);
    bind_blob(st.s, 4, n.wrapped_key);
    sqlite3_bind_int64(st.s, 5, n.created_at);

    if (sqlite3_step(st.s) != SQLITE_DONE) {
        throw std::runtime_error(std::string("sqlite add_note: ") + sqlite3_errmsg(db_));
    }
    return sqlite3_last_insert_rowid(db_);
}

std::optional<Note> Db::get_note(int64_t id) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt st(db_, "SELECT id, owner, filename, blob, wrapped_key, created_at FROM notes WHERE id = ?;");
    sqlite3_bind_int64(st.s, 1, id);

    int rc = sqlite3_step(st.s);
    if (rc == SQLITE_ROW) {
        Note n;
        n.id = sqlite3_column_int64(st.s, 0);
        n.owner = col_text(st.s, 1);
        n.filename = col_text(st.s, 2);
        n.blob = col_blob(st.s, 3);
        n.wrapped_key = col_blob(st.s, 4);
        n.created_at = sqlite3_column_int64(st.s, 5);
        return n;
    }
    if (rc == SQLITE_DONE) return std::nullopt;
    throw std::runtime_error(std::string("sqlite get_note: ") + sqlite3_errmsg(db_));
}

std::vector<Note> Db::list_notes(const std::string &owner) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt st(db_, "SELECT id, owner, filename, wrapped_key, created_at FROM notes WHERE owner = ? ORDER BY id DESC;");
    bind_text(st.s, 1, owner);

    std::vector<Note> out;
    while (true) {
        int rc = sqlite3_step(st.s);
        if (rc == SQLITE_ROW) {
            Note n;
            n.id = sqlite3_column_int64(st.s, 0);
            n.owner = col_text(st.s, 1);
            n.filename = col_text(st.s, 2);
            n.wrapped_key = col_blob(st.s, 3);
            n.created_at = sqlite3_column_int64(st.s, 4);
            out.push_back(std::move(n));
        } else if (rc == SQLITE_DONE) {
            break;
        } else {
            throw std::runtime_error(std::string("sqlite list_notes: ") + sqlite3_errmsg(db_));
        }
    }
    return out;
}

bool Db::delete_note(int64_t id, const std::string &owner) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt st(db_, "DELETE FROM notes WHERE id = ? AND owner = ?;");
    sqlite3_bind_int64(st.s, 1, id);
    bind_text(st.s, 2, owner);

    if (sqlite3_step(st.s) != SQLITE_DONE) {
        throw std::runtime_error(std::string("sqlite delete_note: ") + sqlite3_errmsg(db_));
    }
    return sqlite3_changes(db_) > 0;
}

int64_t Db::add_share(const Share &s) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt st(db_,
            "INSERT INTO shares "
            "(note_id, token_hash, expires_at, max_views, views, require_auth, recipient, eph_pub, e2e_wrapped) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);");
    sqlite3_bind_int64(st.s, 1, s.note_id);
    bind_blob(st.s, 2, s.token_hash);
    sqlite3_bind_int64(st.s, 3, s.expires_at);
    sqlite3_bind_int(st.s, 4, s.max_views);
    sqlite3_bind_int(st.s, 5, s.views);
    sqlite3_bind_int(st.s, 6, s.require_auth ? 1 : 0);
    bind_text(st.s, 7, s.recipient);
    bind_blob(st.s, 8, s.eph_pub);
    bind_blob(st.s, 9, s.e2e_wrapped);

    if (sqlite3_step(st.s) != SQLITE_DONE) {
        throw std::runtime_error(std::string("sqlite add_share: ") + sqlite3_errmsg(db_));
    }
    return sqlite3_last_insert_rowid(db_);
}

std::optional<Share> Db::find_share(const Bytes &token_hash) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt st(db_,
            "SELECT id, note_id, token_hash, expires_at, max_views, views, require_auth, recipient, eph_pub, e2e_wrapped "
            "FROM shares WHERE token_hash = ?;");
    bind_blob(st.s, 1, token_hash);

    int rc = sqlite3_step(st.s);
    if (rc == SQLITE_ROW) return read_share_row(st.s);
    if (rc == SQLITE_DONE) return std::nullopt;
    throw std::runtime_error(std::string("sqlite find_share: ") + sqlite3_errmsg(db_));
}

std::vector<Share> Db::list_shares(int64_t note_id) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt st(db_,
            "SELECT id, note_id, token_hash, expires_at, max_views, views, require_auth, recipient, eph_pub, e2e_wrapped "
            "FROM shares WHERE note_id = ? ORDER BY id ASC;");
    sqlite3_bind_int64(st.s, 1, note_id);

    std::vector<Share> out;
    while (true) {
        int rc = sqlite3_step(st.s);
        if (rc == SQLITE_ROW) {
            out.push_back(read_share_row(st.s));
        } else if (rc == SQLITE_DONE) {
            break;
        } else {
            throw std::runtime_error(std::string("sqlite list_shares: ") + sqlite3_errmsg(db_));
        }
    }
    return out;
}

bool Db::add_view(int64_t share_id) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt st(db_, "UPDATE shares SET views = views + 1 WHERE id = ? AND (max_views = 0 OR views < max_views);");
    sqlite3_bind_int64(st.s, 1, share_id);

    if (sqlite3_step(st.s) != SQLITE_DONE) {
        throw std::runtime_error(std::string("sqlite add_view: ") + sqlite3_errmsg(db_));
    }
    return sqlite3_changes(db_) > 0;
}

bool Db::delete_share(int64_t share_id) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt st(db_, "DELETE FROM shares WHERE id = ?;");
    sqlite3_bind_int64(st.s, 1, share_id);

    if (sqlite3_step(st.s) != SQLITE_DONE) {
        throw std::runtime_error(std::string("sqlite delete_share: ") + sqlite3_errmsg(db_));
    }
    return sqlite3_changes(db_) > 0;
}

int Db::delete_expired(int64_t now) {
    std::lock_guard<std::mutex> lk(mu_);
    Stmt st(db_, "DELETE FROM shares WHERE expires_at <= ? OR (max_views > 0 AND views >= max_views);");
    sqlite3_bind_int64(st.s, 1, now);

    if (sqlite3_step(st.s) != SQLITE_DONE) {
        throw std::runtime_error(std::string("sqlite delete_expired: ") + sqlite3_errmsg(db_));
    }
    return sqlite3_changes(db_);
}
