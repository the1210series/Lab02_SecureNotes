#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"

#include "api_client.h"
#include "crypto.h"
#include "httplib.h"
#include "json.hpp"
#include "keystore.h"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>

namespace fs = std::filesystem;

namespace {

void set_env_var(const char *name, const std::string &val) {
#ifdef _WIN32
    _putenv_s(name, val.c_str());
#else
    setenv(name, val.c_str(), 1);
#endif
}

struct TempHome {
    fs::path dir;
    std::string old_home;
    bool had_home = false;

    explicit TempHome(const std::string &tag) {
        if (const char *h = std::getenv("HOME")) {
            old_home = h;
            had_home = true;
        }
        dir = fs::temp_directory_path() / ("sn_test_" + tag);
        std::error_code ec;
        fs::remove_all(dir, ec);
        fs::create_directories(dir, ec);
        set_env_var("HOME", dir.string());
#ifdef _WIN32
        set_env_var("USERPROFILE", dir.string());
#endif
    }

    ~TempHome() {
        if (had_home) set_env_var("HOME", old_home);
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
};

} // namespace

TEST_CASE("parse_share_url: link cong khai, E2E, mac dinh port va ca loi") {
    std::string host, token, key;
    int port = 0;

    CHECK(parse_share_url("http://127.0.0.1:8080/s/abc123#k_note_b64", host, port, token, key));
    CHECK(host == "127.0.0.1");
    CHECK(port == 8080);
    CHECK(token == "abc123");
    CHECK(key == "k_note_b64");

    CHECK(parse_share_url("http://127.0.0.1:8080/s/tok_e2e", host, port, token, key));
    CHECK(host == "127.0.0.1");
    CHECK(port == 8080);
    CHECK(token == "tok_e2e");
    CHECK(key.empty());

    CHECK(parse_share_url("http://notes.local/s/t1#k1", host, port, token, key));
    CHECK(host == "notes.local");
    CHECK(port == 80);
    CHECK(token == "t1");
    CHECK(key == "k1");

    CHECK(parse_share_url("http://[::1]:9090/s/v6tok#v6k", host, port, token, key));
    CHECK(host == "::1");
    CHECK(port == 9090);

    CHECK_FALSE(parse_share_url("https://127.0.0.1:8080/s/abc#k", host, port, token, key));
    CHECK_FALSE(parse_share_url("http://127.0.0.1:8080/x/abc#k", host, port, token, key));
    CHECK_FALSE(parse_share_url("http://127.0.0.1:8080/s/#k", host, port, token, key));
    CHECK_FALSE(parse_share_url("http://127.0.0.1:8080/s/abc#", host, port, token, key));
    CHECK_FALSE(parse_share_url("http://127.0.0.1:0/s/abc#k", host, port, token, key));
    CHECK_FALSE(parse_share_url("http://127.0.0.1:70000/s/abc#k", host, port, token, key));
    CHECK_FALSE(parse_share_url("http://127.0.0.1:8080/s/a/b#k", host, port, token, key));
}

TEST_CASE("keystore_save & keystore_load: luu, doc, sai khoa va chong doi ten file") {
    TempHome tmp("keystore");
    Bytes mk = crypto::random_bytes(32);
    Bytes wrong_mk = crypto::random_bytes(32);
    Bytes priv = crypto::x25519_keygen().priv;

    CHECK(keystore_save("alice", mk, priv));
    auto loaded = keystore_load("alice", mk);
    REQUIRE(loaded.has_value());
    CHECK(*loaded == priv);

    CHECK_FALSE(keystore_load("alice", wrong_mk).has_value());
    CHECK_FALSE(keystore_load("unknown", mk).has_value());

    // Doi ten file alice.key -> bob.key phai that bai vi sai AAD
    fs::rename(tmp.dir / ".securenotes" / "alice.key", tmp.dir / ".securenotes" / "bob.key");
    CHECK_FALSE(keystore_load("bob", mk).has_value());

    CHECK_FALSE(keystore_save("../evil", mk, priv));
    CHECK_FALSE(keystore_save("alice", Bytes(16, 1), priv));
}

TEST_CASE("session_save & session_load: luu va doc phien JWT") {
    TempHome tmp("session");
    CHECK_FALSE(session_load().has_value());
    CHECK_FALSE(session_save("", "jwt"));
    CHECK_FALSE(session_save("alice", ""));

    CHECK(session_save("alice", "hdr.pay.sig"));
    auto s = session_load();
    REQUIRE(s.has_value());
    CHECK(s->first == "alice");
    CHECK(s->second == "hdr.pay.sig");
}

TEST_CASE("ApiClient: luong register, login, upload, download, list, share, open, unshare, remove") {
    TempHome tmp("apiclient");

    struct StoredNote {
        std::string owner, filename, blob, wrapped_key;
        int64_t created_at = 1700000000;
    };
    struct StoredShare {
        int64_t id = 0, note_id = 0;
        std::string token, eph_pub, e2e_wrapped;
        bool deleted = false;
    };

    std::mutex mu;
    std::unordered_map<std::string, std::string> pubkeys;
    std::unordered_map<int64_t, StoredNote> notes;
    std::unordered_map<std::string, StoredShare> shares_by_tok;
    std::unordered_map<int64_t, std::string> tok_by_share_id;
    int64_t next_note_id = 1, next_share_id = 1;

    httplib::Server svr;
    svr.Post("/register", [&](const httplib::Request &req, httplib::Response &res) {
        auto j = nlohmann::json::parse(req.body);
        std::lock_guard<std::mutex> lk(mu);
        pubkeys[j["username"].get<std::string>()] = j["pubkey"].get<std::string>();
        res.status = 201;
        res.set_content("{}", "application/json");
    });
    svr.Post("/login", [&](const httplib::Request &req, httplib::Response &res) {
        auto j = nlohmann::json::parse(req.body);
        res.status = 200;
        res.set_content(nlohmann::json({{"token", "jwt-" + j["username"].get<std::string>()}}).dump(), "application/json");
    });
    svr.Get(R"(/users/([^/]+)/pubkey)", [&](const httplib::Request &req, httplib::Response &res) {
        std::lock_guard<std::mutex> lk(mu);
        auto it = pubkeys.find(req.matches[1]);
        if (it == pubkeys.end()) { res.status = 404; return; }
        res.status = 200;
        res.set_content(nlohmann::json({{"pubkey", it->second}}).dump(), "application/json");
    });
    svr.Post("/notes", [&](const httplib::Request &req, httplib::Response &res) {
        auto j = nlohmann::json::parse(req.body);
        std::lock_guard<std::mutex> lk(mu);
        int64_t id = next_note_id++;
        std::string owner = req.get_header_value("Authorization").substr(11); // bo "Bearer jwt-"
        notes[id] = {owner, j["filename"], j["blob"], j["wrapped_key"], 1700000000 + id};
        res.status = 201;
        res.set_content(nlohmann::json({{"id", id}}).dump(), "application/json");
    });
    svr.Get("/notes", [&](const httplib::Request &, httplib::Response &res) {
        std::lock_guard<std::mutex> lk(mu);
        nlohmann::json arr = nlohmann::json::array();
        for (const auto &kv : notes) {
            arr.push_back({{"id", kv.first}, {"filename", kv.second.filename}, {"created_at", kv.second.created_at}});
        }
        res.status = 200;
        res.set_content(arr.dump(), "application/json");
    });
    svr.Get(R"(/notes/(\d+))", [&](const httplib::Request &req, httplib::Response &res) {
        int64_t id = std::stoll(req.matches[1]);
        std::lock_guard<std::mutex> lk(mu);
        auto it = notes.find(id);
        if (it == notes.end()) { res.status = 404; return; }
        res.status = 200;
        res.set_content(nlohmann::json({
            {"id", id},
            {"filename", it->second.filename},
            {"blob", it->second.blob},
            {"wrapped_key", it->second.wrapped_key}
        }).dump(), "application/json");
    });
    svr.Delete(R"(/notes/(\d+))", [&](const httplib::Request &req, httplib::Response &res) {
        int64_t id = std::stoll(req.matches[1]);
        std::lock_guard<std::mutex> lk(mu);
        notes.erase(id);
        res.status = 200;
    });
    svr.Post(R"(/notes/(\d+)/share)", [&](const httplib::Request &req, httplib::Response &res) {
        int64_t note_id = std::stoll(req.matches[1]);
        auto j = nlohmann::json::parse(req.body);
        std::lock_guard<std::mutex> lk(mu);
        int64_t sid = next_share_id++;
        std::string tok = "tok" + std::to_string(sid);
        StoredShare sh;
        sh.id = sid;
        sh.note_id = note_id;
        sh.token = tok;
        if (j.contains("eph_pub")) sh.eph_pub = j["eph_pub"].get<std::string>();
        if (j.contains("e2e_wrapped")) sh.e2e_wrapped = j["e2e_wrapped"].get<std::string>();
        shares_by_tok[tok] = sh;
        tok_by_share_id[sid] = tok;
        res.status = 201;
        res.set_content(nlohmann::json({{"id", sid}, {"token", tok}}).dump(), "application/json");
    });
    svr.Get(R"(/s/([^/]+))", [&](const httplib::Request &req, httplib::Response &res) {
        std::lock_guard<std::mutex> lk(mu);
        auto it = shares_by_tok.find(req.matches[1]);
        if (it == shares_by_tok.end() || it->second.deleted) {
            res.status = 410;
            res.set_content(nlohmann::json({{"error", "link het han"}}).dump(), "application/json");
            return;
        }
        const auto &n = notes.at(it->second.note_id);
        nlohmann::json out = {
            {"note_id", it->second.note_id},
            {"owner", n.owner},
            {"filename", n.filename},
            {"blob", n.blob}
        };
        if (!it->second.eph_pub.empty()) {
            out["eph_pub"] = it->second.eph_pub;
            out["e2e_wrapped"] = it->second.e2e_wrapped;
        }
        res.status = 200;
        res.set_content(out.dump(), "application/json");
    });
    svr.Delete(R"(/shares/(\d+))", [&](const httplib::Request &req, httplib::Response &res) {
        int64_t sid = std::stoll(req.matches[1]);
        std::lock_guard<std::mutex> lk(mu);
        auto it = tok_by_share_id.find(sid);
        if (it != tok_by_share_id.end()) shares_by_tok[it->second].deleted = true;
        res.status = 200;
    });

    int port = svr.bind_to_any_port("127.0.0.1");
    std::thread srv_thr([&]() { svr.listen_after_bind(); });

    ApiClient alice("127.0.0.1", port);
    ApiClient bob("127.0.0.1", port);

    Bytes alice_priv, bob_priv;
    CHECK(alice.register_user("alice", "pwA", alice_priv));
    CHECK(bob.register_user("bob", "pwB", bob_priv));
    CHECK(alice_priv.size() == 32);
    CHECK(bob_priv.size() == 32);

    CHECK(alice.login("alice", "pwA"));
    CHECK(bob.login("bob", "pwB"));

    fs::path in_file = tmp.dir / "secret.txt";
    fs::path dl_file = tmp.dir / "dl.txt";
    fs::path pub_out = tmp.dir / "pub.txt";
    fs::path e2e_out = tmp.dir / "e2e.txt";
    {
        std::ofstream ofs(in_file, std::ios::binary);
        ofs << "noi dung bi mat cua alice";
    }

    int64_t note_id = 0;
    CHECK(alice.upload(in_file.string(), note_id));
    CHECK(note_id == 1);

    auto lst = alice.list();
    REQUIRE(lst.has_value());
    REQUIRE(lst->size() == 1);
    CHECK((*lst)[0].filename == "secret.txt");

    CHECK(alice.download(note_id, dl_file.string()));
    {
        std::ifstream ifs(dl_file, std::ios::binary);
        std::string content((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());
        CHECK(content == "noi dung bi mat cua alice");
    }

    auto pub_url = alice.share_link(note_id, 3600, 5, false);
    REQUIRE(pub_url.has_value());
    ApiClient guest("127.0.0.1", port);
    CHECK(guest.open(*pub_url, pub_out.string(), nullptr));

    auto e2e_url = alice.share_to(note_id, "bob", 3600, 1);
    REQUIRE(e2e_url.has_value());
    CHECK(bob.open(*e2e_url, e2e_out.string(), &bob_priv));

    // Huy share 1 va kiem tra khong mo duoc nua
    CHECK(alice.unshare(1));
    CHECK_FALSE(guest.open(*pub_url, pub_out.string(), nullptr));
    CHECK_FALSE(guest.last_error.empty());

    CHECK(alice.remove(note_id));
    auto lst2 = alice.list();
    REQUIRE(lst2.has_value());
    CHECK(lst2->empty());

    svr.stop();
    srv_thr.join();
}
