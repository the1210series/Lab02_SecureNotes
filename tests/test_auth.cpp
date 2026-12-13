#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "auth.h"
#include "crypto.h"
#include "db.h"
#include "json.hpp"

namespace {

AuthConfig test_cfg() {
    AuthConfig cfg;
    cfg.pepper = crypto::to_bytes("test-pepper-secret-key-32bytes!!");
    cfg.jwt_secret = crypto::to_bytes("test-jwt-secret-key-for-hs256!!!");
    cfg.pw_iter = 1000; // nhanh cho unit test
    cfg.jwt_ttl = 3600;
    return cfg;
}

} // namespace

TEST_CASE("valid_username") {
    CHECK(valid_username("abc"));
    CHECK(valid_username("minh_le_01"));
    CHECK(valid_username(std::string(32, 'a')));

    CHECK_FALSE(valid_username(""));
    CHECK_FALSE(valid_username("ab"));
    CHECK_FALSE(valid_username(std::string(33, 'a')));
    CHECK_FALSE(valid_username("Alice"));
    CHECK_FALSE(valid_username("alice-bob"));
    CHECK_FALSE(valid_username("alice bob"));
    CHECK_FALSE(valid_username("alice'; DROP TABLE users;--"));
}

TEST_CASE("hash_password va verify_password voi salt + pepper") {
    AuthConfig cfg = test_cfg();
    std::string auth_key = "client_derived_auth_key_b64url";

    PasswordRecord r1 = hash_password(cfg, auth_key);
    PasswordRecord r2 = hash_password(cfg, auth_key);

    CHECK(r1.salt.size() == 16);
    CHECK(r1.hash.size() == 32);
    CHECK(r1.salt != r2.salt);
    CHECK(r1.hash != r2.hash);

    CHECK(verify_password(cfg, auth_key, r1));
    CHECK(verify_password(cfg, auth_key, r2));
    CHECK_FALSE(verify_password(cfg, "sai_mat_khau", r1));

    // Doi pepper -> phai that bai
    AuthConfig other_pepper = cfg;
    other_pepper.pepper = crypto::to_bytes("different-pepper-value");
    CHECK_FALSE(verify_password(other_pepper, auth_key, r1));

    // Ban ghi loi -> false
    CHECK_FALSE(verify_password(cfg, auth_key, PasswordRecord{{}, r1.hash}));
    CHECK_FALSE(verify_password(cfg, auth_key, PasswordRecord{r1.salt, Bytes{1, 2, 3}}));
}

TEST_CASE("jwt_issue va jwt_verify") {
    AuthConfig cfg = test_cfg();
    int64_t t0 = 1700000000;

    std::string tok = jwt_issue(cfg, "alice", t0);

    // Token hop le trong khoang [t0, t0 + ttl)
    auto sub = jwt_verify(cfg, tok, t0);
    REQUIRE(sub.has_value());
    CHECK(*sub == "alice");

    auto sub2 = jwt_verify(cfg, tok, t0 + cfg.jwt_ttl - 1);
    REQUIRE(sub2.has_value());
    CHECK(*sub2 == "alice");

    // Token het han
    CHECK_FALSE(jwt_verify(cfg, tok, t0 + cfg.jwt_ttl).has_value());
    CHECK_FALSE(jwt_verify(cfg, tok, t0 + cfg.jwt_ttl + 100).has_value());

    // Sai secret
    AuthConfig wrong_secret = cfg;
    wrong_secret.jwt_secret = crypto::to_bytes("wrong-secret");
    CHECK_FALSE(jwt_verify(wrong_secret, tok, t0).has_value());

    // Gia mao chu ky
    std::string bad_sig = tok;
    bad_sig.back() = (bad_sig.back() == 'A') ? 'B' : 'A';
    CHECK_FALSE(jwt_verify(cfg, bad_sig, t0).has_value());

    // Gia mao payload (doi sub thanh admin)
    size_t d1 = tok.find('.');
    size_t d2 = tok.find('.', d1 + 1);
    nlohmann::json fake_payload = {{"sub", "admin"}, {"iat", t0}, {"exp", t0 + 3600}};
    std::string fake_tok = tok.substr(0, d1 + 1) +
                           crypto::b64url_encode(crypto::to_bytes(fake_payload.dump())) +
                           tok.substr(d2);
    CHECK_FALSE(jwt_verify(cfg, fake_tok, t0).has_value());

    // Tan cong alg=none
    nlohmann::json none_hdr = {{"alg", "none"}, {"typ", "JWT"}};
    std::string none_tok = crypto::b64url_encode(crypto::to_bytes(none_hdr.dump())) + "." +
                           crypto::b64url_encode(crypto::to_bytes(fake_payload.dump())) + ".";
    CHECK_FALSE(jwt_verify(cfg, none_tok, t0).has_value());

    // Dinh dang loi
    CHECK_FALSE(jwt_verify(cfg, "", t0).has_value());
    CHECK_FALSE(jwt_verify(cfg, "abc.def", t0).has_value());
    CHECK_FALSE(jwt_verify(cfg, "a.b.c.d", t0).has_value());
    CHECK_FALSE(jwt_verify(cfg, "not!b64.not!b64.not!b64", t0).has_value());
}

TEST_CASE("Db users: dang ky, trung ten, tim kiem va luu pubkey X25519") {
    Db db(":memory:");
    AuthConfig cfg = test_cfg();

    auto uk = crypto::derive_user_keys("alice", "matkhau_manh_123", 1000);
    auto kp = crypto::x25519_keygen();
    std::string auth_b64 = crypto::b64url_encode(uk.auth_key);
    PasswordRecord rec = hash_password(cfg, auth_b64);

    User u;
    u.username = "alice";
    u.salt = rec.salt;
    u.pw_hash = rec.hash;
    u.pubkey = kp.pub;

    CHECK(db.add_user(u));
    CHECK_FALSE(db.add_user(u)); // trung username phai tra false

    CHECK_FALSE(db.find_user("bob").has_value());

    auto found = db.find_user("alice");
    REQUIRE(found.has_value());
    CHECK(found->id > 0);
    CHECK(found->username == "alice");
    CHECK(found->salt == rec.salt);
    CHECK(found->pw_hash == rec.hash);
    CHECK(found->pubkey == kp.pub);

    // Kiem tra dang nhap tu du lieu trong Db
    CHECK(verify_password(cfg, auth_b64, PasswordRecord{found->salt, found->pw_hash}));
    CHECK_FALSE(verify_password(cfg, "wrong_auth_key", PasswordRecord{found->salt, found->pw_hash}));
}

TEST_CASE("Db notes va shares: CRUD, views, cascade delete va delete_expired") {
    Db db(":memory:");

    Note n1;
    n1.owner = "alice";
    n1.filename = "secret.txt";
    n1.blob = crypto::to_bytes("encrypted-ciphertext-blob");
    n1.wrapped_key = crypto::to_bytes("wrapped-note-key");
    n1.created_at = 1000;

    int64_t nid1 = db.add_note(n1);
    CHECK(nid1 > 0);

    Note n2 = n1;
    n2.filename = "second.pdf";
    n2.created_at = 1005;
    int64_t nid2 = db.add_note(n2);
    CHECK(nid2 > nid1);

    auto fetched = db.get_note(nid1);
    REQUIRE(fetched.has_value());
    CHECK(fetched->owner == "alice");
    CHECK(fetched->filename == "secret.txt");
    CHECK(fetched->blob == n1.blob);
    CHECK(fetched->wrapped_key == n1.wrapped_key);

    // list_notes de rong blob cho nhe
    auto list = db.list_notes("alice");
    REQUIRE(list.size() == 2);
    CHECK(list[0].blob.empty());
    CHECK(list[1].blob.empty());
    CHECK(db.list_notes("bob").empty());

    // Tao share link cong khai (max_views = 2)
    Share s1;
    s1.note_id = nid1;
    s1.token_hash = crypto::sha256(crypto::to_bytes("tok_public"));
    s1.expires_at = 2000;
    s1.max_views = 2;
    s1.views = 0;
    s1.require_auth = false;
    int64_t sid1 = db.add_share(s1);
    CHECK(sid1 > 0);

    // Tao share E2E cho bob (khong gioi han views)
    Share s2;
    s2.note_id = nid1;
    s2.token_hash = crypto::sha256(crypto::to_bytes("tok_e2e"));
    s2.expires_at = 3000;
    s2.max_views = 0;
    s2.require_auth = true;
    s2.recipient = "bob";
    s2.eph_pub = crypto::random_bytes(32);
    s2.e2e_wrapped = crypto::to_bytes("wrapped-e2e-key");
    int64_t sid2 = db.add_share(s2);
    CHECK(sid2 > 0);

    auto f_s2 = db.find_share(s2.token_hash);
    REQUIRE(f_s2.has_value());
    CHECK(f_s2->recipient == "bob");
    CHECK(f_s2->require_auth == true);
    CHECK(f_s2->eph_pub == s2.eph_pub);
    CHECK(f_s2->e2e_wrapped == s2.e2e_wrapped);

    CHECK(db.list_shares(nid1).size() == 2);

    // Tang luot xem cho s1 (max_views = 2)
    CHECK(db.add_view(sid1));
    CHECK(db.add_view(sid1));
    CHECK_FALSE(db.add_view(sid1)); // da dat max_views

    // s2 khong gioi han luot xem
    CHECK(db.add_view(sid2));
    CHECK(db.add_view(sid2));
    CHECK(db.add_view(sid2));

    // delete_expired tai now=1500: s1 bi xoa vi het luot xem, s2 con han
    CHECK(db.delete_expired(1500) == 1);
    CHECK_FALSE(db.find_share(s1.token_hash).has_value());
    CHECK(db.find_share(s2.token_hash).has_value());

    // Tao them share cho nid2 sap het han
    Share s3;
    s3.note_id = nid2;
    s3.token_hash = crypto::sha256(crypto::to_bytes("tok_exp"));
    s3.expires_at = 1800;
    int64_t sid3 = db.add_share(s3);
    CHECK(sid3 > 0);
    CHECK(db.delete_expired(1800) == 1); // expires_at <= now bi xoa
    CHECK_FALSE(db.find_share(s3.token_hash).has_value());

    // Nguoi khac khong xoa duoc note cua alice
    CHECK_FALSE(db.delete_note(nid1, "bob"));
    CHECK(db.get_note(nid1).has_value());

    // Chu so huu xoa note -> tu dong xoa luon cac share lien quan (ON DELETE CASCADE)
    CHECK(db.delete_note(nid1, "alice"));
    CHECK_FALSE(db.get_note(nid1).has_value());
    CHECK_FALSE(db.find_share(s2.token_hash).has_value());
    CHECK(db.list_shares(nid1).empty());

    // delete_share cho share khong ton tai tra false
    CHECK_FALSE(db.delete_share(999999));
}
