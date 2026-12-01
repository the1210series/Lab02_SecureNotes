#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "crypto.h"
using namespace crypto;

TEST_CASE("base64url hai chieu, ca do dai 0..40") {
    for (size_t n = 0; n <= 40; n++) { Bytes b = random_bytes(n); CHECK(b64url_decode(b64url_encode(b)) == b); }
    CHECK(b64url_encode(to_bytes("hi?")) == "aGk_");
    CHECK_THROWS(b64url_decode("a+b/"));
}
TEST_CASE("SHA-256 dung vector chuan") {
    Bytes h = sha256(to_bytes("abc"));
    CHECK(b64url_encode(h) == "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0");
}
TEST_CASE("AES-GCM: ma roi giai ra dung, nonce moi lan khac nhau") {
    Bytes k = random_bytes(32), m = to_bytes("noi dung bi mat"), p;
    Bytes c1 = aes_gcm_encrypt(k, m, "note:1"), c2 = aes_gcm_encrypt(k, m, "note:1");
    CHECK(c1 != c2);
    CHECK(c1.size() == m.size() + 28);
    CHECK(aes_gcm_decrypt(k, c1, "note:1", p));
    CHECK(p == m);
}
TEST_CASE("AES-GCM: sua 1 bit, sai khoa, sai AAD, cat ngan deu bi tu choi") {
    Bytes k = random_bytes(32), m = to_bytes("abc"), p;
    Bytes c = aes_gcm_encrypt(k, m, "a");
    for (size_t i = 0; i < c.size(); i++) { Bytes t = c; t[i] ^= 1; CHECK_FALSE(aes_gcm_decrypt(k, t, "a", p)); CHECK(p.empty()); }
    CHECK_FALSE(aes_gcm_decrypt(random_bytes(32), c, "a", p));
    CHECK_FALSE(aes_gcm_decrypt(k, c, "b", p));
    CHECK_FALSE(aes_gcm_decrypt(k, Bytes(c.begin(), c.begin() + 20), "a", p));
}
TEST_CASE("AES-GCM: file rong va file lon 1 MB") {
    Bytes k = random_bytes(32), p;
    Bytes e = aes_gcm_encrypt(k, {}, "");
    CHECK(aes_gcm_decrypt(k, e, "", p)); CHECK(p.empty());
    Bytes big = random_bytes(1 << 20);
    CHECK(aes_gcm_decrypt(k, aes_gcm_encrypt(k, big, "x"), "x", p)); CHECK(p == big);
}
TEST_CASE("Khoa tu mat khau: on dinh, khac user/mat khau thi khac, auth khac master") {
    UserKeys a = derive_user_keys("minh", "pw", 1000), b = derive_user_keys("minh", "pw", 1000);
    CHECK(a.auth_key == b.auth_key); CHECK(a.master_key == b.master_key);
    CHECK(a.auth_key != a.master_key);
    CHECK(derive_user_keys("huy", "pw", 1000).master_key != a.master_key);
    CHECK(derive_user_keys("minh", "pX", 1000).master_key != a.master_key);
}
TEST_CASE("Boc khoa ghi chu bang master key") {
    Bytes mk = random_bytes(32), kn = random_bytes(32), out;
    Bytes w = aes_gcm_encrypt(mk, kn, "wrap|minh");
    CHECK(aes_gcm_decrypt(mk, w, "wrap|minh", out)); CHECK(out == kn);
    CHECK_FALSE(aes_gcm_decrypt(mk, w, "wrap|huy", out));
}
TEST_CASE("equal_ct") {
    CHECK(equal_ct(to_bytes("abc"), to_bytes("abc")));
    CHECK_FALSE(equal_ct(to_bytes("abc"), to_bytes("abd")));
    CHECK_FALSE(equal_ct(to_bytes("abc"), to_bytes("ab")));
}
