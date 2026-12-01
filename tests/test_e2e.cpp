#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include "crypto.h"
using namespace crypto;

TEST_CASE("X25519: hai ben tinh ra cung bi mat chung") {
    KeyPair a = x25519_keygen(), b = x25519_keygen();
    CHECK(x25519_shared(a.priv, b.pub) == x25519_shared(b.priv, a.pub));
    CHECK(hkdf_sha256(x25519_shared(a.priv, b.pub), "s") == hkdf_sha256(x25519_shared(b.priv, a.pub), "s"));
}
TEST_CASE("X25519: dung vector RFC 7748") {
    Bytes alice_priv = b64url_decode("dwdtCnMYpX08FsFyUbJmRd9ML4frwJkqsXf7pR25LCo");
    Bytes bob_pub = b64url_decode("3p7bfXt9wbTTW2HC7OQ1Nz-DQ8hbeGdNrfx-FG-IK08");
    CHECK(b64url_encode(x25519_shared(alice_priv, bob_pub)) == "Sl2dW6TOLeFyjjv0gDUPJeB-IclH0Z4zdvCbPB4WF0I");
}
TEST_CASE("E2E: nguoi nhan mo duoc K_note") {
    KeyPair bob = x25519_keygen();
    Bytes kn = random_bytes(32), out;
    E2EPacket p = e2e_seal(kn, bob.pub, "minh->huy|note:7");
    CHECK(p.eph_pub.size() == 32);
    CHECK(e2e_open(p, bob.priv, "minh->huy|note:7", out));
    CHECK(out == kn);
}
TEST_CASE("E2E: nguoi khac, sai ngu canh, goi bi sua deu that bai") {
    KeyPair bob = x25519_keygen(), eve = x25519_keygen();
    Bytes kn = random_bytes(32), out;
    E2EPacket p = e2e_seal(kn, bob.pub, "ctx");
    CHECK_FALSE(e2e_open(p, eve.priv, "ctx", out));
    CHECK_FALSE(e2e_open(p, bob.priv, "ctx2", out));
    E2EPacket q = p; q.wrapped[15] ^= 1;
    CHECK_FALSE(e2e_open(q, bob.priv, "ctx", out));
}
TEST_CASE("E2E: moi lan chia se dung khoa tam moi (khoa phien khong lap lai)") {
    KeyPair bob = x25519_keygen();
    Bytes kn = random_bytes(32);
    E2EPacket p1 = e2e_seal(kn, bob.pub, "c"), p2 = e2e_seal(kn, bob.pub, "c");
    CHECK(p1.eph_pub != p2.eph_pub);
    CHECK(p1.wrapped != p2.wrapped);
}
TEST_CASE("wipe xoa trang bo nho") {
    Bytes k = random_bytes(32);
    wipe(k);
    CHECK(k.empty());
}
