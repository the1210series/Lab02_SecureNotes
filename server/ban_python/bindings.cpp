#include "auth.h"
#include "db.h"
#include <pybind11/pybind11.h>
#include <pybind11/stl.h>

namespace py = pybind11;

// Dùng bytes thay cho danh sách số nguyên để truyền bản mã qua Python.
static py::bytes binary(const Bytes &value) {
    return py::bytes(reinterpret_cast<const char *>(value.data()), value.size());
}

PYBIND11_MODULE(_native, m) {
    py::class_<AuthConfig>(m, "AuthConfig")
        .def_readwrite("pw_iter", &AuthConfig::pw_iter)
        .def_readwrite("jwt_ttl", &AuthConfig::jwt_ttl);
    m.def("load_auth_config", &load_auth_config);
    m.def("hash_password", &hash_password);
    m.def("verify_password", &verify_password);
    m.def("jwt_verify", &jwt_verify);
    m.def("jwt_issue", &jwt_issue);
    m.def("now_seconds", &now_seconds);
    m.def("valid_username", &valid_username);

    py::class_<PasswordRecord>(m, "PasswordRecord")
        .def(py::init<>())
        .def(py::init([](py::bytes salt, py::bytes hash) {
            return PasswordRecord{crypto::to_bytes(salt), crypto::to_bytes(hash)};
        }))
        .def_property("salt", [](const PasswordRecord &r) { return binary(r.salt); },
                      [](PasswordRecord &r, py::bytes b) { r.salt = crypto::to_bytes(b); })
        .def_property("hash", [](const PasswordRecord &r) { return binary(r.hash); },
                      [](PasswordRecord &r, py::bytes b) { r.hash = crypto::to_bytes(b); });

    py::class_<User>(m, "User")
        .def(py::init<>())
        .def_readonly("id", &User::id)
        .def_readwrite("username", &User::username)
        .def_property("salt", [](const User &u) { return binary(u.salt); },
                      [](User &u, py::bytes b) { u.salt = crypto::to_bytes(b); })
        .def_property("pw_hash", [](const User &u) { return binary(u.pw_hash); },
                      [](User &u, py::bytes b) { u.pw_hash = crypto::to_bytes(b); })
        .def_property("pubkey", [](const User &u) { return binary(u.pubkey); },
                      [](User &u, py::bytes b) { u.pubkey = crypto::to_bytes(b); });
    m.def("new_token", [] { return crypto::b64url_encode(crypto::random_bytes(32)); });
    m.def("token_hash", [](const std::string &token) {
        return binary(crypto::sha256(crypto::to_bytes(token)));
    });

    // Dùng lại hàm của nhóm để kiểm tra gói E2E ở hai đầu trong pytest.
    m.def("keypair", [] {
        auto keys = crypto::x25519_keygen();
        auto result = py::make_tuple(binary(keys.priv), binary(keys.pub));
        crypto::wipe(keys.priv);
        return result;
    });
    m.def("seal", [](py::bytes key, py::bytes pub, const std::string &context) {
        auto packet = crypto::e2e_seal(crypto::to_bytes(key), crypto::to_bytes(pub), context);
        return py::make_tuple(binary(packet.eph_pub), binary(packet.wrapped));
    });
    m.def("open_key", [](py::bytes eph, py::bytes wrapped, py::bytes priv, const std::string &context) {
        crypto::E2EPacket packet{crypto::to_bytes(eph), crypto::to_bytes(wrapped)};
        Bytes key;
        if (!crypto::e2e_open(packet, crypto::to_bytes(priv), context, key))
            throw py::value_error("Invalid E2E packet");
        auto result = binary(key);
        crypto::wipe(key);
        return result;
    });

    py::class_<Note>(m, "Note")
        .def(py::init<>())
        .def_readonly("id", &Note::id)
        .def_readwrite("owner", &Note::owner)
        .def_readwrite("filename", &Note::filename)
        .def_readwrite("created_at", &Note::created_at)
        .def_property("blob", [](const Note &n) { return binary(n.blob); },
                      [](Note &n, py::bytes b) { n.blob = crypto::to_bytes(b); })
        .def_property("wrapped_key", [](const Note &n) { return binary(n.wrapped_key); },
                      [](Note &n, py::bytes b) { n.wrapped_key = crypto::to_bytes(b); });

    py::class_<Share>(m, "Share")
        .def(py::init<>())
        .def_readonly("id", &Share::id)
        .def_readonly("views", &Share::views)
        .def_readwrite("note_id", &Share::note_id)
        .def_readwrite("max_views", &Share::max_views)
        .def_readwrite("expires_at", &Share::expires_at)
        .def_readwrite("require_auth", &Share::require_auth)
        .def_readwrite("recipient", &Share::recipient)
        .def_property("token_hash", [](const Share &s) { return binary(s.token_hash); },
                      [](Share &s, py::bytes b) { s.token_hash = crypto::to_bytes(b); })
        .def_property("eph_pub", [](const Share &s) { return binary(s.eph_pub); },
                      [](Share &s, py::bytes b) { s.eph_pub = crypto::to_bytes(b); })
        .def_property("e2e_wrapped", [](const Share &s) { return binary(s.e2e_wrapped); },
                      [](Share &s, py::bytes b) { s.e2e_wrapped = crypto::to_bytes(b); });

    py::class_<Db>(m, "Db")
        .def(py::init<const std::string &>())
        .def("add_user", &Db::add_user)
        .def("find_user", &Db::find_user)
        .def("has_user", [](Db &db, const std::string &name) {
            return db.find_user(name).has_value();
        })
        .def("add_note", &Db::add_note)
        .def("get_note", &Db::get_note)
        .def("list_notes", &Db::list_notes)
        .def("delete_note", &Db::delete_note)
        .def("add_share", &Db::add_share)
        .def("find_share", [](Db &db, py::bytes hash) {
            return db.find_share(crypto::to_bytes(hash));
        })
        .def("list_shares", &Db::list_shares)
        .def("add_view", &Db::add_view)
        .def("delete_share", &Db::delete_share)
        .def("delete_expired", &Db::delete_expired);
}
