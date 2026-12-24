"""Kiểm thử HTTP cho các API đăng ký, đăng nhập và tra cứu khóa công khai X25519."""
from os import urandom

from fastapi.testclient import TestClient
import pytest

from server.ban_python import _native as native
from server.ban_python.main import create_app
from server.ban_python.schemas import encode


@pytest.fixture
def client(tmp_path):
    path = str(tmp_path / "auth_api.db")
    with TestClient(create_app(path)) as api:
        # Giảm số vòng PBKDF2 để unit test chạy nhanh.
        api.app.state.config.pw_iter = 1000
        yield api


def make_register_payload(username="alice", auth_key=None, pubkey=None):
    if auth_key is None:
        auth_key = encode(urandom(32))
    if pubkey is None:
        _, pub = native.keypair()
        pubkey = encode(pub)
    return {"username": username, "auth_key": auth_key, "pubkey": pubkey}


def test_register_success_and_duplicate(client):
    payload = make_register_payload("alice")
    res = client.post("/register", json=payload)
    assert res.status_code == 201
    assert res.json()["username"] == "alice"

    # Đăng ký trùng tên -> 409
    dup = client.post("/register", json=payload)
    assert dup.status_code == 409


def test_register_invalid_inputs(client):
    _, pub = native.keypair()
    valid_pub = encode(pub)
    valid_auth = encode(urandom(32))

    # Tên không hợp lệ (ngắn, chữ hoa, ký tự đặc biệt)
    for bad_name in ["", "ab", "Alice", "alice-1", "a" * 33]:
        res = client.post("/register", json={
            "username": bad_name, "auth_key": valid_auth, "pubkey": valid_pub
        })
        assert res.status_code == 400

    # pubkey không đúng 32 byte hoặc base64url sai
    for bad_pub in ["", "!!!", encode(urandom(16)), encode(urandom(33))]:
        res = client.post("/register", json={
            "username": "bob_01", "auth_key": valid_auth, "pubkey": bad_pub
        })
        assert res.status_code == 400

    # auth_key rỗng hoặc base64url sai
    for bad_auth in ["", "not!valid!b64"]:
        res = client.post("/register", json={
            "username": "bob_02", "auth_key": bad_auth, "pubkey": valid_pub
        })
        assert res.status_code == 400


def test_login_success_and_failures(client):
    payload = make_register_payload("alice")
    assert client.post("/register", json=payload).status_code == 201

    # Đăng nhập đúng -> 200 và trả JWT hợp lệ
    ok = client.post("/login", json={
        "username": "alice", "auth_key": payload["auth_key"]
    })
    assert ok.status_code == 200
    token = ok.json()["token"]
    assert native.jwt_verify(client.app.state.config, token, native.now_seconds()) == "alice"

    # Sai mật khẩu -> 401
    wrong_pw = client.post("/login", json={
        "username": "alice", "auth_key": encode(urandom(32))
    })
    assert wrong_pw.status_code == 401

    # User không tồn tại -> 401 với CÙNG thông báo (không tiết lộ user có tồn tại không)
    no_user = client.post("/login", json={
        "username": "nobody", "auth_key": payload["auth_key"]
    })
    assert no_user.status_code == 401
    assert wrong_pw.json()["error"] == no_user.json()["error"]


def test_get_pubkey(client):
    alice = make_register_payload("alice")
    bob = make_register_payload("bob")
    assert client.post("/register", json=alice).status_code == 201
    assert client.post("/register", json=bob).status_code == 201

    # Không có JWT -> 401
    assert client.get("/users/bob/pubkey").status_code == 401

    # Đăng nhập lấy JWT
    token = client.post("/login", json={
        "username": "alice", "auth_key": alice["auth_key"]
    }).json()["token"]
    hdr = {"Authorization": f"Bearer {token}"}

    # Tra pubkey hợp lệ -> 200
    res = client.get("/users/bob/pubkey", headers=hdr)
    assert res.status_code == 200
    assert res.json() == {"pubkey": bob["pubkey"]}

    # User không tồn tại -> 404
    assert client.get("/users/unknown_user/pubkey", headers=hdr).status_code == 404


def test_full_auth_and_e2e_flow(client):
    alice = make_register_payload("alice")
    bob_priv, bob_pub = native.keypair()
    bob = make_register_payload("bob", pubkey=encode(bob_pub))
    assert client.post("/register", json=alice).status_code == 201
    assert client.post("/register", json=bob).status_code == 201

    alice_tok = client.post("/login", json={
        "username": "alice", "auth_key": alice["auth_key"]
    }).json()["token"]
    alice_hdr = {"Authorization": f"Bearer {alice_tok}"}

    # Alice upload ghi chú
    up = client.post("/notes", headers=alice_hdr, json={
        "filename": "secret.txt",
        "blob": encode(urandom(64)),
        "wrapped_key": encode(urandom(60)),
    })
    assert up.status_code == 201
    note_id = up.json()["id"]

    # Alice tra pubkey của Bob và tạo chia sẻ E2E
    pub_res = client.get("/users/bob/pubkey", headers=alice_hdr)
    assert pub_res.status_code == 200
    assert pub_res.json()["pubkey"] == bob["pubkey"]

    k_note = urandom(32)
    ctx = f"alice->bob|note:{note_id}"
    eph, wrapped = native.seal(k_note, bob_pub, ctx)
    sh = client.post(f"/notes/{note_id}/share", headers=alice_hdr, json={
        "expires_in": 60,
        "max_views": 1,
        "require_auth": True,
        "recipient": "bob",
        "eph_pub": encode(eph),
        "e2e_wrapped": encode(wrapped),
    })
    assert sh.status_code == 201
    share_token = sh.json()["token"]

    # Bob đăng nhập và mở gói E2E
    bob_tok = client.post("/login", json={
        "username": "bob", "auth_key": bob["auth_key"]
    }).json()["token"]
    bob_hdr = {"Authorization": f"Bearer {bob_tok}"}

    opened = client.get(f"/s/{share_token}", headers=bob_hdr)
    assert opened.status_code == 200
    data = opened.json()
    assert native.open_key(
        eph, wrapped, bob_priv, f"{data['owner']}->bob|note:{data['note_id']}"
    ) == k_note

