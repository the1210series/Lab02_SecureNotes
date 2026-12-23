"""Kiểm thử quyền truy cập ghi chú và liên kết chia sẻ."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from os import urandom
import sqlite3
import sys
import threading
import time
from types import ModuleType

from fastapi import APIRouter
from fastapi.testclient import TestClient
import pytest

from server.ban_python import _native as native
from server.ban_python.main import create_app
from server.ban_python.schemas import decode, encode


@pytest.fixture
def client(tmp_path):
    path = str(tmp_path / "access.db")
    with TestClient(create_app(path)) as api:
        # Chỉ tạo dữ liệu mẫu trong DB tạm, không phụ thuộc API đăng ký.
        api.bob_private, api.bob_public = native.keypair()
        with closing(sqlite3.connect(path)) as db:
            db.execute("INSERT INTO users(username,salt,pw_hash,pubkey) VALUES(?,?,?,?)",
                       ("bob", urandom(16), urandom(32), api.bob_public))
            db.commit()
        yield api


def headers(client, user="alice", age=0):
    jwt = native.jwt_issue(client.app.state.config, user, native.now_seconds() - age)
    return {"Authorization": f"Bearer {jwt}"}


def post(client, path, body, expected=201, user="alice"):
    response = client.post(path, headers=headers(client, user), json=body)
    assert response.status_code == expected, response.text
    return response.json()


@pytest.fixture
def note(client):
    data = {"filename": "ghi-chú.txt", "blob": encode(urandom(61)),
            "wrapped_key": encode(urandom(60))}
    note_id = post(client, "/notes", data)["id"]
    return f"/notes/{note_id}", data


def share(client, note, **options):
    result = post(client, note[0] + "/share", {"expires_in": 60, **options})
    return "/s/" + result["token"], "/shares/" + str(result["id"])


def test_owner(client, note):
    path, data = note
    assert client.get(path).status_code == 401
    assert client.get(path, headers=headers(client, age=4000)).status_code == 401
    assert client.get(path, headers=headers(client)).json()["wrapped_key"] == data["wrapped_key"]
    items = client.get("/notes", headers=headers(client)).json()
    assert len(items) == 1 and set(items[0]) == {"id", "filename", "created_at"}
    bob = headers(client, "bob")
    assert client.get("/notes", headers=bob).json() == []
    assert client.get(path, headers=bob).status_code == 404
    assert client.delete(path, headers=bob).status_code == 404
    post(client, path + "/share", {"expires_in": 60}, 404, "bob")


def test_invalid_data(client, note):
    path, data = note
    for invalid in [{"blob": "!!"}, {"filename": "../note"}, {"wrapped_key": "AA"}]:
        post(client, "/notes", data | invalid, 400)
    for invalid in [{"expires_in": 0}, {"expires_in": 2**63}, {"max_views": -1},
                    {"max_views": 1.2}, {"require_auth": "false"}, {"recipient": "bob"},
                    {"eph_pub": "invalid"}, {"recipient": None}]:
        post(client, path + "/share", {"expires_in": 60} | invalid, 400)


def test_public_link(client, note):
    url, _ = share(client, note, max_views=2)
    token = url.split("/")[-1]
    assert len(decode(token)) == 32
    assert client.app.state.db.find_share(native.token_hash(token))
    assert client.head(url).status_code == 405
    for _ in range(2):
        result = client.get(url)
        assert result.status_code == 200
        assert result.json() == {"owner": "alice", "filename": note[1]["filename"],
                                 "blob": note[1]["blob"]}
        assert result.headers["cache-control"] == "no-store"
    assert client.get(url).status_code == 410


def test_require_auth(client, note):
    url, _ = share(client, note, max_views=1, require_auth=True)
    assert client.get(url).status_code == 401
    assert client.get(url, headers={"Authorization": "Bearer invalid"}).status_code == 401
    result = client.get(url, headers=headers(client, "bob"))
    assert result.status_code == 200
    assert result.json() == {"owner": "alice", "filename": note[1]["filename"],
                             "blob": note[1]["blob"]}
    assert client.get(url, headers=headers(client)).status_code == 410


def e2e(client, note):
    key = urandom(32)
    context = "alice->bob|note:" + note[0].split("/")[-1]
    eph, wrapped = native.seal(key, client.bob_public, context)
    url, revoke = share(client, note, recipient="bob", require_auth=False,
                        eph_pub=encode(eph), e2e_wrapped=encode(wrapped))
    return url, revoke, client.bob_private, key


def test_e2e(client, note):
    url, _, private, key = e2e(client, note)
    assert client.get(url).status_code == 401
    assert client.get(url, headers=headers(client)).status_code == 403
    data = client.get(url, headers=headers(client, "bob")).json()
    assert "wrapped_key" not in data and data["blob"] == note[1]["blob"]
    context = f"{data['owner']}->bob|note:{data['note_id']}"
    assert native.open_key(decode(data["eph_pub"]), decode(data["e2e_wrapped"]),
                           private, context) == key


def test_share_list_permissions(client, note):
    path = note[0] + "/shares"
    e2e(client, note)
    assert client.get(path).status_code == 401
    assert client.get(path, headers=headers(client, "bob")).status_code == 404


def test_share_list_and_revoke(client, note):
    path = note[0] + "/shares"
    owner = headers(client)
    url, public = share(client, note, max_views=2)
    _, private, *_ = e2e(client, note)
    assert client.get(url).status_code == 200
    rows = client.get(path, headers=owner).json()["shares"]
    assert len(rows) == 2
    for row in rows:
        assert set(row) == {"id", "expires_at", "max_views", "views", "require_auth", "recipient", "e2e"}
    by_path = {f"/shares/{row['id']}": row for row in rows}
    assert by_path[public]["views"] == 1 and by_path[public]["max_views"] == 2
    assert not by_path[public]["e2e"]
    assert by_path[private]["recipient"] == "bob"
    assert by_path[private]["require_auth"] and by_path[private]["e2e"]
    assert client.delete(public, headers=owner).status_code == 204
    assert client.get(path, headers=owner).json()["shares"] == [by_path[private]]
    assert client.delete(private, headers=owner).status_code == 204
    assert client.get(path, headers=owner).json() == {"shares": []}


def test_share_list_expiry(client, note, monkeypatch):
    share(client, note)
    future = native.now_seconds() + 61
    monkeypatch.setattr(native, "now_seconds", lambda: future)
    assert client.get(note[0] + "/shares", headers=headers(client)).json() == {"shares": []}


def test_revoke(client, note):
    for url, revoke in [share(client, note), e2e(client, note)[:2]]:
        assert client.delete(revoke, headers=headers(client, "bob")).status_code == 404
        assert client.delete(revoke, headers=headers(client)).status_code == 204
        assert client.get(url).status_code == 410
    assert client.get(note[0], headers=headers(client)).status_code == 200


def test_delete(client, note):
    urls = [share(client, note)[0], e2e(client, note)[0]]
    assert client.delete(note[0], headers=headers(client)).status_code == 204
    for url in urls:
        assert client.get(url).status_code == 410


def test_expired(client, note, monkeypatch):
    now = native.now_seconds()
    monkeypatch.setattr(native, "now_seconds", lambda: now)
    url, _ = share(client, note, expires_in=1)
    now += 1
    assert client.get(url).status_code == 410


def test_last_view(client, note):
    url, _ = share(client, note, max_views=1)
    start = threading.Barrier(2, timeout=5)

    def read():
        start.wait()
        return client.get(url).status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        requests = [pool.submit(read) for _ in range(2)]
        assert sorted(r.result(timeout=10) for r in requests) == [200, 410]


def test_cleanup():
    with TestClient(create_app(":memory:", cleanup_interval=0.05)) as api:
        db = api.app.state.db
        item = native.Note()
        item.owner = "alice"
        note_id = db.add_note(item)
        for ttl, limit in [(-1, 0), (60, 1), (60, 0)]:
            link = native.Share()
            link.note_id = note_id
            link.token_hash = urandom(32)
            link.expires_at = native.now_seconds() + ttl
            link.max_views = limit
            link_id = db.add_share(link)
            if limit:
                assert db.add_view(link_id)
        deadline = time.monotonic() + 3
        while len(db.list_shares(note_id)) > 1 and time.monotonic() < deadline:
            time.sleep(0.01)
        assert [s.id for s in db.list_shares(note_id)] == [link_id]
        assert db.get_note(note_id)


def test_swagger(client):
    assert client.get("/docs").status_code == 200
    schema = client.get("/openapi.json").json()
    paths = schema["paths"]
    assert {"get", "post"} <= paths["/notes"].keys()
    assert {"get", "delete"} <= paths["/notes/{note_id}"].keys()
    assert "post" in paths["/notes/{note_id}/share"]
    assert "get" in paths["/notes/{note_id}/shares"]
    assert "get" in paths["/s/{token}"]
    assert "delete" in paths["/shares/{share_id}"]
    if "server.ban_python.auth_api" in sys.modules:
        assert "post" in paths["/register"]
        assert "post" in paths["/login"]
        assert "get" in paths["/users/{username}/pubkey"]


def test_include_auth_router(monkeypatch):
    # Router giả chỉ kiểm tra việc ghép route, không xử lý thông tin đăng nhập.
    auth = ModuleType("server.ban_python.auth_api")
    auth.router = APIRouter()

    @auth.router.get("/auth-check")
    def check():
        return {"ok": True}

    monkeypatch.setitem(sys.modules, auth.__name__, auth)
    with TestClient(create_app(":memory:")) as api:
        assert api.get("/auth-check").json() == {"ok": True}
