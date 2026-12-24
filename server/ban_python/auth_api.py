from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from . import _native as native
from .notes_api import require_user
from .schemas import decode, encode

router = APIRouter(tags=["Xác thực"])

INVALID_CREDENTIALS_MSG = "Sai tên đăng nhập hoặc mật khẩu"


class RegisterRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    username: str
    auth_key: str
    pubkey: str


class LoginRequest(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    username: str
    auth_key: str


@router.post("/register", status_code=201)
def register(body: RegisterRequest, request: Request):
    if not native.valid_username(body.username):
        raise HTTPException(400, "Tên đăng nhập không hợp lệ")

    try:
        auth_key_bytes = decode(body.auth_key)
        pubkey_bytes = decode(body.pubkey)
    except ValueError:
        raise HTTPException(400, "Base64URL không hợp lệ") from None

    if not auth_key_bytes or len(pubkey_bytes) != 32:
        raise HTTPException(400, "Sai kích thước khóa xác thực hoặc khóa công khai")

    rec = native.hash_password(request.app.state.config, body.auth_key)
    user = native.User()
    user.username = body.username
    user.salt = rec.salt
    user.pw_hash = rec.hash
    user.pubkey = pubkey_bytes

    if not request.app.state.db.add_user(user):
        raise HTTPException(409, "Tên đăng nhập đã tồn tại")

    return {"username": body.username}


@router.post("/login")
def login(body: LoginRequest, request: Request):
    if not body.username or not body.auth_key:
        raise HTTPException(401, INVALID_CREDENTIALS_MSG)

    user = request.app.state.db.find_user(body.username)
    if user is None:
        raise HTTPException(401, INVALID_CREDENTIALS_MSG)

    rec = native.PasswordRecord(user.salt, user.pw_hash)
    if not native.verify_password(request.app.state.config, body.auth_key, rec):
        raise HTTPException(401, INVALID_CREDENTIALS_MSG)

    token = native.jwt_issue(request.app.state.config, user.username, native.now_seconds())
    return {"token": token}


@router.get("/users/{username}/pubkey")
def get_pubkey(username: str, request: Request, _current_user: str = Depends(require_user)):
    user = request.app.state.db.find_user(username)
    if user is None:
        raise HTTPException(404, "Không tìm thấy người dùng")
    return {"pubkey": encode(user.pubkey)}
