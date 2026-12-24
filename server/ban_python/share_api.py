from fastapi import APIRouter, Depends, HTTPException, Request

from . import _native as native
from .notes_api import bearer, owned_note, require_user
from .schemas import MAX_ID, ResourceId, ShareOptions, decode, encode

router = APIRouter(tags=["Chia sẻ"])


def make_share(db, note_id, body):
    now = native.now_seconds()
    if body.expires_in > MAX_ID - now:
        raise HTTPException(400, "Thời hạn quá lớn")

    share = native.Share()
    share.note_id = note_id
    share.expires_at = now + body.expires_in
    share.max_views = body.max_views
    share.require_auth = body.require_auth
    if body.recipient:
        if not native.valid_username(body.recipient):
            raise HTTPException(400, "Tên người nhận không hợp lệ")
        if not db.has_user(body.recipient):
            raise HTTPException(404, "Không tìm thấy người nhận")
        share.require_auth = True
        share.recipient = body.recipient
        share.eph_pub = decode(body.eph_pub)
        share.e2e_wrapped = decode(body.e2e_wrapped)
    return share


@router.post("/notes/{note_id}/share", status_code=201)
def create_share(note_id: ResourceId, body: ShareOptions, request: Request,
                 owner: str = Depends(require_user)):
    db = request.app.state.db
    owned_note(db, note_id, owner)
    share = make_share(db, note_id, body)
    # Phần #K_note do client ghép. SQLite chỉ lưu băm của token.
    token = native.new_token()
    share.token_hash = native.token_hash(token)
    return {"id": db.add_share(share), "token": token, "expires_at": share.expires_at}


def share_summary(share):
    # Chỉ trả dữ liệu quản lý, không gửi token hash hay vật liệu khóa.
    return {
        "id": share.id,
        "expires_at": share.expires_at,
        "max_views": share.max_views,
        "views": share.views,
        "require_auth": share.require_auth,
        "recipient": share.recipient,
        "e2e": bool(share.recipient),
    }


def is_active(share, now):
    return share.expires_at > now and (not share.max_views or share.views < share.max_views)


@router.get("/notes/{note_id}/shares")
def list_shares(note_id: ResourceId, request: Request, owner: str = Depends(require_user)):
    db = request.app.state.db
    owned_note(db, note_id, owner)
    now = native.now_seconds()
    return {"shares": [share_summary(s) for s in db.list_shares(note_id) if is_active(s, now)]}


def active_share(db, token):
    share = db.find_share(native.token_hash(token))
    if not share:
        raise HTTPException(410, "Liên kết không còn hiệu lực")
    if not is_active(share, native.now_seconds()):
        db.delete_share(share.id)
        raise HTTPException(410, "Liên kết hết hạn hoặc hết lượt")
    return share


def count_view(db, share):
    # UPDATE có điều kiện trong Db::add_view quyết định ai nhận được lượt cuối.
    if share.expires_at <= native.now_seconds() or not db.add_view(share.id):
        db.delete_share(share.id)
        raise HTTPException(410, "Liên kết không còn hiệu lực")
    if share.max_views and share.views + 1 == share.max_views:
        db.delete_share(share.id)


@router.get("/s/{token}")
def open_share(token: str, request: Request, credentials=Depends(bearer)):
    db = request.app.state.db
    share = active_share(db, token)
    if share.require_auth or share.recipient:
        user = require_user(request, credentials)
        if share.recipient and user != share.recipient:
            raise HTTPException(403, "Bạn không phải người nhận")

    note = db.get_note(share.note_id)
    if not note:
        raise HTTPException(410, "Ghi chú đã bị xóa")
    count_view(db, share)
    # Client dùng owner|filename làm AAD cho mọi loại liên kết.
    data = {"owner": note.owner, "filename": note.filename, "blob": encode(note.blob)}
    if share.recipient:
        data.update(note_id=note.id, eph_pub=encode(share.eph_pub),
                    e2e_wrapped=encode(share.e2e_wrapped))
    return data


@router.delete("/shares/{share_id}", status_code=204)
def revoke(share_id: ResourceId, request: Request, owner: str = Depends(require_user)):
    db = request.app.state.db
    # Db tra cứu chia sẻ theo note_id. Chỉ duyệt các ghi chú của người gọi.
    for note in db.list_notes(owner):
        for share in db.list_shares(note.id):
            if share.id == share_id and db.delete_share(share_id):
                return
    raise HTTPException(404, "Không tìm thấy chia sẻ")
