from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from . import _native as native
from .schemas import ResourceId, Upload, decode, encode

router = APIRouter(prefix="/notes", tags=["Ghi chú"])
bearer = HTTPBearer(auto_error=False)


def require_user(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(bearer)):
    if credentials:
        config = request.app.state.config
        user = native.jwt_verify(config, credentials.credentials, native.now_seconds())
        if user:
            return user
    raise HTTPException(401, "Cần đăng nhập", headers={"WWW-Authenticate": "Bearer"})


def owned_note(db, note_id, owner):
    note = db.get_note(note_id)
    if not note or note.owner != owner:
        raise HTTPException(404, "Không tìm thấy ghi chú")
    return note


@router.post("", status_code=201)
def upload(body: Upload, request: Request, owner: str = Depends(require_user)):
    note = native.Note()
    note.owner = owner
    note.filename = body.filename
    try:
        blob = decode(body.blob)
        wrapped_key = decode(body.wrapped_key)
    except ValueError:
        raise HTTPException(400, "Base64URL không hợp lệ") from None
    # AES-GCM có nonce 12 byte và tag 16 byte. Khóa ghi chú dài 32 byte.
    if len(blob) < 28 or len(wrapped_key) != 60:
        raise HTTPException(400, "Sai kích thước bản mã hoặc khóa")
    note.blob = blob
    note.wrapped_key = wrapped_key
    note.created_at = native.now_seconds()
    return {"id": request.app.state.db.add_note(note)}


@router.get("")
def list_notes(request: Request, owner: str = Depends(require_user)):
    notes = request.app.state.db.list_notes(owner)
    return [{"id": n.id, "filename": n.filename, "created_at": n.created_at} for n in notes]


@router.get("/{note_id}")
def download(note_id: ResourceId, request: Request, owner: str = Depends(require_user)):
    note = owned_note(request.app.state.db, note_id, owner)
    return {"id": note.id, "filename": note.filename,
            "blob": encode(note.blob), "wrapped_key": encode(note.wrapped_key)}


@router.delete("/{note_id}", status_code=204)
def delete_note(note_id: ResourceId, request: Request, owner: str = Depends(require_user)):
    if not request.app.state.db.delete_note(note_id, owner):
        raise HTTPException(404, "Không tìm thấy ghi chú")
