from base64 import b64decode, urlsafe_b64encode
from typing import Annotated

from fastapi import Path
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

MAX_ID = 2**63 - 1
ResourceId = Annotated[int, Path(gt=0, le=MAX_ID)]


def encode(data: bytes) -> str:
    return urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def decode(text: str) -> bytes:
    data = b64decode(text + "=" * (-len(text) % 4), altchars=b"-_", validate=True)
    if encode(data) != text:
        raise ValueError("Base64URL không hợp lệ")
    return data


class Upload(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    filename: str
    blob: str
    wrapped_key: str

    @field_validator("filename")
    @classmethod
    def check_name(cls, name):
        if name in ("", ".", "..") or not name.isprintable() or "/" in name or "\\" in name:
            raise ValueError("Tên tệp không hợp lệ")
        return name


class ShareOptions(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid")
    expires_in: int = Field(gt=0, le=MAX_ID)
    max_views: int = Field(default=0, ge=0, le=2**31 - 1)
    require_auth: bool = False
    recipient: str | None = None
    eph_pub: str | None = None
    e2e_wrapped: str | None = None

    @model_validator(mode="after")
    def check_e2e(self):
        # Không biến gói E2E thiếu trường thành một link công khai.
        fields = {"recipient", "eph_pub", "e2e_wrapped"}
        if self.model_fields_set & fields:
            if not (self.recipient and self.eph_pub and self.e2e_wrapped):
                raise ValueError("Thiếu thông tin E2E")
            if len(decode(self.eph_pub)) != 32 or len(decode(self.e2e_wrapped)) != 60:
                raise ValueError("Sai kích thước gói E2E")
        return self
