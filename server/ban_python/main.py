import argparse
import asyncio
from contextlib import asynccontextmanager, suppress
from importlib import import_module
import logging
import os

import uvicorn
from fastapi import FastAPI
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException

from . import _native as native
from . import notes_api, share_api
from .cleanup import cleanup_loop


def include_auth_router(app):
    module = f"{__package__}.auth_api"
    try:
        auth = import_module(module)
    except ModuleNotFoundError as exc:
        # Chỉ cho phép thiếu chính auth_api. Lỗi import bên trong router phải hiện ra.
        if exc.name != module:
            raise
        logging.warning("Thiếu auth_api.py, chưa có API đăng ký, đăng nhập và tra khóa công khai")
        return
    app.include_router(auth.router)


def create_app(db_path="notes.db", cleanup_interval=30):
    @asynccontextmanager
    async def lifespan(app):
        app.state.config = native.load_auth_config()
        app.state.db = native.Db(db_path)
        worker = asyncio.create_task(cleanup_loop(app.state.db, cleanup_interval))
        try:
            yield
        finally:
            worker.cancel()
            with suppress(asyncio.CancelledError):
                await worker
            del app.state.db
            del app.state.config

    app = FastAPI(title="SecureNotes · Ghi chú và chia sẻ", lifespan=lifespan)
    include_auth_router(app)
    app.include_router(notes_api.router)
    app.include_router(share_api.router)

    @app.middleware("http")
    async def no_cache(request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(HTTPException)
    async def http_error(request, exc):
        return JSONResponse({"error": exc.detail}, status_code=exc.status_code, headers=exc.headers)

    @app.exception_handler(RequestValidationError)
    async def invalid_input(request, exc):
        # Tránh trả lại dữ liệu nhạy cảm trong thông báo lỗi.
        return JSONResponse({"error": "Dữ liệu không hợp lệ"}, status_code=400)

    return app


def main():
    parser = argparse.ArgumentParser(description="SecureNotes API")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--db", default=os.getenv("NOTES_DB", "notes.db"))
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("Port phải từ 1 đến 65535")
    # Đường dẫn /s/{token} chứa token riêng tư.
    uvicorn.run(create_app(args.db), host=args.host, port=args.port, access_log=False)


if __name__ == "__main__":
    main()
