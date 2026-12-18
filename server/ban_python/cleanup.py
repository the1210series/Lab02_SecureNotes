import asyncio
import logging

from . import _native as native


async def cleanup_loop(db, interval=30):
    while True:
        await asyncio.sleep(interval)
        try:
            db.delete_expired(native.now_seconds())
        except RuntimeError:
            logging.exception("Không dọn được chia sẻ hết hạn")
