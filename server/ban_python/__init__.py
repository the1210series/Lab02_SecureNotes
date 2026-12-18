"""API ghi chú và chia sẻ của Khiêm."""
import os

if os.name == "nt" and os.getenv("KHIEM_DLL_DIR"):
    _dll_dir = os.add_dll_directory(os.environ["KHIEM_DLL_DIR"])
