"""SecureNotes API."""
import os

if os.name == "nt":
    dll_path = os.getenv("SECURENOTES_DLL_DIR") or os.getenv("KHIEM_DLL_DIR")
    if dll_path:
        _dll_dir = os.add_dll_directory(dll_path)
