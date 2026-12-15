"""Biên dịch riêng module pybind11 từ thư mục gốc của repo."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import sysconfig
import tempfile

import pybind11


def build(team_ref):
    folder = Path(__file__).resolve().parent.relative_to(Path.cwd())
    output = folder / ("_native" + sysconfig.get_config_var("EXT_SUFFIX"))
    include = Path(sysconfig.get_path("include"))
    if not (include / "Python.h").exists():
        include = Path("build/khiem-python/tools/include")
    if not (include / "Python.h").exists():
        raise SystemExit("Thiếu Python.h. Cài bộ phát triển đúng phiên bản Python.")

    compiler = os.getenv("CXX", "g++")
    flags = ["-std=c++17", "-O2", "-shared", "-fvisibility=hidden",
             "-Iserver", "-Icommon", "-Ithird_party", f"-I{include}", f"-I{pybind11.get_include()}"]
    libs = ["-lcrypto", "-lsqlite3"]
    if os.name == "nt":
        flags.append("-Wa,-mbig-obj")
        version = f"{sys.version_info.major}{sys.version_info.minor}"
        libs += [str(Path(sys.base_prefix) / f"python{version}.dll"), "-lws2_32", "-lcrypt32"]
    else:
        flags += ["-fPIC", "-pthread"]

    Path("build").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(dir="build") as temp:
        sources = [folder / "bindings.cpp", Path("common/crypto.cpp")]
        for name in ("auth.cpp", "db.cpp"):
            source = Path("server") / name
            if team_ref:
                # Đọc bản do nhóm cung cấp, không chuyển nhánh hay ghi đè mã nguồn.
                data = subprocess.check_output(["git", "show", f"{team_ref}:server/{name}"])
                source = Path(temp).resolve().relative_to(Path.cwd()) / name
                source.write_bytes(data)
            if len(source.read_text(encoding="utf-8").splitlines()) <= 1:
                raise SystemExit(f"{name} còn trống. Chọn --team-ref chứa mã của nhóm.")
            sources.append(source)
        subprocess.run([compiler, *flags, *sources, *libs, "-o", output], check=True)
    print(output)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--team-ref", help="Commit chứa auth.cpp và db.cpp của nhóm")
    build(parser.parse_args().team_ref)
