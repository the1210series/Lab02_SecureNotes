# SecureNotes API

FastAPI phục vụ các thao tác với ghi chú và liên kết chia sẻ. Module `_native` kết nối Python với SQLite, JWT và các hàm mật mã C++ qua pybind11.

## Cài đặt

Chạy từ thư mục chứa `CMakeLists.txt`. Cần Python 3.10 trở lên kèm header phát triển, g++ hỗ trợ C++17, OpenSSL 3 và SQLite3.

Trên Ubuntu, cài các gói `g++`, `libssl-dev`, `libsqlite3-dev`, `python3-dev` và `python3-venv`, rồi chạy

```bash
python3 -m venv build/venv
source build/venv/bin/activate
python -m pip install -r server/ban_python/requirements.txt
python -m server.ban_python.build_native
```

Trên Windows với MSYS2 UCRT64 và Python x64, chạy trong PowerShell

```powershell
$env:SECURENOTES_DLL_DIR = 'C:\msys64\ucrt64\bin'
$env:CXX = 'C:/msys64/ucrt64/bin/g++.exe'
python -m venv build/venv
.\build\venv\Scripts\Activate.ps1
python -m pip install -r server/ban_python/requirements.txt
python -m server.ban_python.build_native
```

Biên dịch lại sau khi đổi phiên bản Python hoặc cập nhật mã C++. Tệp `.pyd` hoặc `.so` được tạo ngay trong thư mục này.

## Chạy server

```bash
python -m server.ban_python.main --host 127.0.0.1 --port 8080 --db notes.db
```

Mở [Swagger UI](http://127.0.0.1:8080/docs) để thử API. Nhập JWT vào **Authorize** khi cần đăng nhập. Dùng Ctrl+C để dừng server.

Khi thử qua LAN, đặt `--host` thành IP của máy chủ và truyền cùng địa chỉ cho client bằng `--server http://<IP>:8080`. Mặc định server lắng nghe trên `0.0.0.0:8080`.

Đặt `PEPPER` và `JWT_SECRET` trong môi trường để giữ cấu hình xác thực qua các lần khởi động. Nếu thiếu, module C++ tạo giá trị tạm thời.

Ứng dụng nạp `router` từ `server/ban_python/auth_api.py` nếu có. Khi thiếu tệp này, server ghi cảnh báo và các đường dẫn đăng ký, đăng nhập, tra khóa công khai chưa hoạt động.

## Kiểm thử

```bash
python -m pytest -q tests/test_access.py
```

Với cấu trúc nộp bài, chạy từ `project_02_source` và đổi đường dẫn test thành `../project_02_test/test_access.py`. Các ca kiểm thử dùng SQLite tạm và JWT thử nghiệm.

Khi mở liên kết, client cần cả `owner` lẫn `filename` để dựng lại dữ liệu xác thực AES-GCM theo dạng `owner|filename`. Giá trị `owner` luôn lấy từ ghi chú gốc, kể cả khi một tài khoản khác mở liên kết.
