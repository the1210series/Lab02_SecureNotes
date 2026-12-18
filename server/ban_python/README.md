# Chạy API Python của Khiêm

Chạy lệnh từ thư mục gốc Lab02_SecureNotes. Phiên bản Python cung cấp bảy thao tác HTTP cho ghi chú và chia sẻ. Chỉ chạy một server trên mỗi cổng.

Nếu vừa clone repo, hãy thực hiện phần **Biên dịch lại** trước khi chạy server hoặc pytest. Git không chứa module nhị phân. Nếu chưa có commit `03783e1` trong máy, dùng `git fetch origin main` để tải lịch sử nhánh chính.

## Chạy trên máy Windows hiện tại

Module pybind11 đã được biên dịch cho Python 3.14 x64. Trong PowerShell, chạy

```powershell
$env:KHIEM_DLL_DIR = 'C:\msys64\ucrt64\bin'
$env:PYTHONPATH = (Resolve-Path 'build/khiem-python/packages').Path
python -B -X utf8 -m server.ban_python.main --host 127.0.0.1 --port 8080 --db build/khiem-python/notes.db
```

Mở [Swagger UI](http://127.0.0.1:8080/docs) để xem API. Dùng Ctrl+C để dừng. Nếu cần phục vụ máy khác cùng mạng, đặt `--host` thành địa chỉ LAN của máy chủ. Địa chỉ mặc định `0.0.0.0` lắng nghe trên mọi giao diện mạng.

Để chạy riêng các ca kiểm thử, dùng hai biến môi trường trên và lệnh

```powershell
python -B -X utf8 -m pytest -p no:cacheprovider -q tests/test_access.py
```

Bộ kiểm thử tự tạo JWT và dữ liệu tạm. Khi chạy với dịch vụ xác thực của nhóm, cần dùng cùng cấu hình `JWT_SECRET`, `PEPPER` và cùng tệp SQLite. Bản này chỉ có API ghi chú và chia sẻ. Đăng ký, đăng nhập và tra khóa công khai thuộc module xác thực. Trên Swagger, nhập JWT hợp lệ vào **Authorize** để gọi các API riêng tư.

## Biên dịch lại

Tệp nhị phân pybind11 phụ thuộc phiên bản Python và hệ điều hành nên được bỏ qua trong Git. Cần Python có header phát triển, g++ hỗ trợ C++17, OpenSSL 3 và SQLite3 có header và thư viện liên kết.

Trên Windows với MSYS2 UCRT64, cần cài g++, OpenSSL và SQLite3 trong UCRT64 và có Python x64 kèm Python.h. Chạy trong PowerShell với môi trường Python của dự án

```powershell
$env:KHIEM_DLL_DIR = 'C:\msys64\ucrt64\bin'
$env:CXX = 'C:/msys64/ucrt64/bin/g++.exe'
python -m pip install --target build/khiem-python/packages -r server/ban_python/requirements.txt
$env:PYTHONPATH = (Resolve-Path 'build/khiem-python/packages').Path
python -B -X utf8 -m server.ban_python.build_native --team-ref 03783e1
```

Trên Ubuntu có sẵn các thư viện phát triển, chạy trong môi trường Python riêng từ 3.11 trở lên

```bash
python -m pip install -r server/ban_python/requirements.txt
python -m server.ban_python.build_native --team-ref 03783e1
python -B -m pytest -p no:cacheprovider -q tests/test_access.py
python -m server.ban_python.main --host 127.0.0.1 --port 8080
```

Tham số `--team-ref 03783e1` đọc nội dung `auth.cpp` và `db.cpp` từ commit của nhóm vào thư mục tạm khi biên dịch. Các tệp đang làm việc được giữ nguyên. Khi mã nguồn hai tệp đã đầy đủ trong thư mục hiện tại, bỏ tham số này để dùng trực tiếp bản hiện có. Không cần đổi CMakeLists.txt của nhóm.
