# SecureNotes Web

Giao diện React và Vite dùng Python FastAPI qua proxy `/api`. Trình duyệt mã hóa tệp, quản lý khóa X25519 và tạo liên kết chia sẻ. Chỉ đăng nhập bằng tên người dùng và mật khẩu.

## Chạy cùng server

1. Làm theo [hướng dẫn FastAPI](../server/ban_python/README.md) để cài thư viện và biên dịch module C++ qua pybind11. Từ thư mục gốc, chạy `python -m server.ban_python.main --host 127.0.0.1 --port 8080 --db notes.db`.
2. Mở terminal thứ hai tại thư mục gốc với Node.js 22 hoặc 24.

```powershell
cd web_ui
npm.cmd ci
npm.cmd run dev
```

3. Mở địa chỉ Vite in ra. Kiểm tra nhãn **FastAPI · Online** trước khi đăng ký. Để đổi server, đặt `NOTES_SERVER` trong `.env.local` theo mẫu `.env.example` rồi khởi động lại Vite. Chỉ dùng URL máy chủ tin cậy, không kèm thông tin đăng nhập.

FastAPI là lựa chọn mặc định. Nếu thiếu API đăng ký hoặc đăng nhập, web báo **Chưa sẵn sàng**. Kiểm tra `/api/openapi.json` và các route trong [hướng dẫn kiểm thử](TESTING.md). Chia sẻ E2E cần thêm route tra khóa công khai.

## Thử giao diện khi chưa có server

Bấm **Dùng Sandbox** để mô phỏng API bằng dữ liệu cục bộ. Trình duyệt ghi nhớ lựa chọn này. Bấm **Dùng FastAPI** để quay lại server. Không dùng Sandbox để quay video nghiệm thu hoặc lấy kết quả kiểm thử server.

Đăng nhập Google đã được bỏ. Dữ liệu cũ không tự chuyển sang tài khoản mật khẩu. Nếu từng dùng bản demo Google, hãy sử dụng bản cũ trong môi trường cục bộ để xuất dữ liệu trước khi chuyển. Không dùng dữ liệu nhạy cảm cho bản demo.

## Kiểm tra bản nộp

Trong thư mục này, chạy `npm.cmd run build` để kiểm tra bản dựng và `node benchmark-share.mjs` để đo chi phí tạo gói chia sẻ E2E. Xem [TESTING.md](TESTING.md) để kiểm tra thao tác tạo, mở và thu hồi từng liên kết.
