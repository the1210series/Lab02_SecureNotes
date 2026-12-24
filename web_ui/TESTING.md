# Tự kiểm thử SecureNotes Web

## Chạy trên máy cá nhân

Dùng Node.js 22 hoặc 24 và Chrome hoặc Edge. Mở PowerShell tại thư mục gốc của repo.

```powershell
cd web_ui
npm.cmd ci
npm.cmd run dev
```

Mở địa chỉ **Local** mà Vite in ra, thường là http://localhost:5173. Giữ terminal mở trong lúc test. Nhấn Ctrl+C để dừng. Lần sau chỉ cần chạy lại lệnh cuối trong `web_ui` nếu các gói phụ thuộc chưa đổi.

Bấm **Dùng Sandbox** trên màn hình đăng nhập. Dùng tài khoản thử và dữ liệu giả. Không cần chạy backend. Sandbox lưu dữ liệu trong trình duyệt và dùng giá trị cố định cho JWT và pepper để mô phỏng đăng nhập. Chế độ này chỉ dùng để thử giao diện và luồng xử lý.

**Giữ nguyên hồ sơ trình duyệt, địa chỉ và cổng** trong suốt bài test Sandbox. Tab ẩn danh, máy khác hoặc đổi từ localhost sang 127.0.0.1 sẽ dùng kho dữ liệu khác.

## Kiểm tra ghi chú và tệp

1. Chọn **Đăng ký**, tạo tài khoản `demo_a` với mật khẩu thử riêng. Nếu tên đã có, chọn tên khác. Sau khi vào két, kiểm tra góc trên vẫn ghi **Sandbox**.
2. Chọn **Soạn ghi chú mật**, đặt tên `test.txt`, nhập `Xin chào nhóm 123` và lưu. Mở lại để kiểm tra đúng nội dung và dấu tiếng Việt.
3. Chọn **Tải tệp lên**, chọn một ảnh nhỏ. Tải xuống và mở lại. Có thể dùng `Get-FileHash` trong PowerShell với từng tệp để so sánh. Hai giá trị SHA-256 phải trùng nhau.
4. Đăng xuất, thử mật khẩu sai rồi đăng nhập lại bằng mật khẩu đúng. Lần đầu phải bị từ chối, lần sau phải thấy và mở được ghi chú cũ.

## Kiểm tra chia sẻ

Trong két, chọn chia sẻ trên `test.txt`. Chọn **Link có khóa #Fragment**, đặt giới hạn, bấm **Tạo đường dẫn bảo mật** rồi sao chép **Link Web**. Dán toàn bộ link vào **Mở link chia sẻ**. Tạo link mới cho từng dòng dưới đây.

| Tình huống | Thao tác | Kết quả cần thấy |
|---|---|---|
| Một lượt | Chọn **1 lượt (Tự hủy)**, thời hạn 15 phút. Mở cùng link hai lần | Lần đầu đọc được nội dung, lần sau bị từ chối |
| Hết hạn | Chọn **1 phút** và **Không giới hạn**. Chờ 65 giây rồi mới mở | Không đọc được nội dung |
| Thu hồi | Chọn **Không giới hạn**, sao chép link, thu hồi rồi mở lại | Không đọc được nội dung |
| Link sai | Đổi một ký tự trong token ngay sau `/open/` rồi mở | Báo lỗi, không hiện ghi chú |

### Chia sẻ riêng cho một người

1. Đăng xuất, đăng ký `demo_b` trong cùng hồ sơ trình duyệt. Đăng nhập lại bằng `demo_a`.
2. Chia sẻ `test.txt` bằng **Chia sẻ E2E (X25519)**, nhập `demo_b` làm người nhận. Chọn thời hạn 15 phút và không giới hạn lượt. Sao chép link web.
3. Đăng nhập bằng `demo_b`, dán link vào **Mở link chia sẻ**. Kiểm tra nội dung khớp ghi chú gốc.
4. Dùng tài khoản thứ ba để mở cùng link. Tài khoản này phải bị từ chối. Sau cùng, đăng nhập lại bằng `demo_a`, xóa ghi chú thử và bấm **Làm mới**. Ghi chú phải biến mất.

## Kiểm tra với FastAPI

Khi backend của nhóm đang chạy, kiểm tra nhãn **FastAPI · Online**. Nếu đang ở Sandbox, bấm **Dùng FastAPI** trên màn hình đăng nhập. Mặc định Vite chuyển tiếp `/api` đến `http://127.0.0.1:8080`. Nếu dùng cổng khác, đặt `NOTES_SERVER` trong `.env.local` rồi khởi động lại Vite.

- Nếu hiện **Chưa sẵn sàng**, mở `/api/openapi.json` trên cùng địa chỉ Vite. Kiểm tra backend có `POST /register`, `POST /login` và `GET /notes`. Nếu thiếu, báo nhóm backend. Chỉ dùng FastAPI cho video và kết quả kiểm thử báo cáo.
- Tạo tài khoản thử riêng trên server và lặp lại các bước trên. Trong F12 → Network, kiểm tra yêu cầu đến `/api/notes` khi làm mới két. Chỉ ghi nhận kết quả FastAPI khi web thực sự gọi backend.
- Khi báo lỗi, ghi chế độ, trình duyệt, bước tái hiện, kết quả mong đợi, kết quả thực tế và mã HTTP nếu có. Che email, token, mã QR và link chia sẻ.

### Quyền quản lý liên kết

Với FastAPI, tạo hai link cho cùng ghi chú, đóng rồi mở lại hộp thoại chia sẻ. Kiểm tra danh sách hiện hai link. Thu hồi từng link rồi mở lại hộp thoại, số lượng phải giảm từ 2 xuống 1 rồi 0.

Sau khi [cài module native](../server/ban_python/README.md), chạy `python -m pytest -q tests/test_access.py` từ thư mục gốc để kiểm tra quyền của chủ sở hữu, tài khoản khác và khách. Các ca này dùng SQLite tạm và JWT cấp trực tiếp từ module C++.

## Trước khi đưa code lên Git

Trong `web_ui`, chạy `npm.cmd run build` để kiểm tra bản build và `git status --short --untracked-files=all -- .` để xem danh sách thay đổi.

- Chỉ chia sẻ `.env.example`. Giữ `.env.local`, `dist/`, `node_modules/` và tệp khóa xuất từ két ở máy cá nhân. Khi gửi ZIP, tự loại các mục này vì Git chỉ áp dụng quy tắc bỏ qua khi thao tác với Git.
- Biến `VITE_*` có thể được đọc trong trình duyệt. Không đưa khóa riêng, khóa tài khoản dịch vụ hoặc bí mật ký JWT của server vào frontend.
- Link có khóa và mã QR tương ứng có thể cấp quyền đọc nội dung. Không dán chúng vào issue hoặc commit.
