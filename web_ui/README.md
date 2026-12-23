# SecureNotes · Cyber Vault Web UI (Ngoài lề)

Giao diện Web hiện đại (**React + Vite + Framer Motion**) nằm tách biệt hoàn toàn trong thư mục `web_ui/`, không can thiệp hay xen kẽ vào mã nguồn C++ và `CMakeLists.txt` của đồ án chính.

## Điểm nổi bật
- **Mã hóa Zero-Knowledge ngay trên trình duyệt (`WebCrypto` + `@noble/curves`)**: khớp từng byte với `common/crypto.cpp` và CLI `notes_client`:
  - `PBKDF2-HMAC-SHA256` (600.000 vòng, salt `SHA-256("lab02|" + username)`) → `HKDF-SHA256` tách `auth_key` và `master_key`.
  - `AES-256-GCM` (`nonce 12B | ciphertext | tag 16B`) với AAD chống hoán đổi tên tệp / người dùng.
  - Chia sẻ đầu cuối **X25519 Diffie-Hellman** với khóa phiên tạm thời tự xóa trắng sau khi bọc.
  - Xuất / nhập tệp `<user>.key` nhị phân tương thích hai chiều với `~/.securenotes/<user>.key` của CLI.
- **Đăng nhập Google (Gmail) qua Firebase Authentication + Zero-Knowledge**:
  - Tích hợp chính thức **Firebase Auth (`firebase/auth` · `GoogleAuthProvider` + `signInWithPopup`)**: chỉ cần dán nguyên khối `const firebaseConfig = { ... }` từ Firebase Console ngay trong nút **Gắn Firebase Config** trên hộp thoại đăng nhập (hoặc điền vào `.env.local` theo mẫu `.env.example`) là bật ngay popup Google thật (`localhost` được Firebase cấp phép mặc định).
  - Tích hợp sẵn **Chế độ Demo Gmail cục bộ** khi chưa gắn khóa Firebase để chấm bài / demo offline vẫn chạy trọn vẹn.
  - Tự động ánh xạ `tenban@gmail.com` sang định danh chuẩn `@gm_...` (`[a-z0-9_]{3,32}`) tương thích 100% với `notes_server` C++ mà không cần sửa CSDL hay code C++, kèm tùy chọn khóa 2 lớp bằng Mật khẩu két riêng.
- **2 chế độ hoạt động linh hoạt**:
  1. **Server C++ (`notes_server`)**: tự động kết nối qua Vite Proxy (`/api` → `http://127.0.0.1:8080`) mà không cần sửa code C++ thêm CORS.
  2. **Sandbox Trình Duyệt**: tự bật khi `notes_server` chưa chạy để có thể trình diễn ngay toàn bộ luồng mã hóa, mã QR, link tự hủy 1 lượt xem và E2E X25519.

## Cách chạy

```bash
cd web_ui
npm install
npm run dev
```

Mở trình duyệt tại `http://localhost:5173`. Nếu `notes_server` chạy ở cổng khác `8080`:

```bash
NOTES_SERVER=http://127.0.0.1:18080 npm run dev
```
