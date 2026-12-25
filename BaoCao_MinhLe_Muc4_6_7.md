# Phần Báo Cáo — Thành viên: Minh Lê
*(Mục 4: Thách thức và giải pháp · Mục 6: Cải tiến tương lai · Phần cá nhân trong Mục 7: Tự đánh giá)*
> **Lưu ý:** Toàn bộ nội dung dưới đây tuân thủ đúng quy định của đề bài (không dán mã nguồn), bám sát kiến trúc thực tế của hệ thống đã triển khai và có thể đưa trực tiếp vào báo cáo PDF tổng hợp của nhóm.

---

## 4. Thách thức và giải pháp

Trong quá trình thiết kế và triển khai nền tảng chia sẻ ghi chú bảo mật theo mô hình *client–server* với giả định máy chủ không đáng tin cậy (*honest-but-curious server*), nhóm đã gặp phải một số thách thức chính về mặt mật mã, lưu trữ và tích hợp hệ thống. Dưới đây là các vấn đề tiêu biểu và giải pháp đã áp dụng:

### 4.1. Tách biệt khóa xác thực và khóa mã hóa, bảo vệ khóa bí mật phía Client
- **Thách thức:** Nếu sử dụng trực tiếp mật khẩu người dùng cho cả việc đăng nhập lẫn mã hóa dữ liệu, máy chủ sẽ có khả năng thu được thông tin dùng để giải mã ghi chú. Đồng thời, để hỗ trợ chia sẻ đầu-cuối (E2E) bằng X25519, phía client cần lưu trữ khóa bí mật của người dùng trên máy cục bộ, nhưng việc lưu khóa ở dạng bản rõ (*plaintext*) trên ổ đĩa sẽ vi phạm yêu cầu bảo vệ khóa mã hóa.
- **Giải pháp:** Client áp dụng cơ chế dẫn xuất khóa hai tầng: trước hết băm mật khẩu bằng `PBKDF2-SHA256` (600.000 vòng lặp, salt dẫn xuất từ tên người dùng) để tạo khóa gốc, sau đó dùng `HKDF-SHA256` tách thành hai khóa độc lập là `auth_key` (gửi lên máy chủ để xác thực) và `master_key` (chỉ giữ tại client, không bao giờ rời khỏi máy). Khóa bí mật X25519 của người dùng được mã hóa bằng `master_key` (dùng `AES-256-GCM`) trước khi ghi xuống tệp `keystore` cục bộ, và mọi khóa tạm trên bộ nhớ RAM đều được xóa trắng ngay sau khi sử dụng bằng `OPENSSL_cleanse`.

### 4.2. Lưu trữ mật khẩu an toàn và phòng chống tấn công vào JWT phía Server
- **Thách thức:** Trường hợp tệp cơ sở dữ liệu SQLite (`notes.db`) bị rò rỉ, kẻ tấn công có thể thực hiện tấn công từ điển, bảng cầu vồng (*rainbow table*) hoặc vét cạn để tìm lại `auth_key`. Đối với cơ chế phiên làm việc bằng JWT, các lỗ hổng phổ biến cần phòng tránh gồm: tấn công hạ cấp thuật toán (`alg=none`), giả mạo nội dung payload, sử dụng token đã hết hạn, và tấn công kênh kề dựa trên thời gian so sánh (*timing attack*).
- **Giải pháp:**
  - **Băm mật khẩu nhiều lớp:** Máy chủ không lưu trực tiếp `auth_key` mà tiếp tục băm bằng `PBKDF2-SHA256` (600.000 vòng) kèm `salt` ngẫu nhiên 16 byte riêng cho từng tài khoản, sau đó tính `HMAC-SHA256` với giá trị `PEPPER` đọc từ biến môi trường (tách biệt khỏi tệp CSDL). Nhờ vậy, kể cả khi lộ toàn bộ CSDL, kẻ tấn công vẫn không thể kiểm chứng mật khẩu nếu không có `PEPPER`.
  - **Xác thực JWT chặt chẽ:** Chữ ký HMAC-SHA256 luôn được kiểm tra bằng hàm so sánh hằng thời gian (`CRYPTO_memcmp`) *trước khi* phân tích cú pháp JSON của header và payload. Hệ thống kiểm tra nghiêm ngặt trường `alg` phải bằng `HS256`, `typ` phải bằng `JWT` và từ chối mọi token có thời điểm hiện tại vượt quá hoặc bằng `exp` (thời hạn mặc định 1 giờ).

### 4.3. Bảo vệ tính toàn vẹn bản mã và ngăn máy chủ biết khóa qua URL chia sẻ
- **Thách thức:** Nếu chỉ sử dụng các chế độ mã hóa khối cơ bản như ECB, CBC hoặc CTR thuần túy mà không có mã xác thực, máy chủ hoặc kẻ trung gian có thể âm thầm sửa đổi bản mã hoặc tráo đổi bản mã giữa các ghi chú/người dùng khác nhau. Bên cạnh đó, với tính năng chia sẻ qua liên kết tạm thời, nếu đặt khóa giải mã `K_note` trong đường dẫn hoặc tham số truy vấn (query string) của URL, khóa sẽ bị gửi kèm trong yêu cầu HTTP và lộ cho máy chủ.
- **Giải pháp:** Nhóm lựa chọn chế độ mã hóa có xác thực `AES-256-GCM` (AEAD) với khóa ngẫu nhiên 32 byte riêng cho từng ghi chú và gắn dữ liệu xác thực bổ sung (AAD) gồm chủ sở hữu cùng tên tệp (`owner|filename`), giúp phát hiện ngay mọi thay đổi dù chỉ 1 bit ở bản mã, nonce, thẻ xác thực hoặc ngữ cảnh tệp. Đối với URL chia sẻ, khóa `K_note` được đặt sau dấu `#` (fragment) — theo chuẩn HTTP, phần này không bao giờ được gửi lên máy chủ. Máy chủ chỉ sinh token ngẫu nhiên 32 byte và lưu giá trị băm `SHA-256(token)` trong CSDL để chống lộ liên kết nếu CSDL bị đánh cắp.

### 4.4. Xử lý truy cập đồng thời, chống vượt lượt xem và tự động dọn dữ liệu hết hạn trên SQLite
- **Thách thức:** Khi nhiều người dùng cùng truy cập một liên kết giới hạn số lượt xem (ví dụ `max_views = 1`) tại cùng thời điểm, nếu kiểm tra số lượt xem và cập nhật tăng lượt xem tách thành hai bước riêng biệt sẽ phát sinh lỗi tranh chấp (*TOCTOU race condition*), khiến liên kết bị mở vượt quá số lượt quy định. Ngoài ra, việc truy cập đồng thời giữa các yêu cầu API và luồng nền dọn rác có thể gây lỗi khóa tệp trên SQLite, đồng thời cần đảm bảo xóa ghi chú sẽ xóa sạch toàn bộ các liên kết chia sẻ phụ thuộc.
- **Giải pháp:** Toàn bộ lớp truy cập CSDL SQLite được bảo vệ bằng cơ chế khóa đồng bộ (`mutex`), bật chế độ `WAL` (*Write-Ahead Logging*) kèm thời gian chờ `busy_timeout`, và sử dụng truy vấn tham số hóa (*prepared statements*) để phòng chống SQL Injection. Ràng buộc khóa ngoại `ON DELETE CASCADE` được bật (`PRAGMA foreign_keys = ON`) giúp tự động xóa các bản ghi chia sẻ khi ghi chú gốc bị xóa. Đặc biệt, thao tác tăng lượt xem được thực hiện nguyên tử trong một câu lệnh cập nhật duy nhất có điều kiện kiểm tra ngay trên CSDL (`max_views = 0` hoặc `views < max_views`), loại bỏ hoàn toàn lỗi tranh chấp lượt xem.

### 4.5. Đồng bộ kiến trúc đa thành phần và đảm bảo đóng gói kiểm thử sạch
- **Thách thức:** Nhóm làm việc song song theo từng phân hệ (module mật mã C++, lớp CSDL và xác thực C++, client CLI C++, lớp API dịch vụ và kiểm thử). Nếu không thống nhất sớm cấu trúc bảng CSDL, định dạng dữ liệu trao đổi và quy ước kiểm thử, các phân hệ sẽ khó tích hợp hoặc phát sinh xung đột khi gộp nhánh. Ngoài ra, cấu trúc nộp bài yêu cầu tách thư mục kiểm thử ngang hàng với thư mục mã nguồn (`project_02_source/` và `project_02_test/`).
- **Giải pháp:** Nhóm thống nhất sớm lược đồ CSDL tinh gọn gồm 3 bảng (`users`, `notes`, `shares` dùng chung cho cả liên kết công khai và chia sẻ E2E, lưu gộp `nonce | ciphertext | tag` trong một cột `blob`), phân chia quyền sở hữu tệp rõ ràng theo từng nhánh Git và kiểm duyệt qua Pull Request. Hệ thống biên dịch CMake được cấu hình tự động nhận diện thư mục kiểm thử ở cả cấu trúc phát triển lẫn cấu trúc đóng gói nộp bài, đảm bảo biên dịch sạch không cảnh báo trên môi trường máy mới.

---

## 6. Cải tiến tương lai

Dựa trên kết quả hiện tại và các yêu cầu an toàn trong môi trường vận hành thực tế, nhóm đề xuất các hướng cải tiến sau cho phiên bản tiếp theo:

1. **Bảo mật kênh truyền bằng HTTPS/TLS 1.3:** Hiện tại hệ thống vận hành trên giao thức HTTP trong mạng nội bộ/localhost. Khi triển khai ra môi trường mạng công cộng, cần tích hợp TLS 1.3 (trực tiếp trên máy chủ hoặc thông qua reverse proxy như Nginx/Caddy) để mã hóa toàn bộ lưu lượng mạng, bảo vệ `auth_key`, JWT và metadata trước nguy cơ nghe lén hoặc tấn công trung gian trên đường truyền.
2. **Nâng cấp cơ chế xác thực (OAuth 2.0 xác minh phía Server, Refresh Token và MFA):** Với luồng đăng nhập Gmail thử nghiệm (nếu phát triển tiếp trong `web_ui/` hoặc bản mở rộng sau này), cần triển khai xác minh ID token OAuth 2.0 / OpenID Connect trực tiếp ở phía máy chủ thay vì chỉ dẫn xuất phía client; đồng thời bổ sung cơ chế *Refresh Token* kết hợp danh sách thu hồi token (*token revocation/blacklist*) để vô hiệu hóa phiên ngay khi đăng xuất, xác thực đa yếu tố (TOTP/2FA) và giới hạn tần suất đăng nhập (*rate limiting*) để chống tấn công dò mật khẩu ở tầng HTTP.
3. **Xác minh khóa công khai X25519 chống tấn công trung gian (MITM):** Hiện tại người gửi tin tưởng khóa công khai X25519 do máy chủ cung cấp. Nếu máy chủ bị chiếm quyền kiểm soát hoàn toàn, máy chủ có thể đánh tráo khóa công khai của người nhận để nghe lén luồng chia sẻ E2E. Hệ thống có thể khắc phục bằng cách hiển thị mã dấu vân tay khóa (*Key Fingerprint / Safety Number*, tương tự Signal và Telegram) để hai người dùng đối chiếu qua kênh ngoài, hoặc kết hợp cơ chế *Trust On First Use (TOFU)* và nhật ký minh bạch khóa (*Key Transparency*).
4. **Nâng cấp hàm dẫn xuất mật khẩu và hỗ trợ đồng bộ đa thiết bị:** Chuyển đổi hàm băm mật khẩu từ `PBKDF2-SHA256` sang **Argon2id** (chuẩn khuyến nghị hiện đại của OWASP nhờ khả năng kháng tấn công phần cứng GPU/ASIC vượt trội hơn). Đồng thời, cho phép sao lưu bản mã khóa bí mật X25519 (đã mã hóa bằng `master_key`) lên máy chủ để người dùng đăng nhập từ nhiều thiết bị vẫn có thể giải mã các ghi chú E2E, và bổ sung chức năng đổi mật khẩu mà chỉ cần bọc lại `wrapped_key` thay vì mã hóa lại toàn bộ nội dung tệp.
5. **Hoàn thiện giao diện Web cho môi trường triển khai thực tế và tối ưu hóa tệp dung lượng lớn:** Chuẩn hóa giao diện Web (`web_ui/` nếu đưa vào triển khai production) theo hướng tách hẳn chế độ giả lập, sử dụng WebCrypto API hoặc biên dịch lõi mật mã C++ sang WebAssembly kết nối qua HTTPS tới máy chủ backend đặt trên IP công khai. Ngoài ra, áp dụng cơ chế mã hóa phân mảnh theo luồng (*streaming/chunked AES-GCM*) để hỗ trợ chia sẻ các tệp dung lượng hàng trăm MB hoặc hàng GB mà không tốn nhiều bộ nhớ RAM.

---

## 7. Tự đánh giá *(Phần đóng góp của Minh Lê để tổng hợp)*

### 7.1. Mức độ hoàn thành phân hệ được giao (CSDL & Xác thực)

| Hạng mục phụ trách | Yêu cầu đối chiếu | Mức độ hoàn thành | Ghi chú kiểm chứng |
|---|---|---|---|
| Lớp CSDL SQLite (`server/db.*`) | Lưu trữ 3 bảng (`users`, `notes`, `shares`), hỗ trợ khóa công khai X25519, xóa dây chuyền, kiểm soát lượt xem và dọn rác | **100%** | Thread-safe (`mutex`), WAL mode, `ON DELETE CASCADE`, `add_view` nguyên tử, chống SQL Injection |
| Băm mật khẩu & JWT (`server/auth.*`) | Lưu mật khẩu với salt + pepper, cấp và xác thực JWT HS256, kiểm tra định dạng tên người dùng | **100%** | Salt 16 byte + PBKDF2 600.000 vòng + HMAC pepper; JWT kiểm chữ ký hằng thời gian, chặn `alg=none`, kiểm `exp` |
| API đăng ký, đăng nhập, tra khóa công khai (`server/ban_python/auth_api.py`, `bindings.cpp`) | Cung cấp 3 route HTTP `POST /register`, `POST /login`, `GET /users/{username}/pubkey` khớp với `notes_client` | **100%** | Expose đủ `hash_password`, `verify_password`, `User`, `PasswordRecord`, `add_user`, `find_user` qua `pybind11`; trả 201/400/401/404/409 đúng chuẩn, không lộ tên tồn tại khi sai đăng nhập |
| Bộ kiểm thử xác thực, CSDL & HTTP (`tests/test_auth.cpp`, `tests/test_auth_api.py`) | Kiểm thử mức hàm (C++) và mức HTTP (pytest) cho đăng ký, đăng nhập, ca lỗi và tra khóa công khai | **100%** | `test_auth` đạt 5/5 (83/83 assertions, 0 cảnh báo); `pytest` qua 100% cả `test_access.py` (kèm `test_swagger`) và `test_auth_api.py` |
| Báo cáo (Mục 4, Mục 6, phần Mục 7) | Trình bày thách thức–giải pháp, hướng cải tiến và tự đánh giá, không dán mã nguồn | **100%** | Đã cập nhật đúng thực tế repo để ghép vào báo cáo tổng hợp của nhóm |

### 7.2. Đánh giá điểm mạnh và hạn chế bảo mật của phân hệ DB/Auth
- **Điểm mạnh:**
  - Thiết kế lưu trữ mật khẩu hai lớp kết hợp giữa client và server đảm bảo máy chủ không bao giờ nắm giữ `master_key`, đồng thời tách `PEPPER` ra biến môi trường giúp tăng khả năng chống chịu khi tệp CSDL bị rò rỉ.
  - Xử lý xác thực JWT chặt chẽ theo nguyên tắc an toàn (xác thực chữ ký hằng thời gian trước khi parse dữ liệu, kiểm soát chặt thuật toán `HS256` và thời hạn `exp`).
  - Toàn bộ truy vấn SQLite dùng *prepared statements*, thao tác giới hạn lượt xem xử lý nguyên tử trong SQL, tránh được cả SQL Injection lẫn lỗi tranh chấp đồng thời.
- **Hạn chế cần khắc phục ở phiên bản sau:**
  - JWT hiện sử dụng mô hình không trạng thái (*stateless*) nên chưa hỗ trợ thu hồi token tức thì trước thời điểm hết hạn khi người dùng đăng xuất hoặc bị nghi ngờ lộ token.
  - Tầng xác thực chưa tích hợp giới hạn số lần đăng nhập sai (*rate limiting / account lockout*) để chống tấn công dò mật khẩu trực tuyến.
  - Khóa công khai X25519 trong bảng `users` chưa có chữ ký xác nhận hoặc dấu vân tay kiểm chứng chéo chống tấn công trung gian từ máy chủ độc hại.

### 7.3. Tự đánh giá đóng góp cá nhân (gửi Minh tổng hợp bảng 100%)
- **Thành viên:** Minh Lê
- **Công việc thực hiện:** Triển khai lớp CSDL SQLite (`server/db.cpp`), mô-đun xác thực mật khẩu salt+pepper và JWT HS256 (`server/auth.cpp`), expose pybind11 (`server/ban_python/bindings.cpp`) và 3 API HTTP xác thực (`server/ban_python/auth_api.py`), bộ kiểm thử đơn vị C++ (`tests/test_auth.cpp`) và kiểm thử HTTP (`tests/test_auth_api.py`), viết Báo cáo Mục 4, Mục 6 và tự đánh giá Mục 7.
- **Mức độ hoàn thành công việc được phân công:** 100% (đã review và merge sạch vào nhánh `main`).
- **Đề xuất tỷ lệ đóng góp:** **25%** *(chia đều 4 thành viên, điều chỉnh theo thống nhất cuối cùng của cả nhóm khi tổng hợp Mục 7)*.
