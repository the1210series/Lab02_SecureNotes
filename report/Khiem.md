# Lab02 SecureNotes

## 3. Chi tiết cài đặt và tối ưu

### 3.1. Quản lý ghi chú và phân quyền

FastAPI tiếp nhận yêu cầu HTTP và Pydantic kiểm tra dữ liệu đầu vào. Server gọi các hàm C++ qua pybind11 để xác minh JWT, tạo token và truy cập SQLite. Server có bốn thao tác với ghi chú (tải lên, tải về, liệt kê, xóa) và bốn thao tác với liên kết (tạo, liệt kê, mở, thu hồi).

Server lấy tên chủ ghi chú từ JWT đã xác minh. Khi tải tệp lên, client gửi tên tệp, bản mã và khóa ghi chú đã được bọc bằng khóa chính của chủ sở hữu. Server kiểm tra định dạng Base64URL và kích thước các trường trước khi lưu. Một bản mã AES-GCM cần ít nhất 28 byte cho nonce và thẻ xác thực. Khóa ghi chú dài 32 byte nên sau khi bọc, trường khóa dài 60 byte. Client chịu trách nhiệm xác minh thẻ khi giải mã.

| Thao tác | Quy tắc xử lý của server |
|---|---|
| Tải lên và liệt kê | Gắn người tạo theo JWT. Danh sách chỉ gồm mã ghi chú, tên tệp và thời điểm tạo của người đang đăng nhập. |
| Tải về | Kiểm tra chủ sở hữu trước khi trả bản mã và khóa đã bọc. Yêu cầu truy cập ghi chú của tài khoản khác nhận HTTP 404. |
| Chia sẻ | Chỉ chủ sở hữu được tạo, liệt kê và thu hồi liên kết. Khi tạo thành công, server trả mã chia sẻ, token và thời điểm hết hạn. |
| Xóa | Server xóa theo cả mã ghi chú và chủ sở hữu. SQLite tự xóa các chia sẻ liên quan qua ràng buộc khóa ngoại. |

Khi mở hộp thoại chia sẻ, web gọi `GET /notes/{note_id}/shares`. API xác minh JWT, kiểm tra chủ ghi chú rồi lọc các liên kết còn hạn và còn lượt. Phản hồi chỉ gồm mã liên kết, hạn dùng, giới hạn lượt, số lượt đã mở, yêu cầu đăng nhập, người nhận và cờ E2E. Thao tác liệt kê không tiêu hao lượt xem.

### 3.2. Kiểm soát truy cập và dọn dữ liệu

Mỗi liên kết sử dụng token sinh từ 32 byte ngẫu nhiên. Server lưu giá trị SHA-256 của chuỗi token. Với liên kết thông thường, client ghép khóa ghi chú vào phần sau dấu `#`. Với chia sẻ đầu cuối (E2E), server lưu tên người nhận, khóa công khai tạm thời và khóa ghi chú đã bọc cho người nhận. Hai hình thức dùng chung bảng `shares` trong SQLite. Trường `recipient` phân biệt hai loại chia sẻ.

Khi có yêu cầu mở liên kết, server xử lý theo thứ tự sau.

1. Tra cứu giá trị băm của token. Trả HTTP 410 nếu liên kết không còn tồn tại, đã hết hạn hoặc đã hết lượt. Giá trị `max_views = 0` cho phép mở không giới hạn số lần trong thời hạn.
2. Kiểm tra JWT nếu liên kết yêu cầu đăng nhập. Server trả HTTP 401 khi thiếu phiên hợp lệ. Với E2E, nếu tài khoản đã đăng nhập khác với người nhận được chỉ định, server trả HTTP 403. Cả hai trường hợp đều giữ nguyên số lượt.
3. Đọc bản mã, kiểm tra lại hạn và tăng lượt bằng một lệnh cập nhật có điều kiện trong SQLite. Khi hai yêu cầu cùng tranh lượt cuối, chỉ yêu cầu cập nhật thành công được nhận dữ liệu.
4. Trả tên chủ sở hữu, tên tệp và bản mã. Client ghép tên chủ sở hữu với tên tệp theo dạng `owner|filename` để xác thực khi giải mã. Nếu Bob mở ghi chú của Alice, giá trị `owner` vẫn là `alice`. Với E2E, phản hồi còn có thông tin để người nhận mở gói khóa. Khóa bọc riêng của chủ sở hữu chỉ xuất hiện khi chính chủ tải ghi chú.

Server mặc định lắng nghe trên `0.0.0.0:8080`. Có thể chọn địa chỉ và cổng bằng `--host` và `--port`. Tác vụ nền chạy mỗi 30 giây để xóa các chia sẻ hết hạn hoặc hết lượt. Việc kiểm tra ngay trong từng yêu cầu ngăn truy cập trong khoảng chờ giữa hai lần dọn. Ghi chú gốc vẫn thuộc về người tạo.

### 3.3. Chi phí chia sẻ thêm cho một người nhận

Tệp đã có bản mã trên server. Để thêm một người nhận, client tạo khóa phiên bằng X25519 và HKDF, rồi dùng AES-256-GCM bọc khóa ghi chú 32 byte. Cách này cho phép dùng lại bản mã gốc. Gói bọc dài 60 byte gồm nonce 12 byte, khóa đã mã hóa 32 byte và thẻ xác thực 16 byte. Cộng thêm khóa công khai tạm thời 32 byte, mỗi lượt chia sẻ cần 92 byte dữ liệu mật mã.

Để đo phần tiết kiệm, chạy `node web_ui/benchmark-share.mjs` với Node.js 24.15.0 trên Windows. Phép đối chứng dùng cùng hàm `e2eSeal` với đầu vào là toàn bộ dữ liệu tệp. Mỗi cỡ dữ liệu được chạy làm nóng một lần cho mỗi cách, sau đó đo 31 lần mỗi cách, xen kẽ thứ tự. Bảng dùng trung vị thời gian và độ dài đầu ra thực tế. Tỷ lệ giảm bằng (1 − giá trị khi bọc khóa / giá trị khi mã hóa toàn bộ) × 100%.

| Dữ liệu | Mã hóa toàn bộ (byte) | Bọc khóa (byte) | Giảm dung lượng | Mã hóa toàn bộ (ms) | Bọc khóa (ms) | Giảm thời gian |
|---|---:|---:|---:|---:|---:|---:|
| 1 MiB | 1.048.636 | 92 | 99,99123% | 3,6545 | 2,4328 | 33,43% |
| 5 MiB | 5.242.940 | 92 | 99,99825% | 6,2962 | 2,6011 | 58,69% |
| 10 MiB | 10.485.820 | 92 | 99,99912% | 10,3510 | 3,1061 | 69,99% |

Với 5 MiB, bọc khóa tiết kiệm 3,6951 ms trong bước tạo gói. Phép đo chỉ tính xử lý trong bộ nhớ, loại trừ Base64URL, JSON, SQLite và truyền qua mạng. Client vẫn lấy cả bản mã khi truy vấn khóa đã bọc của chủ sở hữu, nên thời gian chia sẻ từ đầu đến cuối còn phụ thuộc tốc độ tải tệp.

## 5. Kiểm thử

### 5.1. Môi trường và phương pháp

Trên Windows, bộ mã C++ tại `aaa03d2` được biên dịch bằng GCC 14.2.0 với OpenSSL 3.4.0 và SQLite 3.46.1. Bản build MinGW tạm bổ sung thư viện hệ thống Windows, trong đó có Winsock 2 để liên kết `test_client`. Chạy `ctest -E test_access --output-on-failure` trong thư mục build và kiểm tra số ca bằng doctest.

Server chạy bằng Python FastAPI 0.136.1, gọi thư viện C++ qua pybind11. Chạy `python -m pytest -q tests/test_access.py` với pytest 9.2.0 trên bản đã bổ sung API danh sách liên kết. FastAPI TestClient gửi yêu cầu tới ứng dụng với SQLite tạm. JWT được cấp trực tiếp từ module C++. Các kết quả bên dưới không sử dụng Sandbox.

### 5.2. Kết quả theo yêu cầu của đề

| Nội dung | Bộ kiểm thử | Kết quả |
|---|---|---|
| Xác thực | `test_auth` | 5/5 ca đạt. Đã kiểm tra trùng tên, sai mật khẩu, JWT giả, JWT hết hạn và thao tác với SQLite ở mức hàm. |
| Mã hóa và bảo vệ khóa | `test_crypto`, `test_client` | 8/8 và 4/4 ca đạt. Đã kiểm tra AES-GCM, bản mã bị sửa, khóa sai, keystore và phiên đăng nhập. Client dùng server giả lập trong bộ test này. |
| Kiểm soát truy cập | `test_access.py` | 15/15 ca đạt. Bao gồm phân quyền, dữ liệu sai, giới hạn lượt, thời hạn, thu hồi, xóa, dọn nền và kiểm tra router. |
| Chia sẻ đầu cuối | `test_e2e` và ca E2E trong pytest | 7/7 ca C++ đạt. Hai bên tạo cùng khóa phiên và kiểm tra việc xóa khóa. Qua API, Bob lấy lại đúng khóa ghi chú 32 byte. Khách nhận 401 và Alice nhận 403 khi mở liên kết dành cho Bob. |

CTest đạt 4/4 chương trình với 24 ca doctest. Các tệp `server/main.cpp`, `server/notes_api.cpp` và `server/cleanup.cpp` được giữ để tương thích với CMake. Điểm khởi chạy server là `server/ban_python/main.py`. Tệp `tests/test_access.cpp` chỉ có một kiểm tra giữ chỗ và đã được loại khỏi thống kê. Kết quả kiểm soát truy cập trong bảng lấy từ pytest. Khi hai yêu cầu cùng mở một liên kết còn một lượt, một yêu cầu nhận 200 và yêu cầu kia nhận 410. Ca dọn nền dùng chu kỳ 0,05 giây thay cho 30 giây để rút ngắn thời gian chạy.

### 5.3. Kiểm tra quản lý liên kết qua FastAPI

Ba ca kiểm thử bổ sung dùng trực tiếp API và cơ sở dữ liệu tạm.

| Tình huống | Kết quả |
|---|---|
| Khách và người nhận E2E yêu cầu danh sách | Khách nhận 401. Người nhận đã đăng nhập nhưng không sở hữu ghi chú nhận 404. |
| Chủ sở hữu tạo một link công khai và một link E2E | Danh sách có đủ hai link và đúng số lượt đã dùng. Thu hồi từng link làm số dòng giảm từ 2 xuống 1 rồi 0. Phản hồi chỉ có bảy trường quản lý. |
| Đồng hồ thử nghiệm tiến thêm 61 giây với link có hạn 60 giây | Danh sách rỗng dù chưa chờ tác vụ dọn nền. |

Lỗi mở link công khai trước đây xuất hiện vì client cần tên chủ sở hữu để dựng lại dữ liệu xác thực AES-GCM. Ca `test_public_link` kiểm tra phản hồi có trường `owner` và giới hạn lượt mở.

### 5.4. Phạm vi còn cần kiểm tra

Bản tích hợp chưa có router đăng ký, đăng nhập và tra cứu khóa công khai. Ca kiểm thử ghép router dùng một đường dẫn giả để kiểm tra cơ chế nạp. Luồng xác thực qua HTTP, chia sẻ E2E từ CLI, kịch bản `demo.sh` và kết nối giữa hai máy LAN chưa được xác nhận.

## 7. Tự đánh giá

| Thành viên | Công việc | Kết quả |
|---|---|---|
| Khiêm | Xây dựng API ghi chú và chia sẻ, kiểm soát quyền và lượt xem, dọn liên kết hết hạn, kiểm thử và đo dung lượng gói khóa. | 15/15 ca pytest đạt. Đã kiểm tra quyền xem và thu hồi từng liên kết. Bổ sung Web UI và đo chi phí chia sẻ E2E. |

Phần thu hồi hiện duyệt danh sách ghi chú của chủ sở hữu để tìm mã chia sẻ. Với tài khoản có nhiều ghi chú, cách này làm tăng số truy vấn SQLite.
