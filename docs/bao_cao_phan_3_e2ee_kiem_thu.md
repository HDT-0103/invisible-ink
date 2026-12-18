# Phần 3 — Chia sẻ đầu-cuối, Kiểm thử, Thách thức và Hướng phát triển

## 1. Chia sẻ đầu-cuối bằng X25519 (E2EE)

### 1.1. Bài toán

Alice có một ghi chú đã mã hoá bằng khoá AES-256 `K`. Khoá này chỉ nằm trên máy Alice. Alice muốn cho Bob đọc ghi chú mà không phải gửi `K` qua kênh khác, và máy chủ — vốn chuyển dữ liệu giữa hai người — không được biết `K`.

Hệ thống giải quyết theo cách của ECIES và HPKE (RFC 9180): Alice dùng khoá công khai của Bob để "bọc" `K`, máy chủ chỉ lưu gói đã bọc, và chỉ khoá bí mật của Bob mở được gói này.

Mỗi người dùng có một cặp khoá danh tính X25519: khoá bí mật `b` (32 byte ngẫu nhiên) và khoá công khai `B = b·G`, với `G` là điểm gốc công khai của đường cong Curve25519. Cặp khoá được sinh trên máy người dùng khi đăng ký. Máy chủ chỉ nhận `B`; `b` được lưu trong tệp `identity_key.json` trên máy người dùng.

### 1.2. Luồng chia sẻ

```mermaid
sequenceDiagram
    actor A as Alice
    participant CA as Client Alice
    participant S as Server
    participant D as SQLite
    participant CB as Client Bob
    actor B as Bob

    A->>CA: e2ee-share (ghi chú N, người nhận bob)
    CA->>S: GET /users/bob/pubkey
    S->>D: tra khoá công khai
    S-->>CA: B
    CA->>A: in dấu vân tay SHA-256 của B
    alt dấu vân tay không khớp
        CA-->>A: huỷ, không gửi gì
    else khớp
        CA->>CA: sinh khoá tạm e, E = e·G
        CA->>CA: S = X25519(e, B), sau đó huỷ e
        CA->>CA: KEK = HKDF-SHA256(S, salt = E‖B)
        CA->>CA: gói = AES-256-GCM(KEK, K, AAD = N)
        CA->>S: POST /e2ee/share (E, gói, nonce)
        S->>S: kiểm tra độ dài, chủ sở hữu, người nhận
        alt dữ liệu sai / không phải chủ / người nhận không hợp lệ
            S-->>CA: 400 / 403 / 404
        else hợp lệ
            S->>D: lưu e2ee_shares
            S-->>CA: 201
        end
    end

    B->>CB: e2ee-inbox
    CB->>S: GET /e2ee/inbox (JWT của Bob)
    S->>D: lấy các mục gửi tới Bob
    S-->>CB: E, gói, nonce, bản mã ghi chú
    CB->>CB: S = X25519(b, E), giống S của Alice
    CB->>CB: KEK = HKDF-SHA256(S, salt = E‖B)
    CB->>CB: mở gói ra K, giải mã ghi chú
    CB-->>B: ghi tệp
```

Hai bên tính ra cùng một `S` vì `e·B = e·b·G = b·E`. Máy chủ biết `E` và `B` nhưng không có `e` (Alice đã huỷ) hay `b` (chỉ nằm trên máy Bob), nên không tính được `S`. Đây là bài toán Diffie-Hellman trên đường cong elliptic, hiện chưa có cách giải khả thi.

### 1.3. Tham số

| Thành phần | Giá trị |
|---|---|
| Trao đổi khoá | X25519 (RFC 7748), khoá tạm mới cho mỗi lần chia sẻ |
| Dẫn xuất khoá | HKDF-SHA256 (RFC 5869); salt `E‖B` (64 byte); info `invisible-ink/e2ee/v1/key-wrap` |
| Bọc khoá | AES-256-GCM, nonce 12 byte ngẫu nhiên, AAD là mã ghi chú |
| Dữ liệu lưu trên máy chủ | `E` (32 byte), gói khoá (48 byte = 32 byte khoá + 16 byte tag), nonce (12 byte) |
| Dấu vân tay khoá | SHA-256 của khoá công khai, 64 ký tự hex chia nhóm 4 |

### 1.4. Quyết định thiết kế

| Quyết định | Lý do |
|---|---|
| Khoá tạm `e` cho mỗi lần chia sẻ, huỷ ngay sau khi dùng | Mỗi lần chia sẻ có khoá bọc riêng; lộ khoá danh tính của Alice về sau không mở được các gói Alice đã gửi |
| Không dùng thẳng `S` làm khoá AES mà qua HKDF | `S` là toạ độ của một điểm trên đường cong, không phải chuỗi bit ngẫu nhiên đều. HKDF làm đều (Extract) và gắn mục đích sử dụng (Expand với `info`) |
| Salt là `E‖B` | Ràng buộc khoá bọc với đúng cặp khoá của lần chia sẻ đó |
| AAD là mã ghi chú | Không gán được gói khoá của ghi chú này sang ghi chú khác; mọi thay đổi bị tag GCM phát hiện |
| Kiểm tra `was_contributory` | Khoá công khai "bậc thấp" (ví dụ toàn số 0) làm `S` thành hằng số đoán trước được, bất kể khoá bí mật là gì. Những khoá như vậy bị từ chối |
| In và so dấu vân tay khoá | Máy chủ có thể tráo khoá công khai của Bob bằng khoá của chính nó (tấn công xen giữa). Chỉ việc so dấu vân tay qua kênh khác (gặp mặt, gọi điện) mới phát hiện được. Tuỳ chọn `--fingerprint` huỷ chia sẻ khi không khớp |
| Máy chủ chỉ kiểm tra hình thức | Máy chủ kiểm tra độ dài, chủ sở hữu ghi chú, người nhận tồn tại và có khoá, không tự chia sẻ cho mình. Máy chủ không thể kiểm tra gói có mở được hay không vì không có khoá của Bob |
| Hộp thư lọc theo người dùng trong JWT | Không đọc được hộp thư của người khác dù sửa yêu cầu |
| Cho phép chia sẻ cùng ghi chú cho cùng người nhiều lần | Mỗi lần là một mục riêng, đơn giản và không mất dữ liệu |
| Tên tệp do người gửi đặt chỉ được lấy phần tên | Chặn ghi ra ngoài thư mục (`../../`). Tệp trùng tên được tạo thành `tên (1).đuôi`, không ghi đè |
| `identity_key.json` có quyền 600 | Người dùng khác trên cùng máy không đọc được khoá bí mật |

### 1.5. Xoá khoá khỏi bộ nhớ

Khoá danh tính, khoá tạm, `S`, khoá bọc và khoá ghi chú sau khi mở đều được ghi đè bằng số 0 khi không còn dùng (crate `zeroize`). Bật tính năng `zeroize` của riêng `aes-gcm` chỉ xoá một khoá phụ tạm thời lúc khởi tạo; nhóm bật thêm tính năng này cho các crate con `aes`, `ghash` và `polyval` để lịch khoá AES cũng được xoá. Một kiểm thử biên dịch sẽ báo lỗi nếu tính năng này bị tắt.

Việc xoá không tuyệt đối:

- Khoá trung gian bên trong HKDF không được thư viện xoá.
- Trên chip ARM (ví dụ Apple Silicon), phần GHASH của `polyval` chưa cài việc xoá.
- Các bản sao tạm sinh ra khi truyền giá trị có thể còn trong bộ nhớ.
- Khoá ghi chú và khoá danh tính vẫn được lưu dạng rõ trên đĩa của người dùng.

### 1.6. Máy chủ biết gì

Máy chủ biết ai chia sẻ cho ai, ghi chú nào, lúc nào, kích thước và tên tệp. Máy chủ không biết khoá ghi chú, khoá danh tính, nội dung ghi chú. Nội dung được bảo vệ, còn siêu dữ liệu thì không.

## 2. Kiểm thử

### 2.1. Cách tiếp cận

Kiểm thử chia làm ba tầng:

1. **Kiểm thử đơn vị** trong `common` và `client`: mật mã AES, E2EE, xử lý URL chia sẻ, lưu khoá, ghi tệp.
2. **Kiểm thử tích hợp** trong `server`: mỗi kiểm thử chạy máy chủ thật trên cổng ngẫu nhiên với SQLite trong bộ nhớ, gửi yêu cầu HTTP thật.
3. **Kiểm thử đầu-cuối**: script chạy máy chủ thật và chương trình dòng lệnh của ba người dùng (alice, bob, eve), mỗi người một thư mục dữ liệu riêng, qua cả bốn mảng chức năng.

Ngoài ra, `cargo clippy` được chạy với mọi cảnh báo bị coi là lỗi.

Với mỗi kiểm thử "kẻ tấn công không làm được", nhóm kiểm tra **đúng loại lỗi** chứ không chỉ "có lỗi". Ví dụ, phiên bản đầu của kiểm thử "Eve không mở được gói gửi cho Bob" đã cắt ngắn gói khoá nên dừng ở bước kiểm tra độ dài và không hề dùng khoá của Eve. Kiểm thử vẫn đạt, kể cả khi thay khoá của Eve bằng khoá của Bob. Sau khi sửa, kiểm thử chờ lỗi giải mã và thất bại đúng như mong đợi khi dùng khoá của Bob.

Nhóm cũng chủ động "phá" mã để xác nhận kiểm thử phát hiện được: sửa một bit nonce, dùng khoá bí mật toàn số 0, bỏ kiểm tra `was_contributory`, tắt tính năng `zeroize`.

### 2.2. Kết quả

| Loại | Số kịch bản | Kết quả |
|---|---|---|
| Đơn vị `common` (AES, E2EE) | 21 | 21/21 đạt |
| Tích hợp `server` | 23 | 23/23 đạt |
| Đơn vị `client` | 6 | 6/6 đạt |
| Đầu-cuối qua dòng lệnh | 33 bước | 33/33 đạt |
| `cargo clippy` | — | 0 cảnh báo |

Ma trận đầy đủ (mỗi kịch bản ứng với kiểm thử nào), script chạy và log nằm trong thư mục `project_02_test`. Chạy lại toàn bộ bằng `bash project_02_test/run_all_tests.sh`.

### 2.3. Kịch bản tiêu biểu

| Mảng | Kịch bản | Kết quả mong đợi |
|---|---|---|
| Xác thực | Mật khẩu lưu dạng Argon2id; hai người cùng mật khẩu ra hai chuỗi băm khác nhau | Đạt |
| Xác thực | Token thiếu, giả chữ ký, hết hạn | 401 |
| Xác thực | Đọc hoặc xoá ghi chú của người khác | 403 |
| AES | Sửa một bit bản mã hoặc nonce, dùng sai khoá | Lỗi xác thực, không trả dữ liệu |
| AES | Tệp nhị phân 300 KB qua máy chủ | Giải mã đúng từng byte; cơ sở dữ liệu không chứa bản rõ |
| URL | Mở vượt số lượt, link hết hạn, link đã thu hồi | 410 |
| URL | Link yêu cầu đăng nhập, không có JWT | 401 |
| E2EE | Eve dùng khoá của mình mở gói gửi cho Bob | Lỗi giải mã |
| E2EE | Gán gói khoá sang ghi chú khác | Lỗi giải mã (AAD) |
| E2EE | Khoá công khai người nhận toàn số 0 | Bị từ chối |
| E2EE | Dấu vân tay không khớp | Huỷ, không gửi |
| E2EE | Có JWT của Bob nhưng không có khoá X25519 của Bob | Không mở được hộp thư |
| E2EE | Tên tệp chứa `../`, tệp trùng tên | Chỉ lấy phần tên; không ghi đè |

## 3. Thách thức và giải pháp

| Thách thức | Giải pháp |
|---|---|
| Đưa khoá ghi chú cho người nhận mà máy chủ không đọc được | Bọc khoá bằng X25519 + HKDF + AES-GCM theo mô hình ECIES; máy chủ chỉ lưu gói đã bọc |
| Máy chủ là nơi cung cấp khoá công khai, nên có thể tráo khoá | In dấu vân tay SHA-256 và tuỳ chọn `--fingerprint` để huỷ khi không khớp |
| Khoá công khai bậc thấp làm khoá chung đoán trước được | Kiểm tra `was_contributory` trước khi dẫn xuất khoá |
| Gói khoá có thể bị gán sang ghi chú khác | Dùng mã ghi chú làm AAD |
| Bật `zeroize` cho `aes-gcm` nhưng lịch khoá AES vẫn không bị xoá | Đọc mã nguồn thư viện, bật thêm cho `aes`, `ghash`, `polyval`; thêm kiểm thử biên dịch để không bị tắt nhầm |
| Kiểm thử đạt nhưng không kiểm tra đúng điều cần kiểm tra | Kiểm tra loại lỗi cụ thể; tự phá mã để xác nhận kiểm thử thất bại khi cần |
| Người gửi đặt tên tệp, có thể ghi đè hoặc thoát khỏi thư mục | Chỉ lấy phần tên tệp; tạo tệp mới nguyên tử, thêm hậu tố khi trùng |
| Ba người làm song song trên cùng mã nguồn | Mỗi tính năng một tệp; dùng lại hàm kiểm tra chủ sở hữu của Người 1 thay vì viết lại; mỗi nhóm thay đổi là một commit nhỏ, đều build và test được |
| Bản nộp phải build ra đúng như khi nhóm kiểm thử | Commit `Cargo.lock`; script đóng gói giải nén ra thư mục mới rồi build và chạy test |

## 4. Hạn chế và hướng phát triển

| Hạn chế | Hướng phát triển |
|---|---|
| Khoá danh tính chỉ nằm trên máy đăng ký; đăng nhập máy khác không mở được hộp thư cũ | Xuất/nhập khoá có mật khẩu bảo vệ, hoặc đồng bộ khoá đã mã hoá giữa các thiết bị |
| Khoá ghi chú và khoá danh tính lưu dạng rõ trên đĩa | Mã hoá các tệp khoá bằng khoá dẫn xuất từ mật khẩu (Argon2id), hoặc dùng kho khoá của hệ điều hành |
| Lộ khoá danh tính của Bob thì mở được mọi gói đã gửi cho Bob | Xoay vòng khoá định kỳ; dùng giao thức có forward secrecy hai phía như X3DH / Double Ratchet |
| Không xác thực người gửi bằng mật mã; Bob tin tên người gửi do máy chủ báo | Người gửi ký gói bằng khoá danh tính (Ed25519), hoặc dùng chế độ xác thực của HPKE |
| Dấu vân tay phải so thủ công | Lưu khoá đã xác minh lần đầu và cảnh báo khi khoá thay đổi (TOFU), hoặc mã QR |
| Không thu hồi được chia sẻ E2EE | Thêm route xoá mục chia sẻ. Lưu ý: người nhận đã tải về thì vẫn giữ được nội dung |
| Máy chủ biết siêu dữ liệu (ai chia sẻ cho ai, khi nào, tên tệp) | Mã hoá tên tệp; giảm thông tin lưu trên máy chủ |
| Có thể dò tên người dùng qua `/users/{username}/pubkey` và `/e2ee/share` (cần đăng nhập) | Giới hạn tần suất yêu cầu |
| Chạy HTTP trên máy cục bộ | Đặt máy chủ sau HTTPS khi triển khai qua mạng |
