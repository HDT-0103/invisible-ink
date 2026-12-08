# Phần 1 — Tổng quan, Hướng dẫn chạy và Thiết kế

## 1. Tổng quan

Invisible Ink là ứng dụng chia sẻ ghi chú và tệp tin theo mô hình client-server, trong đó máy chủ không được tin cậy về nội dung (Zero-Knowledge). Người dùng mã hoá tệp ngay trên máy mình; máy chủ chỉ lưu bản mã, nonce, khoá công khai và thông tin kiểm soát truy cập.

Hệ thống có bốn chức năng:

1. Đăng ký, đăng nhập và phân quyền theo chủ sở hữu.
2. Mã hoá AES-256-GCM tại client.
3. Chia sẻ bằng URL có thời hạn và giới hạn lượt xem.
4. Chia sẻ đầu cuối giữa hai người dùng bằng X25519.

## 2. Hướng dẫn chạy

Yêu cầu: Rust và Cargo (đã kiểm chứng với rustc 1.100.1, cargo 1.100.1).

1. Sao chép tệp `.env.example` thành `.env`.
2. Đặt `SERVER_PEPPER` và `JWT_SECRET` thành hai chuỗi ngẫu nhiên khác nhau, mỗi chuỗi ít nhất 32 byte. Server từ chối khởi động nếu thiếu hoặc quá ngắn.
3. Chạy server: `cargo run -p server`. Cơ sở dữ liệu SQLite được tạo tự động.
4. Xem các lệnh của client: `cargo run -p client -- --help`.
5. Chạy kiểm thử: `cargo test --workspace`.

Tên đăng nhập dài 3–32 ký tự (chữ, số, `_`, `-`, `.`); mật khẩu dài 8–128 byte.

## 3. Thiết kế

### 3.1. Kiến trúc tổng thể

```mermaid
flowchart LR
    subgraph CLIENT["Client (CLI)"]
        F[Tệp gốc] --> E[Mã hoá / giải mã AES-256-GCM]
        K[(Khoá và phiên cục bộ)]
        E --- K
    end
    subgraph SERVER["Server (REST)"]
        MW[Kiểm tra JWT] --> R[Auth, Notes, Share, E2EE]
        P[Tác vụ dọn link hết hạn]
    end
    DB[(SQLite)]
    E <-->|bản mã, nonce, JWT| MW
    R <--> DB
    P --> DB
```

Mã nguồn chia thành ba crate: `common` (kiểu dữ liệu trao đổi và mật mã dùng chung), `server` (REST API) và `client` (dòng lệnh).

Đường đăng ký, đăng nhập và đường dẫn chia sẻ công khai không cần JWT; các đường còn lại bắt buộc có JWT.

### 3.2. Cơ sở dữ liệu

```mermaid
erDiagram
    users ||--o{ notes : "sở hữu"
    notes ||--o{ share_links : "có"
    notes ||--o{ e2ee_shares : "được chia sẻ"
    users ||--o{ e2ee_shares : "gửi / nhận"
    users {
        text id PK
        text username UK
        text password_hash
        text x25519_pubkey
        int created_at
    }
    notes {
        text id PK
        text owner_id FK
        text filename
        blob ciphertext
        blob nonce
        int created_at
    }
    share_links {
        text token PK
        text note_id FK
        int expires_at
        int max_views
        int current_views
        bool require_auth
        bool revoked
    }
    e2ee_shares {
        text id PK
        text note_id FK
        text sender_id FK
        text recipient_id FK
        text ephemeral_pubkey
        blob encrypted_note_key
        blob key_nonce
        int created_at
    }
```

Xoá một ghi chú sẽ xoá luôn mọi liên kết và lượt chia sẻ của nó.

### 3.3. Luồng đăng ký, đăng nhập và truy cập

```mermaid
sequenceDiagram
    actor U as Người dùng
    participant C as Client
    participant S as Server
    participant D as SQLite

    U->>C: đăng ký (tên, mật khẩu)
    C->>S: tên, mật khẩu, khoá công khai
    S->>S: kiểm tra đầu vào
    S->>S: Argon2id(mật khẩu, salt ngẫu nhiên, pepper)
    S->>D: lưu chuỗi băm
    alt tên đã tồn tại
        S-->>C: 409
    else thành công
        S-->>C: 201, JWT và hạn dùng
    end

    U->>C: đăng nhập
    C->>S: tên, mật khẩu
    S->>D: lấy chuỗi băm
    S->>S: xác minh Argon2id với pepper
    alt sai tên hoặc mật khẩu
        S-->>C: 401
    else đúng
        S-->>C: JWT HS256, hạn 1 giờ
    end

    C->>S: yêu cầu ghi chú kèm Bearer JWT
    S->>S: kiểm tra chữ ký và hạn dùng
    alt JWT thiếu, sai hoặc hết hạn
        S-->>C: 401
    else hợp lệ
        S->>D: kiểm tra chủ sở hữu
        alt không phải chủ
            S-->>C: 403
        else đúng chủ
            S-->>C: bản mã và nonce
        end
    end
```

Mật khẩu được gửi tới server khi đăng ký và đăng nhập. Bản cài đặt hiện chạy HTTP trên máy cục bộ; khi triển khai qua mạng cần đặt server sau HTTPS.

### 3.4. Quyết định thiết kế bảo mật

| Nguy cơ | Biện pháp |
|---|---|
| Lộ cơ sở dữ liệu rồi dò mật khẩu | Argon2id (19 MiB, 2 vòng, 1 luồng), salt riêng cho mỗi người, pepper nằm ngoài cơ sở dữ liệu |
| Dò tên người dùng | Cùng một thông báo lỗi; vẫn chạy Argon2 khi tên không tồn tại để thời gian phản hồi tương đương ở bước đăng nhập (đăng ký vẫn báo trùng tên) |
| Giả mạo hoặc dùng lại token cũ | JWT chỉ chấp nhận HS256, hạn 1 giờ, không nới thời gian |
| Truy cập chéo tài khoản | Mọi thao tác trên ghi chú kiểm tra chủ sở hữu |
| SQL injection | Mọi truy vấn đều truyền tham số |
| Tên tệp chứa đường dẫn | Server từ chối ký tự phân tách đường dẫn, ký tự điều khiển, `.` và `..` |
| Yêu cầu quá lớn | Giới hạn mặc định 2 MB; riêng tải lên ghi chú là 80 MiB |
| Lộ chi tiết nội bộ qua lỗi | Lỗi trả về dạng JSON thống nhất; nguyên nhân chỉ ghi ở log server |

Các mã lỗi chính: 400, 401, 403, 404, 409 và 410. Ngoài ra có 405, 413 và 500 cho sai phương thức, yêu cầu quá lớn và lỗi nội bộ.

Hạn chế hiện tại: chưa giới hạn tần suất đăng nhập sai và chưa thu hồi được JWT trước khi hết hạn.

## 4. Công cụ và thư viện

| Thư viện | Phiên bản | Vai trò |
|---|---|---|
| axum | 0.8.9 | Định tuyến HTTP |
| tokio | 1.54.1 | Chạy bất đồng bộ |
| tower-http | 0.6.11 | CORS, ghi vết |
| sqlx | 0.8.6 | Truy cập SQLite, migration |
| argon2 | 0.5.3 | Băm mật khẩu (RustCrypto, RFC 9106) |
| jsonwebtoken | 9.3.1 | Ký và kiểm tra JWT (RFC 7519) |
| aes-gcm | 0.10.3 | Mã hoá có xác thực (RustCrypto) |
| x25519-dalek | 2.0.1 | Trao đổi khoá (RFC 7748) |
| hkdf, sha2 | 0.12.4, 0.10.9 | Dẫn xuất khoá (RFC 5869) |
| zeroize | 1.9.2 | Xoá dữ liệu nhạy cảm khỏi bộ nhớ |
| rand | 0.8.8 | Số ngẫu nhiên từ hệ điều hành |
| clap, reqwest | 4.6.10, 0.12.28 | Dòng lệnh và HTTP client |
| serde, serde_json | 1.0.229, 1.0.157 | Chuyển đổi JSON |
| base64, url | 0.22.1, 2.5.9 | Mã hoá chuỗi, phân tích URL |
| chrono, uuid, dotenvy | 0.4.45, 1.29.3, 0.15.7 | Thời gian, định danh, biến môi trường |
| thiserror, anyhow | 2.0.21, 1.0.105 | Xử lý lỗi |
| tracing, tracing-subscriber | 0.1.44, 0.3.23 | Ghi log |
