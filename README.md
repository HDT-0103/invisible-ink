# Invisible Ink — Ứng dụng Chia sẻ Ghi chú Bảo mật (Rust)

Đồ án Lab 02 — Nhập môn Mã hóa Mật mã.  
Hệ thống chia sẻ ghi chú/tệp tin theo mô hình **Zero-Knowledge Client-Server**: máy chủ chỉ lưu bản mã (`ciphertext`), `nonce`, khóa công khai X25519 và metadata kiểm soát truy cập — tuyệt đối không tiếp xúc với dữ liệu gốc hay khóa giải mã.

## 1. Cấu trúc Cargo Workspace

```text
invisible-ink/
├── Cargo.toml                 # Cargo Workspace & quản lý phiên bản crate tập trung
├── .env.example               # Mẫu biến môi trường cho server
├── migrations/
│   └── 0001_init.sql          # Schema SQLite (users, notes, share_links, e2ee_shares)
└── crates/
    ├── common/                # DTOs (Serde), AES-256-GCM, X25519/HKDF, Zeroize, Error
    │   └── examples/
    │       └── bench_aes.rs   # Benchmark tốc độ AES-256-GCM (1MB, 10MB, 50MB)
    ├── server/                # REST API (Axum + Tokio + SQLx SQLite) & Auto-purge task
    └── client/                # Ứng dụng CLI (Clap + Reqwest), mã hóa/giải mã cục bộ
```

## 2. Yêu cầu môi trường

- **Rust & Cargo** (khuyến nghị `rustc >= 1.80`, cài đặt qua [rustup.rs](https://rustup.rs)).
- Trên Windows: dùng toolchain `x86_64-pc-windows-msvc` (kèm Visual Studio C++ Build Tools) hoặc `x86_64-pc-windows-gnu` (kèm MinGW64).

Kiểm tra cài đặt:

```powershell
rustc --version
cargo --version
```

## 3. Cấu hình & Khởi chạy Server

1. Tạo file `.env` từ file mẫu `.env.example`:

```powershell
Copy-Item .env.example .env
```

2. Chỉnh sửa các biến môi trường trong `.env` (không commit file `.env` lên Git):

```env
DATABASE_URL=sqlite://invisible_ink.db
SERVER_PEPPER=replace-with-a-random-32-byte-secret-pepper
JWT_SECRET=replace-with-a-random-64-byte-jwt-secret
SERVER_ADDR=127.0.0.1:3000
```

`SERVER_PEPPER` và `JWT_SECRET` phải dài ít nhất 32 byte. Tên đăng nhập 3–32 ký tự (chữ, số, `_`, `-`, `.`), mật khẩu 8–128 byte.

3. Chạy server (tự động tạo file SQLite và chạy migrations):

```powershell
cargo run -p server
```

Kiểm tra server đang hoạt động: `GET http://127.0.0.1:3000/health` → `{"status":"ok"}`.

## 4. Hướng dẫn sử dụng CLI Client

Xem danh sách toàn bộ lệnh:

```powershell
cargo run -p client -- --help
```

### Xác thực tài khoản

```powershell
# Đăng ký tài khoản mới
cargo run -p client -- register --username alice --password "StrongPassword123!"

# Đăng nhập (tự động lưu JWT vào ~/.invisible-ink/session.json)
cargo run -p client -- login --username alice --password "StrongPassword123!"
```

### Mã hóa & Quản lý ghi chú (AES-256-GCM Client-side)

```powershell
# Mã hóa file cục bộ (hỗ trợ .txt, .pdf, .docx...) và tải bản mã lên server
# Khóa AES 256-bit được lưu cục bộ tại ~/.invisible-ink/note_keys.json
cargo run -p client -- upload --file ./secret.pdf

# Liệt kê ghi chú đã tải lên
cargo run -p client -- list

# Tải về và giải mã bằng khóa cục bộ
cargo run -p client -- download --note-id <NOTE_ID> --out ./decrypted.pdf

# Xóa ghi chú trên server và xóa khóa cục bộ
cargo run -p client -- delete --note-id <NOTE_ID>
```

### Chia sẻ URL tạm thời (Zero-Knowledge `#key=...`)

```powershell
# Tạo link chia sẻ có hạn dùng (TTL), giới hạn lượt xem và tùy chọn yêu cầu đăng nhập
# Trả về URL dạng: http://127.0.0.1:3000/share/<token>#key=<base64url_aes_key>
cargo run -p client -- share --note-id <NOTE_ID> --expires-in-secs 3600 --max-views 3

# Tạo link bắt buộc người nhận phải đăng nhập
cargo run -p client -- share --note-id <NOTE_ID> --expires-in-secs 600 --max-views 1 --require-auth

# Tải và giải mã từ URL chia sẻ (fragment #key= được tách ở client, không gửi lên server)
cargo run -p client -- fetch-share --url "http://127.0.0.1:3000/share/<TOKEN>#key=<BASE64URL_KEY>" --out ./shared.pdf

# Hoặc truyền riêng --token và --key
cargo run -p client -- fetch-share --token <TOKEN> --key <BASE64URL_KEY> --out ./shared.pdf

# Thu hồi link chia sẻ ngay lập tức
cargo run -p client -- revoke --token <TOKEN>
```

### Chia sẻ đầu-cuối E2EE (X25519 + HKDF-SHA256 + AES-256-GCM)

`register` tự sinh cặp khóa X25519: khóa công khai gửi lên server, khóa bí mật lưu tại `identity_key.json` (quyền 600) trong thư mục dữ liệu cục bộ.

```powershell
# Bob in dấu vân tay khóa của mình rồi đọc cho Alice qua kênh khác (gặp mặt, gọi điện)
cargo run -p client -- --data-dir ./bob e2ee-fingerprint

# Alice bọc khóa của ghi chú cho Bob; sai dấu vân tay thì hủy, không gửi gì
cargo run -p client -- --data-dir ./alice e2ee-share --note-id <NOTE_ID> --recipient bob --fingerprint "<DẤU_VÂN_TAY_CỦA_BOB>"

# Bob mở hộp thư: tự mở khóa và giải mã, ghi tệp vào --out-dir (không ghi đè tệp đã có)
cargo run -p client -- --data-dir ./bob e2ee-inbox --out-dir ./inbox
```

> **Tùy chọn thư mục dữ liệu cục bộ:** Dùng cờ `--data-dir <PATH>` hoặc biến môi trường `INVISIBLE_INK_DIR` để tách phiên đăng nhập/khóa giữa nhiều tài khoản khi demo trên cùng một máy.

### Demo nhanh: Chạy thử & Truyền file giữa 2 người dùng

1. **Khởi động server** (Terminal 1):
   ```bash
   cp .env.example .env   # Đảm bảo SERVER_PEPPER và JWT_SECRET >= 32 byte
   cargo run -p server
   ```
   *(Nếu chạy qua mạng LAN cho máy khác kết nối vào, đặt `SERVER_ADDR=0.0.0.0:3000` trong `.env`; máy client thêm `--server http://<IP_MÁY_SERVER>:3000`.)*

2. **Đăng ký 2 tài khoản & upload file** (Terminal 2, dùng `--data-dir` riêng khi demo trên cùng 1 máy; có thể dùng `./target/debug/client` sau khi `cargo build` để chạy nhanh hơn `cargo run -p client --`):
   ```bash
   ./target/debug/client --data-dir /tmp/alice register --username alice --password "alice-pass-123"
   ./target/debug/client --data-dir /tmp/bob register --username bob --password "bob-pass-123"

   # Alice mã hóa AES-256-GCM và tải file lên (hỗ trợ .txt, .pdf, ảnh, .zip...)
   ./target/debug/client --data-dir /tmp/alice upload --file ./duong_dan_file.pdf
   ```
   *(Nếu shell đang bật biến môi trường proxy `HTTP_PROXY`/`HTTPS_PROXY`, thêm `env -u HTTP_PROXY -u HTTPS_PROXY -u http_proxy -u https_proxy` trước lệnh client để kết nối trực tiếp tới `127.0.0.1`.)*

3. **Truyền file theo 1 trong 2 cách:**
   - **Cách A — Link chia sẻ tạm thời (Zero-Knowledge `#key=...`):**
     ```bash
     # Alice tạo link (ví dụ hết hạn sau 3600s, tối đa 1 lượt xem)
     ./target/debug/client --data-dir /tmp/alice share --note-id <NOTE_ID> --expires-in-secs 3600 --max-views 1

     # Người nhận tải và giải mã từ URL nhận được
     ./target/debug/client --data-dir /tmp/bob fetch-share --url "http://127.0.0.1:3000/share/<TOKEN>#key=<AES_KEY>" --out ./file_nhan_duoc.pdf
     ```
   - **Cách B — Chia sẻ đầu-cuối (E2EE X25519):**
     ```bash
     # Bob lấy fingerprint khóa công khai để Alice đối chiếu
     ./target/debug/client --data-dir /tmp/bob e2ee-fingerprint

     # Alice gửi note cho Bob kèm fingerprint vừa nhận
     ./target/debug/client --data-dir /tmp/alice e2ee-share --note-id <NOTE_ID> --recipient bob --fingerprint "<FINGERPRINT_CUA_BOB>"

     # Bob mở inbox để tự động unwrap khóa và giải mã file
     ./target/debug/client --data-dir /tmp/bob e2ee-inbox --out-dir ./bob_inbox
     ```

## 5. Chạy Kiểm thử & Benchmark

### Chạy toàn bộ bộ test

```powershell
cargo test --workspace
```

### Chạy riêng từng module

```powershell
# Unit test AES-256-GCM (roundtrip text/binary, tamper test, Base64 URL-safe)
cargo test -p common aes::tests

# Test URL chia sẻ tạm thời (TTL, max_views, revoke, require_auth)
cargo test -p server routes::share::tests

# Test background task tự động dọn link hết hạn
cargo test -p server purge::tests

# Test parse URL fragment trên CLI client
cargo test -p client
```

### Kiểm thử đầy đủ và ma trận kịch bản

Thư mục `project_02_test/` chứa ma trận kịch bản cho 4 mảng (Auth, AES, URL, E2EE), kịch bản đầu-cuối qua CLI và script chạy toàn bộ (build, test, clippy, E2E), log ghi vào `project_02_test/logs/`:

```bash
bash project_02_test/run_all_tests.sh
```

### Chạy Benchmark AES-256-GCM (1 MB, 10 MB, 50 MB)

```powershell
cargo run -p common --example bench_aes --release
```

### Kiểm tra biên dịch bản Release

```powershell
cargo build --workspace --release
```
