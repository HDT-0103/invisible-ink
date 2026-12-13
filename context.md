# Project Context — Invisible Ink (Lab 02 Rust)

File này dùng chung cho cả nhóm để đồng bộ kiến trúc, quy ước kỹ thuật, trạng thái tiến độ và các điểm tích hợp giữa 3 thành viên.

---

## 1. Quy chuẩn kỹ thuật chung (Đã khóa trên nhánh `dev`)

- **Kiến trúc:** Zero-Knowledge Client-Server (Cargo Workspace gồm `crates/common`, `crates/server`, `crates/client`).
- **Môi trường đã kiểm chứng:** `rustc 1.100.1` / `cargo 1.100.1`.
- **Phiên bản crate chính (khai báo tập trung tại `Cargo.toml` gốc):**
  - Web & Async: `axum 0.8`, `tokio 1`, `tower-http 0.6`, `reqwest 0.12`
  - Database & CLI: `sqlx 0.8` (SQLite), `clap 4` (`derive`), `dotenvy 0.15`
  - Cryptography: `aes-gcm 0.10`, `argon2 0.5`, `jsonwebtoken 9`, `x25519-dalek 2`, `hkdf 0.12`, `sha2 0.10`, `zeroize 1`, `rand 0.8`
  - Utilities: `serde 1`, `serde_json 1`, `base64 0.22`, `chrono 0.4`, `url 2`, `uuid 1`, `thiserror 2`, `anyhow 1`, `tracing 0.1`
- **Quy ước dữ liệu:**
  - **Encoding:** Standard Base64 (`STANDARD`) cho `ciphertext_b64` / `nonce_b64` trong JSON; URL-safe Base64 không padding (`URL_SAFE_NO_PAD`) cho khóa trên URL fragment và `share_token`.
  - **Timestamp:** UTC Unix Timestamp (`i64`, giây) qua `chrono::Utc::now().timestamp()`.
  - **URL chia sẻ:** `http://<host>:<port>/share/<share_token>#key=<base64url_aes_key>` (fragment `#key=` chỉ xử lý ở client, tuyệt đối không gửi lên server).
  - **Route prefix hiện tại trong `crates/server/src/routes`:** Không dùng `/api` (`/health`, `/auth/register`, `/auth/login`, `/users/{username}/pubkey`, `/notes`, `/notes/{id}`, `/notes/{id}/share`, `/share/{token}`, `/e2ee/share`, `/e2ee/inbox`).
  - **Lỗi API JSON:** Thống nhất `{ "error": "<mô tả ngắn gọn>" }` (`common::dto::ApiErrorResponse`) kèm HTTP Status chuẩn (`400`, `401`, `403`, `404`, `409`, `410 Gone`).

---

## 2. Phần việc Người 2 đã hoàn thành (Commit `2900653` trên nhánh `dev`)

### T2.1 — Module mã hóa AES-256-GCM (`crates/common/src/aes.rs`)
- `generate_key() -> Zeroizing<[u8; 32]>` và `generate_nonce() -> [u8; 12]` dùng `OsRng`.
- `encrypt_note` & `decrypt_note` dùng `aes_gcm::Aes256Gcm` (AEAD tag 128-bit), hỗ trợ dữ liệu nhị phân (`.txt`, `.pdf`, `.docx`...).
- Các hàm tiện ích Base64 dùng chung cho cả `client` và `server`:
  - `encode_key_url_safe`, `decode_key_url_safe`, `encode_url_safe` (`URL_SAFE_NO_PAD`)
  - `encode_standard`, `decode_standard`, `decode_nonce_standard` (`STANDARD`)
- Đã có **9 unit tests** (roundtrip text/binary/empty, nonce duy nhất, tamper test sửa 1 bit ciphertext/nonce/sai khóa, kiểm tra Base64 URL-safe).

### T2.2 — HTTP Client, Lưu trữ cục bộ & CLI (`crates/client/`)
- **`crates/client/src/api.rs` (`ApiClient`):** Đã cài đặt đầy đủ toàn bộ 12 phương thức `reqwest` cho mọi endpoint của cả 3 thành viên (`register`, `login`, `get_pubkey`, `upload_note`, `list_notes`, `download_note`, `delete_note`, `create_share`, `revoke_share`, `fetch_share`, `e2ee_share`, `e2ee_inbox`) kèm parse `ApiErrorResponse`.
- **`crates/client/src/storage.rs` (`LocalStore`):** Lưu `session.json` (JWT) và `note_keys.json` (map `note_id -> base64url_aes_key`) tại `~/.invisible-ink` (có thể ghi đè bằng `--data-dir` hoặc biến môi trường `INVISIBLE_INK_DIR` khi test nhiều tài khoản trên cùng 1 máy).
- **`crates/client/src/main.rs`:**
  - Hoàn thiện các lệnh CLI: `register`, `login`, `upload`, `list`, `download`, `delete`, `share`, `revoke`, `fetch-share`.
  - Hỗ trợ `fetch-share` qua cả `--url "http://.../share/<token>#key=..."` (dùng crate `url` tách fragment cục bộ, không gửi khóa lên server) lẫn `--token ... --key ...`.
  - Đã có **3 unit tests** cho `build_share_url` và `parse_share_url`.

### T2.3 — API Chia sẻ URL tạm thời (`crates/server/src/routes/share.rs`)
- `POST /notes/{id}/share` (cần `AuthUser`): Kiểm tra `expires_in_secs > 0`, `max_views > 0` (`400`), kiểm tra tồn tại (`404`) & quyền sở hữu `notes.owner_id` (`403`), sinh token 24 bytes `OsRng` URL-safe, lưu `share_links` (`201 Created`).
- `DELETE /share/{token}` (cần `AuthUser`): Kiểm tra chủ sở hữu qua JOIN `share_links` + `notes`, cập nhật `revoked = 1` (`204 No Content`).
- `GET /share/{token}` (dùng `OptionalAuthUser`):
  - Kiểm tra chặt: `404` nếu không tồn tại; `410 Gone` nếu đã `revoked`, hết hạn (`expires_at <= now`), hoặc hết lượt (`current_views >= max_views`); `401 Unauthorized` nếu `require_auth = true` mà thiếu/sai JWT.
  - Tăng `current_views` nguyên tử bằng `UPDATE share_links SET current_views = current_views + 1 WHERE token = ? AND revoked = 0 AND expires_at > ? AND current_views < max_views` để chống race condition.
- Đã có **5 integration tests** trên SQLite in-memory.

### T2.4 — Background Task tự động dọn link quá hạn (`crates/server/src/purge.rs` & `crates/server/src/main.rs`)
- `purge_expired_share_links(&SqlitePool)` xóa các dòng `share_links` có `expires_at <= now`.
- `spawn_purge_task(pool, Duration::from_secs(60))` đã được gắn vào `crates/server/src/main.rs` ngay sau bước chạy migration.
- Đã có **1 integration test** xác nhận chỉ xóa link hết hạn và giữ nguyên link còn hạn.

### T2.5 — Benchmark AES-256-GCM & Tài liệu chạy thử
- **`crates/common/examples/bench_aes.rs`:** Đo thời gian (ms) và tốc độ (MB/s) cho file 1 MB, 10 MB, 50 MB.
- **`README.md`:** Hướng dẫn cài đặt môi trường, cấu hình `.env`, chạy server, dùng CLI và chạy test/benchmark.

---

## 3. Lưu ý tích hợp cho Người 1 & Người 3

### Dành cho Người 1 (Backend & Auth Lead)
- **`middleware.rs` (`AuthUser`):** `share.rs` định nghĩa sẵn `OptionalAuthUser` tự động gọi `AuthUser::from_request_parts` khi request có header `Authorization`. Người 1 chỉ cần cài đúng `FromRequestParts<AppState> for AuthUser` trả về `401 Unauthorized` khi token sai/hết hạn là toàn bộ route `share` (kể cả `require_auth = true`) sẽ tự động chạy thông mà **không cần sửa `share.rs`**.
- **`notes.rs`:** Khi cài `POST /notes` và `GET /notes/{id}`, có thể tái sử dụng trực tiếp `common::aes::{encode_standard, decode_standard, decode_nonce_standard}` để thống nhất chuẩn Base64.
- **`server/src/main.rs`:** Đã gắn sẵn `purge::spawn_purge_task`, khi merge tránh làm mất dòng khởi chạy này.

### Dành cho Người 3 (E2EE & Security QA Lead)
- **`crates/client/src/api.rs`:** Đã cài sẵn `get_pubkey`, `e2ee_share`, `e2ee_inbox` — Người 3 có thể gọi trực tiếp từ CLI.
- **`crates/client/src/main.rs`:**
  - Lệnh `Register` hiện nhận tạm `--pubkey` mặc định rỗng; khi hoàn thiện `common::e2ee::generate_identity_keypair()`, Người 3 chỉ cần sinh cặp khóa X25519 tại đây, lưu Private Key vào thư mục của `LocalStore` (ví dụ `identity_key.json`) và gửi Public Key lên server.
  - Lệnh `E2eeShare` và `E2eeInbox` đang để sẵn nhánh `match` chờ Người 3 nối logic `wrap_note_key_for_recipient` / `unwrap_note_key` và lấy khóa ghi chú từ `store.load_note_key(&note_id)`.
- **`crates/common/src/aes.rs`:** `generate_key()` và `decode_key_url_safe()` đã bọc `Zeroizing<[u8; 32]>`.

---

## 3b. Phần việc Người 1 (T1.1–T1.5, nhánh `feat/auth`)

- Auth: `POST /auth/register`, `POST /auth/login` (Argon2id + pepper, JWT HS256 hạn 1 giờ), extractor `AuthUser`, `GET /users/{username}/pubkey`.
- Notes: upload, list, download, delete; không tồn tại `404`, không phải chủ `403`. `POST /notes` trả `201`.
- `GET /notes` trả thêm `active_shares` (số link chưa thu hồi, chưa hết hạn, còn lượt xem); lệnh CLI `list` hiện cột `ACTIVE SHARES`.
- Lỗi: `server/src/error.rs` (`ApiError`, `api_error`, `internal_error`); router tự đổi lỗi mặc định của Axum sang JSON.
- Test: `server/src/tests.rs`. Phần báo cáo: `docs/bao_cao_phan_1_tong_quan_thiet_ke.md`.

**Cần lưu ý:**
- Cả nhóm: `SERVER_PEPPER`, `JWT_SECRET` phải từ 32 byte. Mật khẩu từ 8 byte.
- Người 3: `x25519_public_key` là Base64 `STANDARD` của 32 byte; để rỗng vẫn đăng ký được nhưng tra pubkey sẽ `404`. `POST /e2ee/share` cần tự kiểm tra chủ sở hữu note. Body mặc định tối đa 2 MB.
- Người 2: server đã chặn tên tệp chứa đường dẫn, nhưng client vẫn nên chỉ lấy `file_name()` trước khi ghi (phòng server độc hại), và hiện ghi đè tệp trùng tên.
- Còn tồn tại: `cargo build` báo 3 warning "unused dependency" ở `common` (`hkdf`, `sha2`, `x25519-dalek`, chờ E2EE dùng tới); `cargo clippy` báo 1 warning `type_complexity` ở `common/src/e2ee.rs`. `Cargo.lock` đang bị `.gitignore`, nên commit để bản nộp build đúng phiên bản.

---

## 4. Trạng thái kiểm thử hiện tại

Chạy `cargo test --workspace` trên nhánh `feat/auth`:
- `common`: **9/9 passed**
- `server`: **19/19 passed**
- `client`: **3/3 passed**
- Tổng: **31/31 passed** (0 failed).

Số liệu benchmark thực nghiệm (`cargo run -p common --example bench_aes --release`, `rustc 1.100.1`, CPU Intel Core i5-12450HX):

| Dung lượng | Enc Time (ms) | Enc Speed (MB/s) | Dec Time (ms) | Dec Speed (MB/s) |
| :--- | :---: | :---: | :---: | :---: |
| 1 MB | 1.94 | 515.37 | 2.23 | 449.38 |
| 10 MB | 13.26 | 754.16 | 17.10 | 584.78 |
| 50 MB | 86.23 | 579.83 | 81.72 | 611.87 |
