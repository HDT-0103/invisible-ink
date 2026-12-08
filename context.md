# Invisible Ink — Project Context & Progress Tracker

> **Mục đích:** File ngữ cảnh dùng chung cho cả nhóm (commit ở thư mục gốc ngay đầu Sprint 1) để thống nhất phiên bản crate, cấu trúc thư mục, API Contract, quy chuẩn bảo mật và **cập nhật tiến độ các phần đã hoàn thành** xuyên suốt đồ án Lab 02.

---

## 1. Thông tin nhóm & Phân công (3 Thành viên)

| Vai trò | Họ và tên | MSSV | Nhánh Git | Trụ cột phụ trách |
| :--- | :--- | :--- | :--- | :--- |
| **Người 1** (Backend & Auth Lead) | Nguyễn Khánh Toàn | 24127252 | `feat/auth` | Cargo Workspace, Axum, SQLite (`sqlx`), Argon2id + Salt/Pepper, JWT Middleware, CRUD Notes & Pubkey API, chuẩn hóa lỗi JSON |
| **Người 2** (Client Crypto & URL Lead) | Phạm Nguyễn Thanh Tùng | 24127260 | `feat/aes-url` | Module AES-256-GCM (`common/src/aes.rs`), CLI (`clap`) + HTTP Client (`reqwest`), URL Share (`#key=`), Auto-purge task, Benchmark |
| **Người 3** (E2EE & Security QA Lead) | Hồ Đình Trí | 24127254 | `feat/e2ee` | Module X25519 + ECDH + HKDF-SHA256 (`common/src/e2ee.rs`), `zeroize`, API & CLI E2EE (`share`/`inbox`), QA & đóng gói ZIP |

- **Luồng nhánh Git:** `feat/*` → Pull Request vào `dev` (cuối mỗi Sprint) → `main` (bản ổn định để nộp).
- **Quy tắc merge:** Chạy `cargo check && cargo test` pass 100% trước khi tạo PR vào `dev`.

---

## 2. Cấu trúc thư mục Workspace

```text
invisible-ink/
├── Cargo.toml                  # Workspace root + workspace.dependencies
├── context.md                  # File ngữ cảnh & tiến độ dùng chung (file này)
├── .env.example                # Mẫu biến môi trường (DATABASE_URL, SERVER_PEPPER, JWT_SECRET, SERVER_ADDR)
├── migrations/
│   └── 0001_init.sql           # Schema SQLite (users, notes, share_links, e2ee_shares)
└── crates/
    ├── common/                 # Thư viện dùng chung
    │   └── src/
    │       ├── lib.rs
    │       ├── dto.rs          # Toàn bộ Request/Response DTOs & ApiErrorResponse
    │       ├── error.rs        # CommonError (thiserror)
    │       ├── aes.rs          # AES-256-GCM (Người 2)
    │       └── e2ee.rs         # X25519 + HKDF-SHA256 + Zeroize (Người 3)
    ├── server/                 # Axum REST Server
    │   └── src/
    │       ├── main.rs         # Entrypoint, SqlitePool, migration, AppState
    │       ├── config.rs       # Load .env (Config::from_env)
    │       ├── middleware.rs   # AuthUser JWT extractor (Người 1)
    │       └── routes/
    │           ├── mod.rs      # create_router + /health
    │           ├── auth.rs     # /auth/register, /auth/login, /users/{username}/pubkey (Người 1)
    │           ├── notes.rs    # /notes CRUD (Người 1)
    │           ├── share.rs    # /notes/{id}/share, /share/{token} (Người 2)
    │           └── e2ee.rs     # /e2ee/share, /e2ee/inbox (Người 3)
    └── client/                 # CLI Client (clap + reqwest)
        └── src/
            ├── main.rs         # Khung subcommands CLI
            └── api.rs          # HTTP Client gọi Server
```

---

## 3. Phiên bản Công cụ & Crate đã chốt (`Cargo.toml`)

- **Rust Edition:** `2021` (Workspace version `0.1.0`)
- **Async & Web:** `tokio = "1"` (`full`), `axum = "0.8"`, `tower-http = "0.6"` (`cors`, `trace`), `reqwest = "0.12"` (`json`)
- **Database:** `sqlx = "0.8"` (`runtime-tokio`, `sqlite`, `migrate`)
- **CLI & Config:** `clap = "4"` (`derive`), `dotenvy = "0.15"`
- **Cryptography (Modern, Audited ONLY):**
  - `aes-gcm = "0.10"` (AES-256-GCM, Nonce 96-bit / 12 bytes, Tag 128-bit)
  - `argon2 = "0.5"` (Argon2id + random salt `OsRng` + `SERVER_PEPPER`)
  - `jsonwebtoken = "9"` (JWT HS256 có `exp`)
  - `x25519-dalek = "2"` (`static_secrets`), `hkdf = "0.12"`, `sha2 = "0.10"`
  - `zeroize = "1"` (`derive`)
  - `rand = "0.8"` (`OsRng`)
- **Utilities:** `serde = "1"`, `serde_json = "1"`, `base64 = "0.22"`, `chrono = "0.4"`, `url = "2"`, `uuid = "1"` (`v4`), `thiserror = "2"`, `anyhow = "1"`, `tracing = "0.1"`, `tracing-subscriber = "0.3"`

---

## 4. Quy chuẩn Bảo mật & Thiết kế Bắt buộc

1. **Zero-Knowledge Server:** Server chỉ lưu `ciphertext` (BLOB), `nonce` (12 bytes BLOB), `x25519_pubkey` và metadata. Tuyệt đối không gửi hoặc lưu plaintext hay khóa giải mã AES lên server.
2. **Mật khẩu:** Lưu chuỗi PHC Argon2id (đã kèm salt ngẫu nhiên từ `OsRng`) kết hợp `SERVER_PEPPER` từ `.env`. Không lưu plaintext.
3. **URL Sharing:** Khóa AES đặt sau dấu `#` (`http://<host>:<port>/share/<token>#key=<base64url_aes_key>`). Dùng `URL_SAFE_NO_PAD` cho khóa trên URL và Standard Base64 cho JSON.
4. **Timestamp:** Thống nhất dùng UTC Unix Timestamp (`i64`, giây) qua `chrono::Utc::now().timestamp()`.
5. **Định dạng lỗi API:** Mọi lỗi trả về JSON `{ "error": "<mô tả ngắn gọn>" }` (`ApiErrorResponse`) kèm đúng HTTP Status Code (`400`, `401`, `403`, `404`, `409`, `410`).
6. **Chống IDOR & Giới hạn Body:** Các endpoint `/notes/{id}` phải kiểm tra `note.owner_id == auth.user_id` (`403` nếu sai chủ). Cần cấu hình `DefaultBodyLimit` trên server đủ lớn cho file benchmark 10MB–50MB.
7. **Quy định Báo cáo:** Không dán mã nguồn vào báo cáo PDF; dùng Sơ đồ kiến trúc & Sequence Diagram; ghi rõ version `rustc`, `cargo` và các crate.

---

## 5. Nhật ký Tiến độ (Progress Tracker)

> **Quy ước cập nhật:** Mỗi khi hoàn thành một task/tính năng, đánh dấu `[x]` và ghi ngắn gọn ngày/commit/ghi chú bên dưới.

### Sprint 1 — Khởi tạo & Nền tảng
- [x] **T1.1 (Khởi tạo Workspace & DB — Commit `4b1f2a9`):**
  - Tạo Cargo Workspace (`common`, `server`, `client`) và khóa phiên bản crate trong `Cargo.toml`.
  - Khai báo toàn bộ DTOs chuẩn trong `crates/common/src/dto.rs` và `CommonError` trong `crates/common/src/error.rs`.
  - Tạo `migrations/0001_init.sql` (4 bảng `users`, `notes`, `share_links`, `e2ee_shares` với `PRAGMA foreign_keys = ON`).
  - Dựng `crates/server/src/main.rs` (kết nối `SqlitePool`, chạy migration tự động, `AppState`), `config.rs`, route stub và `/health`.
  - Dựng khung CLI `clap` trong `crates/client/src/main.rs` và `api.rs`.
  - *Lưu ý cần hoàn thiện thêm ở T1.1/T1.4:* Ping DB thật trong `/health`, đồng bộ tiền tố `/api` (nếu dùng theo API Contract), và cấu hình `DefaultBodyLimit`.
- [ ] **T1.2 (Người 1 — Auth & JWT):** `AppError`, `POST /auth/register` (Argon2id + `OsRng` salt + `SERVER_PEPPER`), `POST /auth/login` (JWT HS256), `AuthUser` extractor trong `middleware.rs`.
- [ ] **T2.1 (Người 2 — AES-256-GCM):** Hoàn thiện `encrypt_note` & `decrypt_note` trong `crates/common/src/aes.rs` + unit test.
- [ ] **T2.2 (Người 2 — CLI & HTTP Client):** Nối `crates/client` gọi API server qua `reqwest`.
- [ ] **T3.1 (Người 3 — X25519 + HKDF):** Hoàn thiện `crates/common/src/e2ee.rs` + unit test.
- [ ] **T3.2 (Người 3 — Zeroize):** Tích hợp `Zeroizing` / `ZeroizeOnDrop` cho toàn bộ khóa nhạy cảm.

### Sprint 2 — Nghiệp vụ & Tích hợp
- [ ] **T1.3 (Người 1):** `POST /notes`, `GET /notes`, `GET /notes/{id}`, `DELETE /notes/{id}` (anti-IDOR), `GET /users/{username}/pubkey`.
- [ ] **T1.4 (Người 1):** Chuẩn hóa `AppError` toàn server, cấu hình `DefaultBodyLimit`, ghép router `share` & `e2ee`.
- [ ] **T2.3 (Người 2):** API & CLI chia sẻ URL tạm thời (`#key=`).
- [ ] **T2.4 (Người 2):** Background task `tokio::spawn` dọn dẹp link quá hạn.
- [ ] **T3.3 (Người 3):** API & CLI chia sẻ E2EE (`share` / `inbox`) + lưu private key cục bộ.

### Sprint 3 — Kiểm thử, Benchmark & Báo cáo
- [ ] **T1.5 (Người 1):** Integration test Auth & Notes + Sơ đồ kiến trúc tổng & Auth + Báo cáo Phần 1.
- [ ] **T2.5 (Người 2):** Integration test AES & URL + Benchmark 1MB/10MB/50MB + Sơ đồ URL + Báo cáo Phần 2.
- [ ] **T3.4 & T3.5 (Người 3):** Integration test E2EE + `project_02_test/` + Sơ đồ E2EE + Ghép báo cáo PDF & đóng gói `<MSSV1-MSSV2-MSSV3>.zip`.
