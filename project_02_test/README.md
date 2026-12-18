# project_02_test — Kiểm thử Invisible Ink

Mã nguồn kiểm thử nằm cùng mã nguồn chương trình (`cargo test` cần như vậy). Thư mục này chứa
**ma trận kịch bản**, **script chạy toàn bộ** và **log kết quả**.

| Tệp | Nội dung |
|---|---|
| `run_all_tests.sh` | Chạy build, `cargo test`, `cargo clippy -D warnings`, rồi `e2e_cli.sh`; ghi log vào `logs/` |
| `run_all_tests.ps1` | Như trên cho Windows PowerShell (trừ E2E; chạy E2E bằng Git Bash) |
| `e2e_cli.sh` | Kịch bản đầu-cuối: chạy server thật + CLI của 3 người dùng alice, bob, eve |
| `logs/` | `environment.log`, `build.log`, `test.log`, `clippy.log`, `e2e_cli.log` của lần chạy gần nhất |

## Cách chạy

```bash
bash project_02_test/run_all_tests.sh        # macOS / Linux / Git Bash
```

```powershell
powershell -ExecutionPolicy Bypass -File project_02_test/run_all_tests.ps1   # Windows
```

Chỉ chạy test Rust: `cargo test --workspace`. Chạy riêng một mảng: `cargo test -p common e2ee`,
`cargo test -p server tests::e2ee`, `cargo test -p server routes::share`...

## Tổng hợp

| Loại | Số kịch bản | Kết quả |
|---|---|---|
| Unit test `common` (AES, E2EE) | 21 | 21/21 pass |
| Integration test `server` (HTTP thật, SQLite in-memory) | 23 | 23/23 pass |
| Unit test `client` | 6 | 6/6 pass |
| E2E qua CLI + server thật | 33 bước | 33/33 pass |
| `cargo clippy --workspace --all-targets -D warnings` | — | 0 warning |

Cột **Bằng chứng** dưới đây ghi tên test Rust (`crate › tên`) hoặc bước E2E (`E2E: ...`).

## Ma trận kịch bản

### 1. Xác thực và phân quyền (Auth)

| ID | Kịch bản | Kỳ vọng | Bằng chứng |
|---|---|---|---|
| A1 | `/health` không cần đăng nhập | 200 | server › `health_check_is_public` |
| A2 | Mật khẩu lưu dưới dạng Argon2id có salt riêng | Chuỗi `$argon2id$`, không chứa mật khẩu, 2 người cùng mật khẩu ra 2 hash khác nhau | server › `register_stores_only_salted_argon2id_hashes` |
| A3 | Đăng ký trùng tên / tên, mật khẩu, pubkey sai định dạng | 409 / 400 | server › `register_rejects_duplicates_and_bad_input`; E2E: trùng tên → 409 |
| A4 | Đăng nhập đúng / sai mật khẩu / tên không tồn tại | 200 + JWT / 401 / 401 | server › `login_checks_password`; E2E: sai mật khẩu → 401 |
| A5 | Route cần JWT khi thiếu token, token giả chữ ký, token hết hạn | 401 | server › `protected_routes_reject_missing_forged_and_expired_tokens` |
| A6 | Tra pubkey người dùng có / không tồn tại | 200 / 404 | server › `pubkey_lookup` |
| A7 | Người khác đọc, xoá note không phải của mình | 403, danh sách note rỗng | server › `notes_are_isolated_between_users`; E2E: eve tải note của alice → 403 |
| A8 | Lỗi của framework (sai route, sai method) | JSON `{ "error": ... }`, 404 / 405 | server › `framework_errors_use_the_json_format` |

### 2. Mã hoá AES-256-GCM tại client (AES)

| ID | Kịch bản | Kỳ vọng | Bằng chứng |
|---|---|---|---|
| B1 | Mã hoá rồi giải mã văn bản, nhị phân, dữ liệu rỗng | Trùng từng byte; bản mã dài hơn 16 byte (tag) | common › `test_encrypt_decrypt_text_roundtrip`, `..._binary_payload_roundtrip`, `..._empty_payload` |
| B2 | Mã hoá 2 lần cùng khoá, cùng nội dung | Nonce khác nhau, bản mã khác nhau | common › `test_unique_nonces_for_same_key_and_plaintext` |
| B3 | Sửa 1 bit bản mã / nonce, dùng sai khoá | Lỗi xác thực tag, không trả dữ liệu | common › `test_tampered_ciphertext_fails_auth_tag`, `test_tampered_nonce_fails_auth_tag`, `test_wrong_key_fails_auth_tag` |
| B4 | Khoá Base64 URL-safe không padding; khoá sai độ dài | Không có `= + /`; từ chối khoá ≠ 32 byte | common › `test_key_url_safe_base64_roundtrip_no_padding`, `test_invalid_key_length_rejected` |
| B5 | Upload rồi download qua server | Giải mã ra đúng tệp gốc | server › `notes_roundtrip_returns_exactly_what_was_uploaded`; E2E: văn bản và tệp nhị phân 300 KB |
| B6 | Server không thấy bản rõ | Cột `ciphertext` không chứa nội dung gốc | E2E: "DB không chứa bản rõ" |
| B7 | Tên tệp chứa đường dẫn; tệp lớn hơn 2 MB | 400; tệp lớn vẫn 201 | server › `upload_validates_filename_and_payload`, `upload_accepts_files_above_the_default_body_limit` |

### 3. Chia sẻ bằng URL tạm thời (URL)

| ID | Kịch bản | Kỳ vọng | Bằng chứng |
|---|---|---|---|
| C1 | Tạo link, mở đúng số lượt cho phép rồi vượt `max_views` | 201; 200 và giải mã đúng; lượt vượt → 410 | server › `test_share_zero_knowledge_roundtrip_and_max_views`; E2E: mở lần 2 → 410 |
| C2 | Link hết hạn | 410 "expired" | server › `test_share_expired_returns_410_gone` |
| C3 | Người khác tạo / thu hồi link cho note không phải của mình; chủ thu hồi | 403 / 403; 204 rồi mở → 410 "revoked" | server › `test_share_revocation_and_ownership_checks`; E2E: thu hồi → 410 |
| C4 | Link `require_auth` khi không / có JWT | 401 / 200 | server › `test_share_require_auth_enforced` |
| C5 | TTL ≤ 0, `max_views` ≤ 0, note không tồn tại | 400 / 400 / 404 | server › `test_share_validation_errors` |
| C6 | Khoá nằm trong fragment `#key=`, không gửi lên server | Tạo và tách URL đúng; thiếu fragment hoặc sai đường dẫn bị từ chối | client › `test_build_and_parse_share_url_roundtrip`, `test_parse_share_url_missing_fragment_fails`, `test_parse_share_url_invalid_path_fails` |
| C7 | Dọn link hết hạn chạy nền | Chỉ xoá link hết hạn | server › `test_purge_expired_share_links_removes_only_expired` |
| C8 | Xoá note | Link chia sẻ của note cũng bị xoá | server › `deleting_a_note_also_removes_its_share_links` |

### 4. Chia sẻ đầu-cuối X25519 (E2EE)

| ID | Kịch bản | Kỳ vọng | Bằng chứng |
|---|---|---|---|
| D1 | Alice bọc khoá note cho Bob, Bob mở | Ra đúng khoá | common › `alice_wraps_bob_unwraps` |
| D2 | Eve dùng khoá bí mật của mình mở gói gửi cho Bob | `DecryptionFailed` | common › `eve_cannot_unwrap_share_for_bob` |
| D3 | Sửa 1 bit gói khoá / khoá tạm `E` | Lỗi | common › `tampered_wrapped_key_fails`, `tampered_ephemeral_pubkey_fails` |
| D4 | Gán gói khoá của note này sang note khác (AAD = `note_id`) | `DecryptionFailed` | common › `wrapped_key_moved_to_other_note_fails` |
| D5 | Gói khoá sai độ dài | `InvalidKey` | common › `wrong_length_wrapped_key_rejected`, `wrapped_key_has_expected_length` |
| D6 | Pubkey người nhận toàn số 0 (bậc thấp) | Bị từ chối (`was_contributory`) | common › `all_zero_recipient_pubkey_is_rejected` |
| D7 | Mỗi lần chia sẻ dùng khoá tạm mới | `E` khác nhau giữa 2 lần | common › `each_wrap_uses_fresh_ephemeral_key` |
| D8 | Cặp khoá danh tính hợp lệ; lịch khoá AES được xoá khi drop | `B = b·G`; `Aes256: ZeroizeOnDrop` (kiểm tra lúc biên dịch) | common › `identity_keypair_public_matches_secret`, `aes_key_schedule_is_zeroized_on_drop` |
| D9 | Fingerprint ổn định, đổi 1 bit pubkey thì đổi hẳn; so khớp bỏ qua hoa/thường, dấu cách | — | common › `fingerprint_is_stable_and_sensitive_to_every_bit`; client › `fingerprint_comparison_ignores_case_and_spaces` |
| D10 | Toàn luồng qua HTTP với khoá thật | Bob giải mã đúng; inbox của Alice và người thứ ba rỗng | server › `alice_shares_and_bob_decrypts_from_inbox`; E2E: share → inbox |
| D11 | Không phải chủ note; note, người nhận không tồn tại; người nhận chưa có pubkey; tự chia sẻ | 403; 404; 404; 404; 400 — không lưu gì | server › `share_requires_owner_and_a_valid_recipient`; E2E: tự share → 400, ghost → 404 |
| D12 | Khoá tạm ≠ 32 B, gói khoá ≠ 48 B, nonce ≠ 12 B, Base64 hỏng | 400 | server › `share_rejects_malformed_key_material` |
| D13 | Gọi `/e2ee/*` không có JWT | 401 | server › `e2ee_routes_require_auth` |
| D14 | Chia sẻ cùng note 2 lần; xoá note | Inbox có 2 mục; xoá note → inbox rỗng | server › `sharing_twice_is_allowed_and_deleting_the_note_clears_the_inbox`; E2E: cascade |
| D15 | Fingerprint không khớp (giả lập server tráo khoá) | CLI huỷ, không gửi gì | E2E: "fingerprint sai → huỷ" |
| D16 | Có JWT của Bob nhưng không có khoá X25519 của Bob | Không mở được inbox | E2E: "eve có JWT của bob..." |
| D17 | Tên tệp do người gửi đặt chứa `../`; tệp trùng tên | Chỉ lấy phần tên; tạo `tên (1).ext`, không ghi đè | client › `write_new_file_strips_paths_and_never_overwrites`; E2E: `memo (1).txt` |
| D18 | Khoá bí mật lưu trên đĩa | `identity_key.json` quyền 600, mỗi tài khoản một mục | client › `identity_keys_roundtrip_per_user_with_private_permissions`; E2E: quyền 600 |
| D19 | Server chỉ lưu dữ liệu đã bọc | `e2ee_shares`: gói khoá 48 B, nonce 12 B, không có khoá note | E2E: "DB e2ee_shares" |
