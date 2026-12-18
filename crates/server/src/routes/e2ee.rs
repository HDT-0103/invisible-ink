//! End-to-End Encrypted (E2EE) note sharing routes (Owner: Person 3). Both need `AuthUser`.
//!
//! - `POST /e2ee/share`: lưu khóa note đã được Alice bọc cho Bob (`E2eeShareRequest`) → `201 { share_id }`.
//! - `GET /e2ee/inbox`: trả các share gửi tới người đang đăng nhập (`Vec<E2eeInboxItem>`).
//!
//! Server chỉ kiểm tra **hình thức** (độ dài, quyền sở hữu, người nhận có tồn tại). Nó không
//! thể kiểm tra `wrapped` có mở ra đúng khóa hay không vì không có khóa bí mật của Bob —
//! đó chính là zero-knowledge. Bọc sai thì Bob sẽ thấy lỗi lúc unwrap ở client.

use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use common::{
    aes::{decode_nonce_standard, decode_standard, encode_standard},
    dto::{E2eeInboxItem, E2eeShareRequest},
    e2ee::{WRAPPED_KEY_SIZE, X25519_KEY_SIZE},
};
use serde_json::{json, Value};
use uuid::Uuid;

use crate::{
    error::{api_error, internal_error, ApiError},
    middleware::AuthUser,
    routes::notes::require_owner,
    AppState,
};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/e2ee/share", post(create_e2ee_share))
        .route("/e2ee/inbox", get(get_e2ee_inbox))
}

/// Tìm người nhận và trả về `recipient_id` của họ.
///
/// BÀI CỦA NGƯỜI 3 (~20 dòng). Yêu cầu:
/// 1. Truy vấn `SELECT id, x25519_pubkey FROM users WHERE username = ?` với `username`.
///    Gợi ý: `sqlx::query_as::<_, (String, String)>(...)...fetch_optional(&state.db).await`,
///    lỗi DB → `.map_err(internal_error)?` (xem `require_owner` trong `notes.rs` làm mẫu).
/// 2. Không có dòng nào → `404` "recipient not found".
/// 3. `x25519_pubkey` rỗng (tài khoản đăng ký không kèm pubkey) → `404`
///    "recipient has no X25519 public key". Vì sao 404 chứ không phải 400? Vì với người gửi,
///    "chưa có pubkey" nghĩa là *không tìm thấy nơi để gửi tới*, request của họ không sai.
/// 4. `id` của người nhận trùng `auth.user_id` → `400` "cannot share a note with yourself".
/// 5. Trả `Ok(id)`.
///
/// Dùng `api_error(StatusCode::..., "...")` để tạo lỗi, giống các route khác.
async fn find_recipient(
    state: &AppState,
    auth: &AuthUser,
    username: &str,
) -> Result<String, ApiError> {
    let row = sqlx::query_as::<_, (String, String)>(
        "SELECT id, x25519_pubkey FROM users WHERE username = ?",
    )
    .bind(username)
    .fetch_optional(&state.db)
    .await
    .map_err(internal_error)?;

    let (id, pubkey) =
        row.ok_or_else(|| api_error(StatusCode::NOT_FOUND, "recipient not found"))?;

    if pubkey.is_empty() {
        return Err(api_error(
            StatusCode::NOT_FOUND,
            "recipient has no X25519 public key",
        ));
    }
    if id == auth.user_id {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "cannot share a note with yourself",
        ));
    }
    Ok(id)
}

/// Decode Base64 và kiểm tra đúng `N` byte. Sai → `400` với `msg`.
fn decode_exact<const N: usize>(b64: &str, msg: &str) -> Result<[u8; N], ApiError> {
    decode_standard(b64)
        .ok()
        .and_then(|bytes| <[u8; N]>::try_from(bytes).ok())
        .ok_or_else(|| api_error(StatusCode::BAD_REQUEST, msg))
}

async fn create_e2ee_share(
    auth: AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<E2eeShareRequest>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    // Bước 2: kiểm tra hình thức TRƯỚC khi đụng tới DB — rẻ, và không lưu rác.
    let ephemeral_pubkey: [u8; X25519_KEY_SIZE] = decode_exact(
        &payload.ephemeral_pubkey,
        "ephemeral_pubkey must be base64 of 32 bytes",
    )?;
    let wrapped: [u8; WRAPPED_KEY_SIZE] = decode_exact(
        &payload.encrypted_note_key_b64,
        "encrypted_note_key_b64 must be base64 of 48 bytes",
    )?;
    let key_nonce = decode_nonce_standard(&payload.key_nonce_b64).map_err(|_| {
        api_error(
            StatusCode::BAD_REQUEST,
            "key_nonce_b64 must be base64 of 12 bytes",
        )
    })?;

    // Bước 3: 404 nếu note không tồn tại, 403 nếu không phải của người gọi (hàm của Người 1).
    require_owner(&state, &auth, &payload.note_id).await?;

    // Bước 4 + 5: phần của Người 3.
    let recipient_id = find_recipient(&state, &auth, &payload.recipient_username).await?;

    // Cho phép share cùng note cho cùng người nhiều lần (quyết định 3): mỗi lần một dòng mới.
    let share_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO e2ee_shares
           (id, note_id, sender_id, recipient_id, ephemeral_pubkey, encrypted_note_key,
            key_nonce, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&share_id)
    .bind(&payload.note_id)
    .bind(&auth.user_id)
    .bind(&recipient_id)
    // Lưu lại bản Base64 chuẩn hóa từ byte đã decode, không lưu nguyên chuỗi client gửi.
    .bind(encode_standard(&ephemeral_pubkey))
    .bind(&wrapped[..])
    .bind(&key_nonce[..])
    .bind(Utc::now().timestamp())
    .execute(&state.db)
    .await
    .map_err(internal_error)?;

    tracing::info!(sender = %auth.username, recipient = %payload.recipient_username,
        note_id = %payload.note_id, "e2ee share created");
    Ok((StatusCode::CREATED, Json(json!({ "share_id": share_id }))))
}

/// Một dòng của inbox đúng thứ tự cột trong câu SELECT bên dưới.
type InboxRow = (
    String,  // share id
    String,  // note id
    String,  // filename
    String,  // sender username
    String,  // ephemeral pubkey (Base64)
    Vec<u8>, // wrapped note key
    Vec<u8>, // key nonce
    Vec<u8>, // note ciphertext
    Vec<u8>, // note nonce
    i64,     // created_at
);

async fn get_e2ee_inbox(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Vec<E2eeInboxItem>>, ApiError> {
    // Lọc theo recipient_id lấy từ JWT, không từ tham số client gửi → không ai đọc được
    // inbox của người khác. Bob nhận luôn ciphertext ở đây vì `/notes/{id}` chỉ dành cho chủ note.
    let rows: Vec<InboxRow> = sqlx::query_as(
        "SELECT s.id, s.note_id, n.filename, u.username, s.ephemeral_pubkey,
                s.encrypted_note_key, s.key_nonce, n.ciphertext, n.nonce, s.created_at
         FROM e2ee_shares s
         JOIN notes n ON n.id = s.note_id
         JOIN users u ON u.id = s.sender_id
         WHERE s.recipient_id = ?
         ORDER BY s.created_at DESC, s.id",
    )
    .bind(&auth.user_id)
    .fetch_all(&state.db)
    .await
    .map_err(internal_error)?;

    let items = rows
        .into_iter()
        .map(
            |(share_id, note_id, filename, sender, eph, wrapped, key_nonce, ct, nonce, at)| {
                E2eeInboxItem {
                    share_id,
                    note_id,
                    filename,
                    sender_username: sender,
                    ephemeral_pubkey: eph,
                    encrypted_note_key_b64: encode_standard(&wrapped),
                    key_nonce_b64: encode_standard(&key_nonce),
                    ciphertext_b64: encode_standard(&ct),
                    note_nonce_b64: encode_standard(&nonce),
                    created_at: at,
                }
            },
        )
        .collect();
    Ok(Json(items))
}
