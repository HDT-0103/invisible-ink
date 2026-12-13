//! Encrypted notes CRUD routes (Owner: Person 1). All protected by `AuthUser`.
//!
//! The server only ever sees ciphertext and nonce; it never receives the AES key.

use axum::{
    extract::{DefaultBodyLimit, Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use common::{
    aes::{decode_nonce_standard, decode_standard, encode_standard},
    dto::{NoteDownloadResponse, NoteSummary, UploadNoteRequest, UploadNoteResponse},
};
use uuid::Uuid;

use crate::{
    error::{api_error, internal_error, ApiError},
    middleware::AuthUser,
    AppState,
};

/// Axum's default limit is 2 MB; this fits a 50 MB file after Base64 expansion.
const MAX_UPLOAD_BODY: usize = 80 * 1024 * 1024;
/// Size of the AES-GCM authentication tag appended to every ciphertext.
const GCM_TAG_LEN: usize = 16;
const MAX_FILENAME_LEN: usize = 255;

pub fn router() -> Router<AppState> {
    Router::new()
        .route(
            "/notes",
            post(upload_note)
                .layer(DefaultBodyLimit::max(MAX_UPLOAD_BODY))
                .get(list_notes),
        )
        .route("/notes/{id}", get(download_note).delete(delete_note))
}

/// The filename is later used by the client as an output path, so it must be a bare name.
fn is_safe_filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_FILENAME_LEN
        && name != "."
        && name != ".."
        && !name
            .chars()
            .any(|c| c.is_control() || matches!(c, '/' | '\\' | ':'))
}

/// 404 if the note does not exist, 403 if it belongs to someone else.
async fn require_owner(state: &AppState, auth: &AuthUser, note_id: &str) -> Result<(), ApiError> {
    let (owner_id,): (String,) = sqlx::query_as("SELECT owner_id FROM notes WHERE id = ?")
        .bind(note_id)
        .fetch_optional(&state.db)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "note not found"))?;

    if owner_id != auth.user_id {
        tracing::warn!(user = %auth.username, note_id, "denied access to another user's note");
        return Err(api_error(StatusCode::FORBIDDEN, "you do not own this note"));
    }
    Ok(())
}

async fn upload_note(
    auth: AuthUser,
    State(state): State<AppState>,
    Json(payload): Json<UploadNoteRequest>,
) -> Result<(StatusCode, Json<UploadNoteResponse>), ApiError> {
    let bad = |msg: &str| api_error(StatusCode::BAD_REQUEST, msg);

    if !is_safe_filename(&payload.filename) {
        return Err(bad("invalid filename"));
    }
    let nonce = decode_nonce_standard(&payload.nonce_b64)
        .map_err(|_| bad("nonce_b64 must be base64 of 12 bytes"))?;
    let ciphertext = decode_standard(&payload.ciphertext_b64)
        .map_err(|_| bad("ciphertext_b64 is not valid base64"))?;
    if ciphertext.len() < GCM_TAG_LEN {
        return Err(bad("ciphertext is shorter than the AES-GCM tag"));
    }

    let note_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO notes (id, owner_id, filename, ciphertext, nonce, created_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(&note_id)
    .bind(&auth.user_id)
    .bind(&payload.filename)
    .bind(&ciphertext)
    .bind(&nonce[..])
    .bind(Utc::now().timestamp())
    .execute(&state.db)
    .await
    .map_err(internal_error)?;

    Ok((StatusCode::CREATED, Json(UploadNoteResponse { note_id })))
}

async fn list_notes(
    auth: AuthUser,
    State(state): State<AppState>,
) -> Result<Json<Vec<NoteSummary>>, ApiError> {
    // "Active" uses the same conditions that GET /share/{token} enforces.
    let rows: Vec<(String, String, i64, i64)> = sqlx::query_as(
        "SELECT n.id, n.filename, n.created_at, COUNT(s.token)
         FROM notes n
         LEFT JOIN share_links s
           ON s.note_id = n.id
          AND s.revoked = 0
          AND s.expires_at > ?
          AND s.current_views < s.max_views
         WHERE n.owner_id = ?
         GROUP BY n.id
         ORDER BY n.created_at DESC, n.id",
    )
    .bind(Utc::now().timestamp())
    .bind(&auth.user_id)
    .fetch_all(&state.db)
    .await
    .map_err(internal_error)?;

    let notes = rows
        .into_iter()
        .map(|(id, filename, created_at, active_shares)| NoteSummary {
            id,
            filename,
            created_at,
            active_shares,
        })
        .collect();
    Ok(Json(notes))
}

async fn download_note(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<NoteDownloadResponse>, ApiError> {
    require_owner(&state, &auth, &id).await?;

    let (filename, ciphertext, nonce, created_at): (String, Vec<u8>, Vec<u8>, i64) =
        sqlx::query_as(
            "SELECT filename, ciphertext, nonce, created_at FROM notes
             WHERE id = ? AND owner_id = ?",
        )
        .bind(&id)
        .bind(&auth.user_id)
        .fetch_optional(&state.db)
        .await
        .map_err(internal_error)?
        .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "note not found"))?;

    Ok(Json(NoteDownloadResponse {
        id,
        filename,
        ciphertext_b64: encode_standard(&ciphertext),
        nonce_b64: encode_standard(&nonce),
        created_at,
    }))
}

async fn delete_note(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_owner(&state, &auth, &id).await?;

    // share_links and e2ee_shares rows are removed by ON DELETE CASCADE.
    sqlx::query("DELETE FROM notes WHERE id = ? AND owner_id = ?")
        .bind(&id)
        .bind(&auth.user_id)
        .execute(&state.db)
        .await
        .map_err(internal_error)?;

    Ok(StatusCode::NO_CONTENT)
}
