//! Encrypted notes CRUD routes (Owner: Person 1).
//!
//! Endpoints to implement (all protected by `AuthUser`):
//! - `POST /notes`: Upload an encrypted note (`UploadNoteRequest` -> `UploadNoteResponse`).
//! - `GET /notes`: List all notes owned by the authenticated user (`Vec<NoteSummary>`).
//! - `GET /notes/{id}`: Download ciphertext + nonce for a note owned by the user (`NoteDownloadResponse`).
//! - `DELETE /notes/{id}`: Delete a note owned by the user.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use common::dto::{ApiErrorResponse, UploadNoteRequest};

use crate::{middleware::AuthUser, AppState};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/notes", post(upload_note).get(list_notes))
        .route("/notes/{id}", get(download_note).delete(delete_note))
}

async fn upload_note(
    _auth: AuthUser,
    State(_state): State<AppState>,
    Json(_payload): Json<UploadNoteRequest>,
) -> (StatusCode, Json<ApiErrorResponse>) {
    // TODO(Person 1): Decode base64 ciphertext/nonce and insert into `notes`.
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ApiErrorResponse {
            error: "POST /notes not implemented yet (Person 1)".to_string(),
        }),
    )
}

async fn list_notes(
    _auth: AuthUser,
    State(_state): State<AppState>,
) -> (StatusCode, Json<ApiErrorResponse>) {
    // TODO(Person 1): Query `notes` where `owner_id = auth.user_id`.
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ApiErrorResponse {
            error: "GET /notes not implemented yet (Person 1)".to_string(),
        }),
    )
}

async fn download_note(
    _auth: AuthUser,
    State(_state): State<AppState>,
    Path(_id): Path<String>,
) -> (StatusCode, Json<ApiErrorResponse>) {
    // TODO(Person 1): Fetch note owned by `auth.user_id` and return `NoteDownloadResponse`.
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ApiErrorResponse {
            error: "GET /notes/{id} not implemented yet (Person 1)".to_string(),
        }),
    )
}

async fn delete_note(
    _auth: AuthUser,
    State(_state): State<AppState>,
    Path(_id): Path<String>,
) -> (StatusCode, Json<ApiErrorResponse>) {
    // TODO(Person 1): Delete note if owned by `auth.user_id`.
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ApiErrorResponse {
            error: "DELETE /notes/{id} not implemented yet (Person 1)".to_string(),
        }),
    )
}
