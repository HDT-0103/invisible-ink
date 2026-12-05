//! Time-limited & view-limited URL sharing routes (Owner: Person 2).
//!
//! Endpoints to implement:
//! - `POST /notes/{id}/share` (AuthUser): Create a share token (`CreateShareRequest` -> `CreateShareResponse`).
//! - `DELETE /share/{token}` (AuthUser): Revoke an existing share link owned by the user.
//! - `GET /share/{token}`: Enforce expiry, max_views, revocation, and optional auth; atomically
//!   increment `current_views` and return `NoteDownloadResponse`.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use common::dto::{ApiErrorResponse, CreateShareRequest};

use crate::{middleware::AuthUser, AppState};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/notes/{id}/share", post(create_share))
        .route("/share/{token}", get(fetch_share).delete(revoke_share))
}

async fn create_share(
    _auth: AuthUser,
    State(_state): State<AppState>,
    Path(_id): Path<String>,
    Json(_payload): Json<CreateShareRequest>,
) -> (StatusCode, Json<ApiErrorResponse>) {
    // TODO(Person 2): Verify note ownership and insert row into `share_links`.
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ApiErrorResponse {
            error: "POST /notes/{id}/share not implemented yet (Person 2)".to_string(),
        }),
    )
}

async fn revoke_share(
    _auth: AuthUser,
    State(_state): State<AppState>,
    Path(_token): Path<String>,
) -> (StatusCode, Json<ApiErrorResponse>) {
    // TODO(Person 2): Verify ownership via `notes.owner_id` and mark `revoked = 1`.
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ApiErrorResponse {
            error: "DELETE /share/{token} not implemented yet (Person 2)".to_string(),
        }),
    )
}

async fn fetch_share(
    State(_state): State<AppState>,
    Path(_token): Path<String>,
) -> (StatusCode, Json<ApiErrorResponse>) {
    // TODO(Person 2): Validate share link (not revoked, not expired, views < max_views,
    // optional AuthUser check) and atomically increment `current_views`.
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ApiErrorResponse {
            error: "GET /share/{token} not implemented yet (Person 2)".to_string(),
        }),
    )
}
