//! End-to-End Encrypted (E2EE) note sharing routes (Owner: Person 3).
//!
//! Endpoints to implement (all protected by `AuthUser`):
//! - `POST /e2ee/share`: Store an encrypted note key wrapped for a recipient's X25519 key (`E2eeShareRequest`).
//! - `GET /e2ee/inbox`: Retrieve all E2EE shared notes addressed to the authenticated recipient (`Vec<E2eeInboxItem>`).

use axum::{
    extract::State,
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use common::dto::{ApiErrorResponse, E2eeShareRequest};

use crate::{middleware::AuthUser, AppState};

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/e2ee/share", post(create_e2ee_share))
        .route("/e2ee/inbox", get(get_e2ee_inbox))
}

async fn create_e2ee_share(
    _auth: AuthUser,
    State(_state): State<AppState>,
    Json(_payload): Json<E2eeShareRequest>,
) -> (StatusCode, Json<ApiErrorResponse>) {
    // TODO(Person 3): Verify sender owns `note_id`, look up `recipient_username`,
    // and insert into `e2ee_shares`.
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ApiErrorResponse {
            error: "POST /e2ee/share not implemented yet (Person 3)".to_string(),
        }),
    )
}

async fn get_e2ee_inbox(
    _auth: AuthUser,
    State(_state): State<AppState>,
) -> (StatusCode, Json<ApiErrorResponse>) {
    // TODO(Person 3): Join `e2ee_shares` with `notes` and `users` for `recipient_id = auth.user_id`.
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ApiErrorResponse {
            error: "GET /e2ee/inbox not implemented yet (Person 3)".to_string(),
        }),
    )
}
