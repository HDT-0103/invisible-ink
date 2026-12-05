//! JWT authentication extractor and middleware (Owner: Person 1).
//!
//! Responsibilities for Person 1:
//! - Define JWT `Claims` (e.g., `sub` user_id, `username`, `exp`).
//! - Implement `FromRequestParts<AppState>` for `AuthUser` to extract and validate
//!   the `Authorization: Bearer <token>` header using `jsonwebtoken`.
//! - Return `401 Unauthorized` with `ApiErrorResponse` when the token is missing or invalid.

use axum::{
    extract::FromRequestParts,
    http::{request::Parts, StatusCode},
    Json,
};
use common::dto::ApiErrorResponse;

use crate::AppState;

/// Authenticated user context extracted from a verified JWT access token.
#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: String,
    pub username: String,
}

impl FromRequestParts<AppState> for AuthUser {
    type Rejection = (StatusCode, Json<ApiErrorResponse>);

    async fn from_request_parts(
        _parts: &mut Parts,
        _state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        // TODO(Person 1): Parse `Authorization: Bearer <token>`, verify JWT with
        // `state.config.jwt_secret`, and return `AuthUser`.
        Err((
            StatusCode::NOT_IMPLEMENTED,
            Json(ApiErrorResponse {
                error: "JWT auth extractor not implemented yet (Person 1)".to_string(),
            }),
        ))
    }
}
