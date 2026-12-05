//! Authentication & user public key routes (Owner: Person 1).
//!
//! Endpoints to implement:
//! - `POST /auth/register`: Hash password with Argon2id + `SERVER_PEPPER`, store user & X25519 pubkey.
//! - `POST /auth/login`: Verify password with Argon2id + `SERVER_PEPPER`, issue signed JWT.
//! - `GET /users/{username}/pubkey`: Return `PubKeyResponse` for E2EE key exchange.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use common::dto::{ApiErrorResponse, LoginRequest, RegisterRequest};

use crate::AppState;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        .route("/users/{username}/pubkey", get(get_pubkey))
}

async fn register(
    State(_state): State<AppState>,
    Json(_payload): Json<RegisterRequest>,
) -> (StatusCode, Json<ApiErrorResponse>) {
    // TODO(Person 1): Implement user registration with Argon2id + SERVER_PEPPER.
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ApiErrorResponse {
            error: "POST /auth/register not implemented yet (Person 1)".to_string(),
        }),
    )
}

async fn login(
    State(_state): State<AppState>,
    Json(_payload): Json<LoginRequest>,
) -> (StatusCode, Json<ApiErrorResponse>) {
    // TODO(Person 1): Implement user login and JWT issuance.
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ApiErrorResponse {
            error: "POST /auth/login not implemented yet (Person 1)".to_string(),
        }),
    )
}

async fn get_pubkey(
    State(_state): State<AppState>,
    Path(_username): Path<String>,
) -> (StatusCode, Json<ApiErrorResponse>) {
    // TODO(Person 1): Fetch user's X25519 public key from SQLite.
    (
        StatusCode::NOT_IMPLEMENTED,
        Json(ApiErrorResponse {
            error: "GET /users/{username}/pubkey not implemented yet (Person 1)".to_string(),
        }),
    )
}
