//! Authentication & user public key routes (Owner: Person 1).
//!
//! - `POST /auth/register`: Argon2id (random salt + `SERVER_PEPPER`), store user & X25519 pubkey.
//! - `POST /auth/login`: verify password, issue a short-lived JWT.
//! - `GET /users/{username}/pubkey` (AuthUser): return the user's X25519 public key.

use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, SaltString},
    Algorithm, Argon2, Params, PasswordHasher, PasswordVerifier, Version,
};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use common::{
    aes::decode_standard,
    dto::{AuthResponse, LoginRequest, PubKeyResponse, RegisterRequest},
};
use uuid::Uuid;

use crate::{
    error::{api_error, internal_error, ApiError},
    middleware::{issue_token, AuthUser},
    AppState,
};

const USERNAME_LEN: std::ops::RangeInclusive<usize> = 3..=32;
const PASSWORD_LEN: std::ops::RangeInclusive<usize> = 8..=128;
const X25519_PUBKEY_LEN: usize = 32;

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/auth/register", post(register))
        .route("/auth/login", post(login))
        .route("/users/{username}/pubkey", get(get_pubkey))
}

/// Argon2id with the server pepper as the secret input (OWASP default parameters).
fn argon2_with_pepper(pepper: &str) -> Result<Argon2<'_>, ApiError> {
    Argon2::new_with_secret(
        pepper.as_bytes(),
        Algorithm::Argon2id,
        Version::V0x13,
        Params::default(),
    )
    .map_err(internal_error)
}

/// Returns a PHC string (algorithm, parameters, salt and hash). The pepper is not in it.
fn hash_password(pepper: &str, password: &str) -> Result<String, ApiError> {
    let salt = SaltString::generate(&mut OsRng);
    argon2_with_pepper(pepper)?
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(internal_error)
}

fn verify_password(pepper: &str, password: &str, phc: &str) -> Result<bool, ApiError> {
    let parsed = PasswordHash::new(phc).map_err(internal_error)?;
    Ok(argon2_with_pepper(pepper)?
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

fn validate_registration(req: &RegisterRequest) -> Result<(), ApiError> {
    let bad = |msg: &str| Err(api_error(StatusCode::BAD_REQUEST, msg));

    let username_ok = USERNAME_LEN.contains(&req.username.len())
        && req
            .username
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
    if !username_ok {
        return bad("username must be 3-32 characters of a-z, A-Z, 0-9, '_', '-', '.'");
    }
    if !PASSWORD_LEN.contains(&req.password.len()) {
        return bad("password must be 8-128 bytes");
    }
    // An empty key is allowed: the account then simply cannot receive E2EE shares.
    if !req.x25519_public_key.is_empty()
        && !decode_standard(&req.x25519_public_key)
            .is_ok_and(|key| key.len() == X25519_PUBKEY_LEN)
    {
        return bad("x25519_public_key must be base64 of 32 bytes");
    }
    Ok(())
}

async fn register(
    State(state): State<AppState>,
    Json(payload): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<AuthResponse>), ApiError> {
    validate_registration(&payload)?;

    // Argon2 is deliberately slow, so keep it off the async worker threads.
    let pepper = state.config.server_pepper.clone();
    let password = payload.password;
    let password_hash = tokio::task::spawn_blocking(move || hash_password(&pepper, &password))
        .await
        .map_err(internal_error)??;

    let user_id = Uuid::new_v4().to_string();
    sqlx::query(
        "INSERT INTO users (id, username, password_hash, x25519_pubkey, created_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(&user_id)
    .bind(&payload.username)
    .bind(&password_hash)
    .bind(&payload.x25519_public_key)
    .bind(Utc::now().timestamp())
    .execute(&state.db)
    .await
    .map_err(|err| match err.as_database_error() {
        Some(db) if db.is_unique_violation() => {
            api_error(StatusCode::CONFLICT, "username already exists")
        }
        _ => internal_error(err),
    })?;

    let (access_token, expires_at) =
        issue_token(&state.config.jwt_secret, &user_id, &payload.username)?;
    Ok((
        StatusCode::CREATED,
        Json(AuthResponse {
            access_token,
            expires_at,
        }),
    ))
}

async fn login(
    State(state): State<AppState>,
    Json(payload): Json<LoginRequest>,
) -> Result<Json<AuthResponse>, ApiError> {
    let invalid = || api_error(StatusCode::UNAUTHORIZED, "invalid username or password");

    if payload.password.len() > *PASSWORD_LEN.end() {
        return Err(invalid());
    }

    let row: Option<(String, String)> =
        sqlx::query_as("SELECT id, password_hash FROM users WHERE username = ?")
            .bind(&payload.username)
            .fetch_optional(&state.db)
            .await
            .map_err(internal_error)?;

    let pepper = state.config.server_pepper.clone();
    let password = payload.password;
    let user_id = tokio::task::spawn_blocking(move || match row {
        Some((id, phc)) => Ok(verify_password(&pepper, &password, &phc)?.then_some(id)),
        // Spend the same Argon2 time for unknown users so timing does not reveal them.
        None => hash_password(&pepper, &password).map(|_| None),
    })
    .await
    .map_err(internal_error)??
    .ok_or_else(invalid)?;

    let (access_token, expires_at) =
        issue_token(&state.config.jwt_secret, &user_id, &payload.username)?;
    Ok(Json(AuthResponse {
        access_token,
        expires_at,
    }))
}

async fn get_pubkey(
    _auth: AuthUser,
    State(state): State<AppState>,
    Path(username): Path<String>,
) -> Result<Json<PubKeyResponse>, ApiError> {
    let (x25519_public_key,): (String,) =
        sqlx::query_as("SELECT x25519_pubkey FROM users WHERE username = ?")
            .bind(&username)
            .fetch_optional(&state.db)
            .await
            .map_err(internal_error)?
            .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "user not found"))?;

    if x25519_public_key.is_empty() {
        return Err(api_error(StatusCode::NOT_FOUND, "user has no public key"));
    }

    Ok(Json(PubKeyResponse {
        username,
        x25519_public_key,
    }))
}
