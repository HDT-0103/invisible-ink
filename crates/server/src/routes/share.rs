//! Time-limited & view-limited URL sharing routes (Owner: Person 2).
//!
//! Endpoints implemented:
//! - `POST /notes/{id}/share` (AuthUser): Create a share token (`CreateShareRequest` -> `CreateShareResponse`).
//! - `DELETE /share/{token}` (AuthUser): Revoke an existing share link owned by the user (`204 No Content`).
//! - `GET /share/{token}`: Enforce expiry, max_views, revocation, and optional auth; atomically
//!   increment `current_views` and return `NoteDownloadResponse`.

use axum::{
    extract::{FromRequestParts, Path, State},
    http::{header::AUTHORIZATION, request::Parts, StatusCode},
    routing::{get, post},
    Json, Router,
};
use chrono::Utc;
use common::{
    aes::{encode_standard, encode_url_safe},
    dto::{ApiErrorResponse, CreateShareRequest, CreateShareResponse, NoteDownloadResponse},
};
use rand::{rngs::OsRng, RngCore};

use crate::{middleware::AuthUser, AppState};

type ApiError = (StatusCode, Json<ApiErrorResponse>);

fn api_error(status: StatusCode, message: impl Into<String>) -> ApiError {
    (
        status,
        Json(ApiErrorResponse {
            error: message.into(),
        }),
    )
}

/// Optional authentication extractor for `GET /share/{token}`.
///
/// Only invokes `AuthUser::from_request_parts` when an `Authorization` header is present,
/// so public share links (`require_auth = false`) work without authentication while
/// protected share links (`require_auth = true`) enforce valid JWT verification.
struct OptionalAuthUser(Option<Result<AuthUser, ApiError>>);

impl FromRequestParts<AppState> for OptionalAuthUser {
    type Rejection = std::convert::Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if !parts.headers.contains_key(AUTHORIZATION) {
            return Ok(Self(None));
        }
        let result = AuthUser::from_request_parts(parts, state).await;
        Ok(Self(Some(result)))
    }
}

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/notes/{id}/share", post(create_share))
        .route("/share/{token}", get(fetch_share).delete(revoke_share))
}

fn generate_share_token() -> String {
    let mut bytes = [0u8; 24];
    OsRng.fill_bytes(&mut bytes);
    encode_url_safe(&bytes)
}

async fn create_share(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(id): Path<String>,
    Json(payload): Json<CreateShareRequest>,
) -> Result<(StatusCode, Json<CreateShareResponse>), ApiError> {
    create_share_inner(&state, &auth, &id, payload).await
}

async fn create_share_inner(
    state: &AppState,
    auth: &AuthUser,
    note_id: &str,
    payload: CreateShareRequest,
) -> Result<(StatusCode, Json<CreateShareResponse>), ApiError> {
    if payload.expires_in_secs <= 0 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "expires_in_secs must be greater than 0",
        ));
    }
    if payload.max_views <= 0 {
        return Err(api_error(
            StatusCode::BAD_REQUEST,
            "max_views must be greater than 0",
        ));
    }

    let owner_row: Option<(String,)> = sqlx::query_as("SELECT owner_id FROM notes WHERE id = ?")
        .bind(note_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, note_id, "failed to query note for share creation");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "database error")
        })?;

    let (owner_id,) =
        owner_row.ok_or_else(|| api_error(StatusCode::NOT_FOUND, "note not found"))?;

    if owner_id != auth.user_id {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "you do not own this note",
        ));
    }

    let now = Utc::now().timestamp();
    let expires_at = now.checked_add(payload.expires_in_secs).ok_or_else(|| {
        api_error(
            StatusCode::BAD_REQUEST,
            "expires_in_secs overflows valid timestamp",
        )
    })?;

    let share_token = generate_share_token();

    sqlx::query(
        "INSERT INTO share_links (token, note_id, expires_at, max_views, current_views, require_auth, revoked)
         VALUES (?, ?, ?, ?, 0, ?, 0)",
    )
    .bind(&share_token)
    .bind(note_id)
    .bind(expires_at)
    .bind(payload.max_views)
    .bind(payload.require_auth)
    .execute(&state.db)
    .await
    .map_err(|err| {
        tracing::error!(error = %err, note_id, "failed to insert share_link");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "failed to create share link")
    })?;

    Ok((
        StatusCode::CREATED,
        Json(CreateShareResponse {
            share_token,
            expires_at,
        }),
    ))
}

async fn revoke_share(
    auth: AuthUser,
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> Result<StatusCode, ApiError> {
    revoke_share_inner(&state, &auth, &token).await
}

async fn revoke_share_inner(
    state: &AppState,
    auth: &AuthUser,
    token: &str,
) -> Result<StatusCode, ApiError> {
    let row: Option<(String,)> = sqlx::query_as(
        "SELECT n.owner_id
         FROM share_links s
         INNER JOIN notes n ON n.id = s.note_id
         WHERE s.token = ?",
    )
    .bind(token)
    .fetch_optional(&state.db)
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "failed to query share link for revocation");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "database error")
    })?;

    let (owner_id,) =
        row.ok_or_else(|| api_error(StatusCode::NOT_FOUND, "share link not found"))?;

    if owner_id != auth.user_id {
        return Err(api_error(
            StatusCode::FORBIDDEN,
            "you do not own this share link",
        ));
    }

    sqlx::query("UPDATE share_links SET revoked = 1 WHERE token = ?")
        .bind(token)
        .execute(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "failed to revoke share link");
            api_error(StatusCode::INTERNAL_SERVER_ERROR, "failed to revoke share link")
        })?;

    Ok(StatusCode::NO_CONTENT)
}

#[derive(sqlx::FromRow)]
struct ShareLinkRow {
    note_id: String,
    expires_at: i64,
    max_views: i64,
    current_views: i64,
    require_auth: bool,
    revoked: bool,
}

#[derive(sqlx::FromRow)]
struct NoteRow {
    id: String,
    filename: String,
    ciphertext: Vec<u8>,
    nonce: Vec<u8>,
    created_at: i64,
}

async fn fetch_share(
    optional_auth: OptionalAuthUser,
    State(state): State<AppState>,
    Path(token): Path<String>,
) -> Result<(StatusCode, Json<NoteDownloadResponse>), ApiError> {
    fetch_share_inner(&state, optional_auth.0, &token).await
}

async fn fetch_share_inner(
    state: &AppState,
    auth_result: Option<Result<AuthUser, ApiError>>,
    token: &str,
) -> Result<(StatusCode, Json<NoteDownloadResponse>), ApiError> {
    let link: ShareLinkRow = sqlx::query_as(
        "SELECT note_id, expires_at, max_views, current_views, require_auth, revoked
         FROM share_links
         WHERE token = ?",
    )
    .bind(token)
    .fetch_optional(&state.db)
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "failed to query share link");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "database error")
    })?
    .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "share link not found"))?;

    let now = Utc::now().timestamp();

    if link.revoked {
        return Err(api_error(
            StatusCode::GONE,
            "share link has been revoked",
        ));
    }

    if link.expires_at <= now {
        return Err(api_error(StatusCode::GONE, "share link has expired"));
    }

    if link.current_views >= link.max_views {
        return Err(api_error(
            StatusCode::GONE,
            "share link has reached maximum views",
        ));
    }

    if link.require_auth {
        match auth_result {
            None => {
                return Err(api_error(
                    StatusCode::UNAUTHORIZED,
                    "authentication required to access this share link",
                ));
            }
            Some(Err(rejection)) => return Err(rejection),
            Some(Ok(_user)) => {}
        }
    }

    // Atomically increment view counter while re-checking invariants to prevent race conditions.
    let updated = sqlx::query(
        "UPDATE share_links
         SET current_views = current_views + 1
         WHERE token = ?
           AND revoked = 0
           AND expires_at > ?
           AND current_views < max_views",
    )
    .bind(token)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "failed to increment share link views");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "database error")
    })?;

    if updated.rows_affected() == 0 {
        return Err(api_error(
            StatusCode::GONE,
            "share link is expired, revoked, or view limit exceeded",
        ));
    }

    let note: NoteRow = sqlx::query_as(
        "SELECT id, filename, ciphertext, nonce, created_at
         FROM notes
         WHERE id = ?",
    )
    .bind(&link.note_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|err| {
        tracing::error!(error = %err, "failed to fetch shared note");
        api_error(StatusCode::INTERNAL_SERVER_ERROR, "database error")
    })?
    .ok_or_else(|| api_error(StatusCode::NOT_FOUND, "associated note not found"))?;

    Ok((
        StatusCode::OK,
        Json(NoteDownloadResponse {
            id: note.id,
            filename: note.filename,
            ciphertext_b64: encode_standard(&note.ciphertext),
            nonce_b64: encode_standard(&note.nonce),
            created_at: note.created_at,
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use common::aes::{decode_nonce_standard, decode_standard, decrypt_note, encrypt_note, generate_key};
    use sqlx::sqlite::SqlitePoolOptions;

    async fn setup_test_state() -> AppState {
        let pool = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .expect("connect sqlite::memory:");

        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .expect("run migrations");

        let now = Utc::now().timestamp();
        sqlx::query(
            "INSERT INTO users (id, username, password_hash, x25519_pubkey, created_at)
             VALUES ('user-alice', 'alice', 'hash1', 'pub1', ?),
                    ('user-bob',   'bob',   'hash2', 'pub2', ?)",
        )
        .bind(now)
        .bind(now)
        .execute(&pool)
        .await
        .unwrap();

        AppState {
            db: pool,
            config: Config {
                database_url: "sqlite::memory:".to_string(),
                server_pepper: "test-pepper".to_string(),
                jwt_secret: "test-secret".to_string(),
                server_addr: "127.0.0.1:0".to_string(),
            },
        }
    }

    fn alice() -> AuthUser {
        AuthUser {
            user_id: "user-alice".to_string(),
            username: "alice".to_string(),
        }
    }

    fn bob() -> AuthUser {
        AuthUser {
            user_id: "user-bob".to_string(),
            username: "bob".to_string(),
        }
    }

    async fn seed_encrypted_note(
        state: &AppState,
        note_id: &str,
        owner_id: &str,
        filename: &str,
        plaintext: &[u8],
    ) -> [u8; 32] {
        let key = generate_key();
        let (ciphertext, nonce) = encrypt_note(&key, plaintext).unwrap();
        let now = Utc::now().timestamp();

        sqlx::query(
            "INSERT INTO notes (id, owner_id, filename, ciphertext, nonce, created_at)
             VALUES (?, ?, ?, ?, ?, ?)",
        )
        .bind(note_id)
        .bind(owner_id)
        .bind(filename)
        .bind(&ciphertext)
        .bind(&nonce[..])
        .bind(now)
        .execute(&state.db)
        .await
        .unwrap();

        *key
    }

    #[tokio::test]
    async fn test_share_zero_knowledge_roundtrip_and_max_views() {
        let state = setup_test_state().await;
        let plaintext = b"Top secret PDF content \x00\x01\x02\xFF";
        let key = seed_encrypted_note(&state, "note-1", "user-alice", "report.pdf", plaintext).await;

        let (status, Json(created)) = create_share_inner(
            &state,
            &alice(),
            "note-1",
            CreateShareRequest {
                expires_in_secs: 600,
                max_views: 2,
                require_auth: false,
            },
        )
        .await
        .expect("create share");
        assert_eq!(status, StatusCode::CREATED);

        // View 1 succeeds and decrypts byte-for-byte
        let (status1, Json(dl1)) = fetch_share_inner(&state, None, &created.share_token)
            .await
            .expect("first view should succeed");
        assert_eq!(status1, StatusCode::OK);
        assert_eq!(dl1.filename, "report.pdf");
        let ct = decode_standard(&dl1.ciphertext_b64).unwrap();
        let nonce = decode_nonce_standard(&dl1.nonce_b64).unwrap();
        let decrypted = decrypt_note(&key, &nonce, &ct).unwrap();
        assert_eq!(decrypted.as_slice(), plaintext);

        // View 2 succeeds
        let (status2, _) = fetch_share_inner(&state, None, &created.share_token)
            .await
            .expect("second view should succeed");
        assert_eq!(status2, StatusCode::OK);

        // View 3 exceeds max_views -> 410 Gone
        let (err_status, _) = fetch_share_inner(&state, None, &created.share_token)
            .await
            .expect_err("third view should be rejected");
        assert_eq!(err_status, StatusCode::GONE);
    }

    #[tokio::test]
    async fn test_share_expired_returns_410_gone() {
        let state = setup_test_state().await;
        seed_encrypted_note(&state, "note-exp", "user-alice", "exp.txt", b"bye").await;

        let past = Utc::now().timestamp() - 10;
        sqlx::query(
            "INSERT INTO share_links (token, note_id, expires_at, max_views, current_views, require_auth, revoked)
             VALUES ('tok-expired', 'note-exp', ?, 5, 0, 0, 0)",
        )
        .bind(past)
        .execute(&state.db)
        .await
        .unwrap();

        let (status, Json(err)) = fetch_share_inner(&state, None, "tok-expired")
            .await
            .expect_err("expired link should fail");
        assert_eq!(status, StatusCode::GONE);
        assert!(err.error.contains("expired"));
    }

    #[tokio::test]
    async fn test_share_revocation_and_ownership_checks() {
        let state = setup_test_state().await;
        seed_encrypted_note(&state, "note-rev", "user-alice", "secret.docx", b"docx").await;

        // Bob cannot create share for Alice's note
        let (forbid_create, _) = create_share_inner(
            &state,
            &bob(),
            "note-rev",
            CreateShareRequest {
                expires_in_secs: 600,
                max_views: 5,
                require_auth: false,
            },
        )
        .await
        .expect_err("non-owner create should fail");
        assert_eq!(forbid_create, StatusCode::FORBIDDEN);

        // Alice creates share
        let (_, Json(created)) = create_share_inner(
            &state,
            &alice(),
            "note-rev",
            CreateShareRequest {
                expires_in_secs: 600,
                max_views: 5,
                require_auth: false,
            },
        )
        .await
        .unwrap();

        // Bob cannot revoke Alice's share
        let (forbid_revoke, _) = revoke_share_inner(&state, &bob(), &created.share_token)
            .await
            .expect_err("non-owner revoke should fail");
        assert_eq!(forbid_revoke, StatusCode::FORBIDDEN);

        // Alice revokes share -> 204 No Content
        let revoke_status = revoke_share_inner(&state, &alice(), &created.share_token)
            .await
            .expect("owner revoke should succeed");
        assert_eq!(revoke_status, StatusCode::NO_CONTENT);

        // Fetching revoked share -> 410 Gone
        let (gone_status, Json(err)) = fetch_share_inner(&state, None, &created.share_token)
            .await
            .expect_err("revoked share should fail");
        assert_eq!(gone_status, StatusCode::GONE);
        assert!(err.error.contains("revoked"));
    }

    #[tokio::test]
    async fn test_share_require_auth_enforced() {
        let state = setup_test_state().await;
        seed_encrypted_note(&state, "note-auth", "user-alice", "private.txt", b"auth").await;

        let (_, Json(created)) = create_share_inner(
            &state,
            &alice(),
            "note-auth",
            CreateShareRequest {
                expires_in_secs: 600,
                max_views: 3,
                require_auth: true,
            },
        )
        .await
        .unwrap();

        // Unauthenticated request -> 401 Unauthorized
        let (unauth_status, _) = fetch_share_inner(&state, None, &created.share_token)
            .await
            .expect_err("unauthenticated fetch should fail");
        assert_eq!(unauth_status, StatusCode::UNAUTHORIZED);

        // Authenticated request -> 200 OK
        let (ok_status, _) = fetch_share_inner(&state, Some(Ok(bob())), &created.share_token)
            .await
            .expect("authenticated fetch should succeed");
        assert_eq!(ok_status, StatusCode::OK);
    }

    #[tokio::test]
    async fn test_share_validation_errors() {
        let state = setup_test_state().await;
        seed_encrypted_note(&state, "note-val", "user-alice", "a.txt", b"a").await;

        let (bad_ttl, _) = create_share_inner(
            &state,
            &alice(),
            "note-val",
            CreateShareRequest {
                expires_in_secs: 0,
                max_views: 1,
                require_auth: false,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(bad_ttl, StatusCode::BAD_REQUEST);

        let (bad_views, _) = create_share_inner(
            &state,
            &alice(),
            "note-val",
            CreateShareRequest {
                expires_in_secs: 60,
                max_views: -1,
                require_auth: false,
            },
        )
        .await
        .unwrap_err();
        assert_eq!(bad_views, StatusCode::BAD_REQUEST);

        let (not_found, _) = fetch_share_inner(&state, None, "nonexistent-token")
            .await
            .unwrap_err();
        assert_eq!(not_found, StatusCode::NOT_FOUND);
    }
}
