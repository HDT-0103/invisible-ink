//! Integration tests for Auth, Notes and the JSON error format (Owner: Person 1).
//! Each test runs the real router on a random local port with an in-memory SQLite.

use chrono::Utc;
use common::{
    aes::{
        decode_nonce_standard, decode_standard, decrypt_note, encode_standard, encrypt_note,
        generate_key,
    },
    dto::{AuthResponse, NoteDownloadResponse, NoteSummary, UploadNoteResponse},
};
use jsonwebtoken::{encode, EncodingKey, Header};
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use serde_json::{json, Value};
use sqlx::{sqlite::SqlitePoolOptions, SqlitePool};

use crate::{config::Config, middleware::Claims, routes, AppState};

const JWT_SECRET: &str = "test-jwt-secret-test-jwt-secret-1234";
const PASSWORD: &str = "correct horse battery";

struct TestServer {
    base: String,
    db: SqlitePool,
    http: Client,
}

impl TestServer {
    async fn start() -> Self {
        let db = SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        sqlx::migrate!("../../migrations").run(&db).await.unwrap();

        let state = AppState {
            db: db.clone(),
            config: Config {
                database_url: "sqlite::memory:".into(),
                server_pepper: "test-pepper-test-pepper-test-pepper".into(),
                jwt_secret: JWT_SECRET.into(),
                server_addr: "127.0.0.1:0".into(),
            },
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = routes::create_router(state);
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

        Self {
            base,
            db,
            http: Client::builder().no_proxy().build().unwrap(),
        }
    }

    fn request(&self, method: Method, path: &str, token: Option<&str>) -> RequestBuilder {
        let builder = self.http.request(method, format!("{}{path}", self.base));
        match token {
            Some(token) => builder.bearer_auth(token),
            None => builder,
        }
    }

    async fn post(&self, path: &str, token: Option<&str>, body: Value) -> reqwest::Response {
        self.request(Method::POST, path, token)
            .json(&body)
            .send()
            .await
            .unwrap()
    }

    async fn get(&self, path: &str, token: Option<&str>) -> reqwest::Response {
        self.request(Method::GET, path, token).send().await.unwrap()
    }

    async fn delete(&self, path: &str, token: &str) -> reqwest::Response {
        self.request(Method::DELETE, path, Some(token))
            .send()
            .await
            .unwrap()
    }

    async fn register(&self, username: &str) -> String {
        let resp = self
            .post("/auth/register", None, register_body(username, PASSWORD))
            .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        resp.json::<AuthResponse>().await.unwrap().access_token
    }

    async fn upload(&self, token: &str, filename: &str, data: &[u8]) -> reqwest::Response {
        let (ciphertext, nonce) = encrypt_note(&generate_key(), data).unwrap();
        let body = json!({
            "filename": filename,
            "ciphertext_b64": encode_standard(&ciphertext),
            "nonce_b64": encode_standard(&nonce),
        });
        self.post("/notes", Some(token), body).await
    }

    async fn upload_id(&self, token: &str) -> String {
        let resp = self.upload(token, "a.txt", b"secret").await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        resp.json::<UploadNoteResponse>().await.unwrap().note_id
    }
}

fn register_body(username: &str, password: &str) -> Value {
    json!({
        "username": username,
        "password": password,
        "x25519_public_key": encode_standard(&[7u8; 32]),
    })
}

async fn assert_json_error(resp: reqwest::Response, status: StatusCode) {
    assert_eq!(resp.status(), status);
    let body: Value = resp.json().await.expect("error body must be JSON");
    assert!(body["error"].is_string(), "unexpected body: {body}");
}

fn signed_token(secret: &str, exp: i64) -> String {
    let claims = Claims {
        sub: "someone".into(),
        username: "someone".into(),
        iat: exp - 60,
        exp,
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap()
}

#[tokio::test]
async fn health_check_is_public() {
    let server = TestServer::start().await;
    assert_eq!(server.get("/health", None).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn register_stores_only_salted_argon2id_hashes() {
    let server = TestServer::start().await;
    server.register("alice").await;
    server.register("bob").await;

    let rows: Vec<(String,)> = sqlx::query_as("SELECT password_hash FROM users")
        .fetch_all(&server.db)
        .await
        .unwrap();
    assert!(rows.iter().all(|(h,)| h.starts_with("$argon2id$")));
    assert!(rows.iter().all(|(h,)| !h.contains(PASSWORD)));
    // Same password, different salt, different hash.
    assert_ne!(rows[0].0, rows[1].0);
}

#[tokio::test]
async fn register_rejects_duplicates_and_bad_input() {
    let server = TestServer::start().await;
    server.register("alice").await;

    let duplicate = server
        .post("/auth/register", None, register_body("alice", PASSWORD))
        .await;
    assert_json_error(duplicate, StatusCode::CONFLICT).await;

    for body in [
        register_body("al", PASSWORD),
        register_body("bad name", PASSWORD),
        register_body("carol", "short"),
        json!({"username": "carol", "password": PASSWORD, "x25519_public_key": "xx"}),
        json!({"username": "carol"}),
    ] {
        let resp = server.post("/auth/register", None, body).await;
        assert_json_error(resp, StatusCode::BAD_REQUEST).await;
    }
}

#[tokio::test]
async fn login_checks_password() {
    let server = TestServer::start().await;
    server.register("alice").await;

    let ok = server
        .post(
            "/auth/login",
            None,
            json!({"username": "alice", "password": PASSWORD}),
        )
        .await;
    assert_eq!(ok.status(), StatusCode::OK);
    let auth: AuthResponse = ok.json().await.unwrap();
    assert!(auth.expires_at > Utc::now().timestamp());
    let list = server.get("/notes", Some(&auth.access_token)).await;
    assert_eq!(list.status(), StatusCode::OK);

    for (username, password) in [("alice", "wrong password"), ("nobody", PASSWORD)] {
        let resp = server
            .post(
                "/auth/login",
                None,
                json!({"username": username, "password": password}),
            )
            .await;
        assert_json_error(resp, StatusCode::UNAUTHORIZED).await;
    }
}

#[tokio::test]
async fn protected_routes_reject_missing_forged_and_expired_tokens() {
    let server = TestServer::start().await;
    let now = Utc::now().timestamp();
    let forged = signed_token("another-secret-another-secret-123456", now + 600);
    let expired = signed_token(JWT_SECRET, now - 10);

    for token in [None, Some("garbage"), Some(&*forged), Some(&*expired)] {
        for path in ["/notes", "/notes/x", "/users/alice/pubkey"] {
            let resp = server.get(path, token).await;
            assert_json_error(resp, StatusCode::UNAUTHORIZED).await;
        }
    }
}

#[tokio::test]
async fn pubkey_lookup() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;

    let resp = server.get("/users/alice/pubkey", Some(&alice)).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["x25519_public_key"], encode_standard(&[7u8; 32]));

    let missing = server.get("/users/nobody/pubkey", Some(&alice)).await;
    assert_json_error(missing, StatusCode::NOT_FOUND).await;
}

#[tokio::test]
async fn notes_roundtrip_returns_exactly_what_was_uploaded() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;

    let key = generate_key();
    let plaintext = b"binary \x00\x01\xFF content";
    let (ciphertext, nonce) = encrypt_note(&key, plaintext).unwrap();
    let created = server
        .post(
            "/notes",
            Some(&alice),
            json!({
                "filename": "report.pdf",
                "ciphertext_b64": encode_standard(&ciphertext),
                "nonce_b64": encode_standard(&nonce),
            }),
        )
        .await;
    assert_eq!(created.status(), StatusCode::CREATED);
    let id = created.json::<UploadNoteResponse>().await.unwrap().note_id;

    let list: Vec<NoteSummary> = server
        .get("/notes", Some(&alice))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, id);

    let note: NoteDownloadResponse = server
        .get(&format!("/notes/{id}"), Some(&alice))
        .await
        .json()
        .await
        .unwrap();
    let decrypted = decrypt_note(
        &key,
        &decode_nonce_standard(&note.nonce_b64).unwrap(),
        &decode_standard(&note.ciphertext_b64).unwrap(),
    )
    .unwrap();
    assert_eq!(decrypted.as_slice(), plaintext);
}

#[tokio::test]
async fn notes_are_isolated_between_users() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let bob = server.register("bob").await;
    let path = format!("/notes/{}", server.upload_id(&alice).await);

    let read = server.get(&path, Some(&bob)).await;
    assert_json_error(read, StatusCode::FORBIDDEN).await;
    let remove = server.delete(&path, &bob).await;
    assert_json_error(remove, StatusCode::FORBIDDEN).await;
    let bob_list: Vec<NoteSummary> = server.get("/notes", Some(&bob)).await.json().await.unwrap();
    assert!(bob_list.is_empty());

    assert_eq!(server.get(&path, Some(&alice)).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn deleting_a_note_also_removes_its_share_links() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let id = server.upload_id(&alice).await;

    let share = server
        .post(
            &format!("/notes/{id}/share"),
            Some(&alice),
            json!({"expires_in_secs": 60, "max_views": 1, "require_auth": true}),
        )
        .await;
    assert_eq!(share.status(), StatusCode::CREATED);
    let share_token = share.json::<Value>().await.unwrap()["share_token"]
        .as_str()
        .unwrap()
        .to_string();

    let path = format!("/notes/{id}");
    assert_eq!(
        server.delete(&path, &alice).await.status(),
        StatusCode::NO_CONTENT
    );
    let gone = server.get(&path, Some(&alice)).await;
    assert_json_error(gone, StatusCode::NOT_FOUND).await;
    let link = server
        .get(&format!("/share/{share_token}"), Some(&alice))
        .await;
    assert_json_error(link, StatusCode::NOT_FOUND).await;
}

#[tokio::test]
async fn list_counts_only_shares_that_can_still_be_opened() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let shared = server.upload_id(&alice).await;
    let unshared = server.upload_id(&alice).await;

    let future = Utc::now().timestamp() + 600;
    let past = Utc::now().timestamp() - 600;
    // (token, expires_at, current_views, revoked), each link allowing 2 views.
    for (token, expires_at, views, revoked) in [
        ("fresh", future, 0, false),
        ("one-view-left", future, 1, false),
        ("expired", past, 0, false),
        ("used-up", future, 2, false),
        ("revoked", future, 0, true),
    ] {
        sqlx::query(
            "INSERT INTO share_links (token, note_id, expires_at, max_views, current_views, require_auth, revoked)
             VALUES (?, ?, ?, 2, ?, 0, ?)",
        )
        .bind(token)
        .bind(&shared)
        .bind(expires_at)
        .bind(views)
        .bind(revoked)
        .execute(&server.db)
        .await
        .unwrap();
    }

    let list: Vec<NoteSummary> = server
        .get("/notes", Some(&alice))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(list.len(), 2);
    let count = |id: &str| list.iter().find(|n| n.id == id).unwrap().active_shares;
    assert_eq!(count(&shared), 2);
    assert_eq!(count(&unshared), 0);
}

#[tokio::test]
async fn upload_validates_filename_and_payload() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;

    for name in ["", "..", "../evil", "a\\b", "C:evil"] {
        let resp = server.upload(&alice, name, b"x").await;
        assert_json_error(resp, StatusCode::BAD_REQUEST).await;
    }

    let short_nonce = json!({
        "filename": "a.txt",
        "ciphertext_b64": encode_standard(&[0u8; 32]),
        "nonce_b64": encode_standard(&[0u8; 8]),
    });
    let resp = server.post("/notes", Some(&alice), short_nonce).await;
    assert_json_error(resp, StatusCode::BAD_REQUEST).await;
}

#[tokio::test]
async fn upload_accepts_files_above_the_default_body_limit() {
    let server = TestServer::start().await;
    let alice = server.register("alice").await;
    let resp = server
        .upload(&alice, "big.bin", &vec![0u8; 3 * 1024 * 1024])
        .await;
    assert_eq!(resp.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn framework_errors_use_the_json_format() {
    let server = TestServer::start().await;
    let unknown = server.get("/no-such-route", None).await;
    assert_json_error(unknown, StatusCode::NOT_FOUND).await;
    let wrong_method = server.get("/auth/login", None).await;
    assert_json_error(wrong_method, StatusCode::METHOD_NOT_ALLOWED).await;
}
