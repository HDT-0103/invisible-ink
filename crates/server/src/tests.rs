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

// ---------------------------------------------------------------------------
// E2EE share / inbox (Owner: Person 3)
// ---------------------------------------------------------------------------

mod e2ee {
    use common::{
        dto::E2eeInboxItem,
        e2ee::{generate_identity_keypair, unwrap_note_key, wrap_note_key_for_recipient},
    };

    use super::*;

    /// Đăng ký với pubkey tùy chọn (`""` = tài khoản không nhận được E2EE).
    async fn register_with_pubkey(server: &TestServer, username: &str, pubkey: &str) -> String {
        let body =
            json!({ "username": username, "password": PASSWORD, "x25519_public_key": pubkey });
        let resp = server.post("/auth/register", None, body).await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        resp.json::<AuthResponse>().await.unwrap().access_token
    }

    /// Đăng ký với keypair X25519 thật, trả `(token, secret, pubkey)`.
    async fn register_with_keypair(
        server: &TestServer,
        username: &str,
    ) -> (String, [u8; 32], [u8; 32]) {
        let (secret, public) = generate_identity_keypair();
        let token = register_with_pubkey(server, username, &encode_standard(&public)).await;
        // Test chỉ cần bản copy; ở client thật khóa bí mật luôn nằm trong `Zeroizing`.
        (token, *secret, public)
    }

    /// Body hợp lệ về hình thức (pubkey 32, wrapped 48, nonce 12) — server không thể biết
    /// nó có mở được hay không.
    fn share_body(note_id: &str, recipient: &str) -> Value {
        json!({
            "recipient_username": recipient,
            "note_id": note_id,
            "ephemeral_pubkey": encode_standard(&[9u8; 32]),
            "encrypted_note_key_b64": encode_standard(&[1u8; 48]),
            "key_nonce_b64": encode_standard(&[2u8; 12]),
        })
    }

    async fn inbox(server: &TestServer, token: &str) -> Vec<E2eeInboxItem> {
        let resp = server.get("/e2ee/inbox", Some(token)).await;
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json().await.unwrap()
    }

    #[tokio::test]
    async fn alice_shares_and_bob_decrypts_from_inbox() {
        let server = TestServer::start().await;
        let (alice, _, _) = register_with_keypair(&server, "alice").await;
        let (bob, bob_secret, bob_pub) = register_with_keypair(&server, "bob").await;
        let (carol, _, _) = register_with_keypair(&server, "carol").await;

        // Alice mã hóa và upload note, giữ khóa K ở client.
        let key = generate_key();
        let plaintext = b"E2EE: only Bob can read this";
        let (ciphertext, nonce) = encrypt_note(&key, plaintext).unwrap();
        let note_id = server
            .post(
                "/notes",
                Some(&alice),
                json!({
                    "filename": "secret.txt",
                    "ciphertext_b64": encode_standard(&ciphertext),
                    "nonce_b64": encode_standard(&nonce),
                }),
            )
            .await
            .json::<UploadNoteResponse>()
            .await
            .unwrap()
            .note_id;

        // Alice bọc K cho Bob rồi gửi lên.
        let (eph, wrapped, key_nonce) =
            wrap_note_key_for_recipient(&bob_pub, &key, &note_id).unwrap();
        let resp = server
            .post(
                "/e2ee/share",
                Some(&alice),
                json!({
                    "recipient_username": "bob",
                    "note_id": note_id,
                    "ephemeral_pubkey": encode_standard(&eph),
                    "encrypted_note_key_b64": encode_standard(&wrapped),
                    "key_nonce_b64": encode_standard(&key_nonce),
                }),
            )
            .await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        let body: Value = resp.json().await.unwrap();
        assert!(body["share_id"].is_string());

        // Bob mở inbox → unwrap → giải mã note.
        let items = inbox(&server, &bob).await;
        assert_eq!(items.len(), 1);
        let item = &items[0];
        assert_eq!(item.sender_username, "alice");
        assert_eq!(item.filename, "secret.txt");
        let k = unwrap_note_key(
            &bob_secret,
            &decode_standard(&item.ephemeral_pubkey)
                .unwrap()
                .try_into()
                .unwrap(),
            &decode_standard(&item.encrypted_note_key_b64).unwrap(),
            &decode_nonce_standard(&item.key_nonce_b64).unwrap(),
            &item.note_id,
        )
        .unwrap();
        let decrypted = decrypt_note(
            &k,
            &decode_nonce_standard(&item.note_nonce_b64).unwrap(),
            &decode_standard(&item.ciphertext_b64).unwrap(),
        )
        .unwrap();
        assert_eq!(decrypted.as_slice(), plaintext);

        // Inbox của người gửi và của người thứ ba vẫn rỗng.
        assert!(inbox(&server, &alice).await.is_empty());
        assert!(inbox(&server, &carol).await.is_empty());
    }

    #[tokio::test]
    async fn share_requires_owner_and_a_valid_recipient() {
        let server = TestServer::start().await;
        let (alice, _, _) = register_with_keypair(&server, "alice").await;
        let (bob, _, _) = register_with_keypair(&server, "bob").await;
        register_with_pubkey(&server, "nokey", "").await;
        let note_id = server.upload_id(&alice).await;

        // Bob không phải chủ note → 403. Note không tồn tại → 404.
        let resp = server
            .post("/e2ee/share", Some(&bob), share_body(&note_id, "alice"))
            .await;
        assert_json_error(resp, StatusCode::FORBIDDEN).await;
        let resp = server
            .post(
                "/e2ee/share",
                Some(&alice),
                share_body("no-such-note", "bob"),
            )
            .await;
        assert_json_error(resp, StatusCode::NOT_FOUND).await;

        // Người nhận không tồn tại / không có pubkey → 404. Tự share → 400.
        for (recipient, status) in [
            ("ghost", StatusCode::NOT_FOUND),
            ("nokey", StatusCode::NOT_FOUND),
            ("alice", StatusCode::BAD_REQUEST),
        ] {
            let resp = server
                .post("/e2ee/share", Some(&alice), share_body(&note_id, recipient))
                .await;
            assert_json_error(resp, status).await;
        }

        // Không có lần nào ở trên được lưu.
        let (count,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM e2ee_shares")
            .fetch_one(&server.db)
            .await
            .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    async fn share_rejects_malformed_key_material() {
        let server = TestServer::start().await;
        let (alice, _, _) = register_with_keypair(&server, "alice").await;
        register_with_keypair(&server, "bob").await;
        let note_id = server.upload_id(&alice).await;

        let cases = [
            ("ephemeral_pubkey", encode_standard(&[9u8; 31])),
            ("ephemeral_pubkey", "not base64!".to_string()),
            ("encrypted_note_key_b64", encode_standard(&[1u8; 32])),
            ("key_nonce_b64", encode_standard(&[2u8; 16])),
        ];
        for (field, value) in cases {
            let mut body = share_body(&note_id, "bob");
            body[field] = json!(value);
            let resp = server.post("/e2ee/share", Some(&alice), body).await;
            assert_json_error(resp, StatusCode::BAD_REQUEST).await;
        }
    }

    #[tokio::test]
    async fn e2ee_routes_require_auth() {
        let server = TestServer::start().await;
        let resp = server.get("/e2ee/inbox", None).await;
        assert_json_error(resp, StatusCode::UNAUTHORIZED).await;
        let resp = server
            .post("/e2ee/share", None, share_body("x", "bob"))
            .await;
        assert_json_error(resp, StatusCode::UNAUTHORIZED).await;
    }

    #[tokio::test]
    async fn sharing_twice_is_allowed_and_deleting_the_note_clears_the_inbox() {
        let server = TestServer::start().await;
        let (alice, _, _) = register_with_keypair(&server, "alice").await;
        let (bob, _, _) = register_with_keypair(&server, "bob").await;
        let note_id = server.upload_id(&alice).await;

        for _ in 0..2 {
            let resp = server
                .post("/e2ee/share", Some(&alice), share_body(&note_id, "bob"))
                .await;
            assert_eq!(resp.status(), StatusCode::CREATED);
        }
        assert_eq!(inbox(&server, &bob).await.len(), 2);

        let deleted = server.delete(&format!("/notes/{note_id}"), &alice).await;
        assert_eq!(deleted.status(), StatusCode::NO_CONTENT);
        assert!(inbox(&server, &bob).await.is_empty());
    }
}
