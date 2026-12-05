//! Stubbed `reqwest` HTTP client wrapper for the Invisible Ink server API.

use anyhow::Result;
use common::dto::{
    AuthResponse, CreateShareRequest, CreateShareResponse, E2eeInboxItem, E2eeShareRequest,
    LoginRequest, NoteDownloadResponse, NoteSummary, PubKeyResponse, RegisterRequest,
    UploadNoteRequest, UploadNoteResponse,
};

#[derive(Debug, Clone)]
pub struct ApiClient {
    base_url: String,
    http: reqwest::Client,
    token: Option<String>,
}

impl ApiClient {
    pub fn new(base_url: impl Into<String>, token: Option<String>) -> Self {
        Self {
            base_url: base_url.into().trim_end_matches('/').to_string(),
            http: reqwest::Client::new(),
            token,
        }
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn http(&self) -> &reqwest::Client {
        &self.http
    }

    pub fn token(&self) -> Option<&str> {
        self.token.as_deref()
    }

    pub async fn register(&self, _req: &RegisterRequest) -> Result<AuthResponse> {
        todo!("Person 1: POST /auth/register")
    }

    pub async fn login(&self, _req: &LoginRequest) -> Result<AuthResponse> {
        todo!("Person 1: POST /auth/login")
    }

    pub async fn get_pubkey(&self, _username: &str) -> Result<PubKeyResponse> {
        todo!("Person 1 / Person 3: GET /users/{{username}}/pubkey")
    }

    pub async fn upload_note(&self, _req: &UploadNoteRequest) -> Result<UploadNoteResponse> {
        todo!("Person 1: POST /notes")
    }

    pub async fn list_notes(&self) -> Result<Vec<NoteSummary>> {
        todo!("Person 1: GET /notes")
    }

    pub async fn download_note(&self, _note_id: &str) -> Result<NoteDownloadResponse> {
        todo!("Person 1: GET /notes/{{id}}")
    }

    pub async fn delete_note(&self, _note_id: &str) -> Result<()> {
        todo!("Person 1: DELETE /notes/{{id}}")
    }

    pub async fn create_share(
        &self,
        _note_id: &str,
        _req: &CreateShareRequest,
    ) -> Result<CreateShareResponse> {
        todo!("Person 2: POST /notes/{{id}}/share")
    }

    pub async fn revoke_share(&self, _token: &str) -> Result<()> {
        todo!("Person 2: DELETE /share/{{token}}")
    }

    pub async fn fetch_share(&self, _token: &str) -> Result<NoteDownloadResponse> {
        todo!("Person 2: GET /share/{{token}}")
    }

    pub async fn e2ee_share(&self, _req: &E2eeShareRequest) -> Result<()> {
        todo!("Person 3: POST /e2ee/share")
    }

    pub async fn e2ee_inbox(&self) -> Result<Vec<E2eeInboxItem>> {
        todo!("Person 3: GET /e2ee/inbox")
    }
}
