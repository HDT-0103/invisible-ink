//! `reqwest` HTTP client wrapper for the Invisible Ink server API (Owner: Person 2).

use anyhow::{anyhow, Context, Result};
use common::dto::{
    ApiErrorResponse, AuthResponse, CreateShareRequest, CreateShareResponse, E2eeInboxItem,
    E2eeShareRequest, LoginRequest, NoteDownloadResponse, NoteSummary, PubKeyResponse,
    RegisterRequest, UploadNoteRequest, UploadNoteResponse,
};
use reqwest::{RequestBuilder, Response};
use serde::de::DeserializeOwned;

#[derive(Debug, Clone)]
pub struct ApiClient {
    base_url: String,
    http: reqwest::Client,
    token: Option<String>,
}

#[allow(dead_code)]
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

    pub fn set_token(&mut self, token: Option<String>) {
        self.token = token;
    }

    fn require_auth(&self, builder: RequestBuilder) -> Result<RequestBuilder> {
        let token = self.token.as_deref().ok_or_else(|| {
            anyhow!("authentication required: please run `login` first")
        })?;
        Ok(builder.bearer_auth(token))
    }

    fn optional_auth(&self, builder: RequestBuilder) -> RequestBuilder {
        if let Some(token) = self.token.as_deref() {
            builder.bearer_auth(token)
        } else {
            builder
        }
    }

    async fn parse_json_response<T: DeserializeOwned>(resp: Response) -> Result<T> {
        let status = resp.status();
        if status.is_success() {
            resp.json::<T>()
                .await
                .context("failed to deserialize server JSON response")
        } else {
            Err(Self::extract_api_error(status, resp).await)
        }
    }

    async fn parse_empty_response(resp: Response) -> Result<()> {
        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(Self::extract_api_error(status, resp).await)
        }
    }

    async fn extract_api_error(status: reqwest::StatusCode, resp: Response) -> anyhow::Error {
        let body = resp.text().await.unwrap_or_default();
        if let Ok(api_err) = serde_json::from_str::<ApiErrorResponse>(&body) {
            anyhow!("server error ({status}): {}", api_err.error)
        } else if !body.trim().is_empty() {
            anyhow!("server error ({status}): {}", body.trim())
        } else {
            anyhow!("server error ({status})")
        }
    }

    pub async fn register(&self, req: &RegisterRequest) -> Result<AuthResponse> {
        let url = format!("{}/auth/register", self.base_url);
        let resp = self
            .http
            .post(&url)
            .json(req)
            .send()
            .await
            .with_context(|| format!("failed to send POST {url}"))?;
        Self::parse_json_response(resp).await
    }

    pub async fn login(&self, req: &LoginRequest) -> Result<AuthResponse> {
        let url = format!("{}/auth/login", self.base_url);
        let resp = self
            .http
            .post(&url)
            .json(req)
            .send()
            .await
            .with_context(|| format!("failed to send POST {url}"))?;
        Self::parse_json_response(resp).await
    }

    pub async fn get_pubkey(&self, username: &str) -> Result<PubKeyResponse> {
        let url = format!("{}/users/{username}/pubkey", self.base_url);
        let req = self.optional_auth(self.http.get(&url));
        let resp = req
            .send()
            .await
            .with_context(|| format!("failed to send GET {url}"))?;
        Self::parse_json_response(resp).await
    }

    pub async fn upload_note(&self, req: &UploadNoteRequest) -> Result<UploadNoteResponse> {
        let url = format!("{}/notes", self.base_url);
        let builder = self.require_auth(self.http.post(&url))?;
        let resp = builder
            .json(req)
            .send()
            .await
            .with_context(|| format!("failed to send POST {url}"))?;
        Self::parse_json_response(resp).await
    }

    pub async fn list_notes(&self) -> Result<Vec<NoteSummary>> {
        let url = format!("{}/notes", self.base_url);
        let builder = self.require_auth(self.http.get(&url))?;
        let resp = builder
            .send()
            .await
            .with_context(|| format!("failed to send GET {url}"))?;
        Self::parse_json_response(resp).await
    }

    pub async fn download_note(&self, note_id: &str) -> Result<NoteDownloadResponse> {
        let url = format!("{}/notes/{note_id}", self.base_url);
        let builder = self.require_auth(self.http.get(&url))?;
        let resp = builder
            .send()
            .await
            .with_context(|| format!("failed to send GET {url}"))?;
        Self::parse_json_response(resp).await
    }

    pub async fn delete_note(&self, note_id: &str) -> Result<()> {
        let url = format!("{}/notes/{note_id}", self.base_url);
        let builder = self.require_auth(self.http.delete(&url))?;
        let resp = builder
            .send()
            .await
            .with_context(|| format!("failed to send DELETE {url}"))?;
        Self::parse_empty_response(resp).await
    }

    pub async fn create_share(
        &self,
        note_id: &str,
        req: &CreateShareRequest,
    ) -> Result<CreateShareResponse> {
        let url = format!("{}/notes/{note_id}/share", self.base_url);
        let builder = self.require_auth(self.http.post(&url))?;
        let resp = builder
            .json(req)
            .send()
            .await
            .with_context(|| format!("failed to send POST {url}"))?;
        Self::parse_json_response(resp).await
    }

    pub async fn revoke_share(&self, token: &str) -> Result<()> {
        let url = format!("{}/share/{token}", self.base_url);
        let builder = self.require_auth(self.http.delete(&url))?;
        let resp = builder
            .send()
            .await
            .with_context(|| format!("failed to send DELETE {url}"))?;
        Self::parse_empty_response(resp).await
    }

    pub async fn fetch_share(&self, token: &str) -> Result<NoteDownloadResponse> {
        let url = format!("{}/share/{token}", self.base_url);
        // Optional auth: sends Bearer token if logged in (required when `require_auth = true`).
        // The decryption key (#key=...) is NEVER included in the HTTP request.
        let builder = self.optional_auth(self.http.get(&url));
        let resp = builder
            .send()
            .await
            .with_context(|| format!("failed to send GET {url}"))?;
        Self::parse_json_response(resp).await
    }

    pub async fn e2ee_share(&self, req: &E2eeShareRequest) -> Result<()> {
        let url = format!("{}/e2ee/share", self.base_url);
        let builder = self.require_auth(self.http.post(&url))?;
        let resp = builder
            .json(req)
            .send()
            .await
            .with_context(|| format!("failed to send POST {url}"))?;
        Self::parse_empty_response(resp).await
    }

    pub async fn e2ee_inbox(&self) -> Result<Vec<E2eeInboxItem>> {
        let url = format!("{}/e2ee/inbox", self.base_url);
        let builder = self.require_auth(self.http.get(&url))?;
        let resp = builder
            .send()
            .await
            .with_context(|| format!("failed to send GET {url}"))?;
        Self::parse_json_response(resp).await
    }
}
