use serde::{Deserialize, Serialize};

// ---------------------------------------------------------------------------
// Auth DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegisterRequest {
    pub username: String,
    pub password: String,
    pub x25519_public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthResponse {
    pub access_token: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PubKeyResponse {
    pub username: String,
    pub x25519_public_key: String,
}

// ---------------------------------------------------------------------------
// Notes DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadNoteRequest {
    pub filename: String,
    pub ciphertext_b64: String,
    pub nonce_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UploadNoteResponse {
    pub note_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteSummary {
    pub id: String,
    pub filename: String,
    pub created_at: i64,
    /// Share links that can still be opened: not revoked, not expired, views left.
    pub active_shares: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteDownloadResponse {
    pub id: String,
    pub filename: String,
    pub ciphertext_b64: String,
    pub nonce_b64: String,
    pub created_at: i64,
}

// ---------------------------------------------------------------------------
// URL Share DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateShareRequest {
    pub expires_in_secs: i64,
    pub max_views: i64,
    pub require_auth: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CreateShareResponse {
    pub share_token: String,
    pub expires_at: i64,
}

// ---------------------------------------------------------------------------
// E2EE Share DTOs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeShareRequest {
    pub recipient_username: String,
    pub note_id: String,
    pub ephemeral_pubkey: String,
    pub encrypted_note_key_b64: String,
    pub key_nonce_b64: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct E2eeInboxItem {
    pub share_id: String,
    pub note_id: String,
    pub filename: String,
    pub sender_username: String,
    pub ephemeral_pubkey: String,
    pub encrypted_note_key_b64: String,
    pub key_nonce_b64: String,
    pub ciphertext_b64: String,
    pub note_nonce_b64: String,
    pub created_at: i64,
}

// ---------------------------------------------------------------------------
// Error DTO
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApiErrorResponse {
    pub error: String,
}
