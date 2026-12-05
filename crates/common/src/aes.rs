//! AES-256-GCM symmetric encryption module (Owner: Person 2).
//!
//! Responsibilities for Person 2:
//! - Generate random 256-bit (32-byte) note keys and 96-bit (12-byte) nonces using `OsRng`.
//! - Encrypt plaintext notes with `aes_gcm::Aes256Gcm` before uploading to the server.
//! - Decrypt downloaded ciphertext + nonce back into plaintext bytes.
//! - Wrap/zeroize sensitive key material with `zeroize::Zeroizing`.

use crate::error::CommonError;

/// Encrypts `plaintext` with a 32-byte AES-256-GCM key and a fresh 12-byte random nonce.
/// Returns `(ciphertext, nonce)`.
pub fn encrypt_note(_key: &[u8; 32], _plaintext: &[u8]) -> Result<(Vec<u8>, [u8; 12]), CommonError> {
    todo!("Person 2: implement AES-256-GCM note encryption")
}

/// Decrypts `ciphertext` using a 32-byte AES-256-GCM key and 12-byte `nonce`.
pub fn decrypt_note(
    _key: &[u8; 32],
    _nonce: &[u8; 12],
    _ciphertext: &[u8],
) -> Result<Vec<u8>, CommonError> {
    todo!("Person 2: implement AES-256-GCM note decryption")
}
