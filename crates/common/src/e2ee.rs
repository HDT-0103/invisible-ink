//! End-to-End Encrypted (E2EE) key exchange module (Owner: Person 3).
//!
//! Responsibilities for Person 3:
//! - Generate long-term X25519 identity keypairs (`StaticSecret` + `PublicKey`) and serialize cleanly.
//! - Generate ephemeral X25519 keypairs per E2EE share for forward secrecy.
//! - Perform ECDH (`x25519-dalek`) + HKDF-SHA256 (`hkdf` + `sha2`) to derive a 32-byte key-wrapping key.
//! - Encrypt/decrypt the note's 32-byte AES key using the derived wrapping key (AES-256-GCM).
//! - Ensure all secret keys and intermediate shared secrets are zeroized on drop (`zeroize`).

use crate::error::CommonError;

/// Generates a new X25519 identity keypair returning `(secret_key_bytes, public_key_bytes)`.
pub fn generate_identity_keypair() -> ([u8; 32], [u8; 32]) {
    todo!("Person 3: implement X25519 identity keypair generation")
}

/// Wraps a 32-byte note key for `recipient_pubkey` using an ephemeral X25519 keypair + HKDF-SHA256.
/// Returns `(ephemeral_pubkey, encrypted_note_key, key_nonce)`.
pub fn wrap_note_key_for_recipient(
    _recipient_pubkey: &[u8; 32],
    _note_key: &[u8; 32],
) -> Result<([u8; 32], Vec<u8>, [u8; 12]), CommonError> {
    todo!("Person 3: implement X25519 + HKDF-SHA256 + AES-256-GCM key wrapping")
}

/// Unwraps a 32-byte note key using the recipient's X25519 secret key and sender's `ephemeral_pubkey`.
pub fn unwrap_note_key(
    _recipient_secret: &[u8; 32],
    _ephemeral_pubkey: &[u8; 32],
    _encrypted_note_key: &[u8],
    _key_nonce: &[u8; 12],
) -> Result<[u8; 32], CommonError> {
    todo!("Person 3: implement E2EE note key unwrapping with Zeroize")
}
