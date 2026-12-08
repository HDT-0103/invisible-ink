//! AES-256-GCM symmetric encryption module (Owner: Person 2).
//!
//! Responsibilities for Person 2:
//! - Generate random 256-bit (32-byte) note keys and 96-bit (12-byte) nonces using `OsRng`.
//! - Encrypt plaintext notes with `aes_gcm::Aes256Gcm` before uploading to the server.
//! - Decrypt downloaded ciphertext + nonce back into plaintext bytes.
//! - Wrap/zeroize sensitive key material with `zeroize::Zeroizing`.
//! - Provide Base64 helpers: URL-safe without padding (`URL_SAFE_NO_PAD`) for URL fragments
//!   and Standard Base64 (`STANDARD`) for JSON payloads.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine as _,
};
use rand::{rngs::OsRng, RngCore};
use zeroize::Zeroizing;

use crate::error::CommonError;

/// AES-256 key length in bytes (256 bits).
pub const KEY_SIZE: usize = 32;

/// AES-GCM standard nonce length in bytes (96 bits).
pub const NONCE_SIZE: usize = 12;

/// Generates a cryptographically secure random 256-bit AES key using `OsRng`.
/// Wrapped in `Zeroizing` so the key is overwritten with zeros in RAM when dropped.
pub fn generate_key() -> Zeroizing<[u8; KEY_SIZE]> {
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    OsRng.fill_bytes(key.as_mut());
    key
}

/// Generates a cryptographically secure random 96-bit nonce using `OsRng`.
pub fn generate_nonce() -> [u8; NONCE_SIZE] {
    let mut nonce = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Encrypts `plaintext` with a 32-byte AES-256-GCM key and a fresh 12-byte random nonce.
/// Returns `(ciphertext_with_16byte_auth_tag, nonce)`.
pub fn encrypt_note(
    key: &[u8; KEY_SIZE],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; NONCE_SIZE]), CommonError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CommonError::InvalidKey(format!("invalid AES-256 key: {e}")))?;

    let nonce_bytes = generate_nonce();
    let nonce = Nonce::from(nonce_bytes);

    let ciphertext = cipher
        .encrypt(&nonce, plaintext)
        .map_err(|e| CommonError::EncryptionFailed(format!("AES-256-GCM encrypt error: {e}")))?;

    Ok((ciphertext, nonce_bytes))
}

/// Decrypts `ciphertext` using a 32-byte AES-256-GCM key and 12-byte `nonce`.
/// Verifies the 128-bit GCM authentication tag; any modification to ciphertext, nonce, or key
/// will return `CommonError::DecryptionFailed`.
pub fn decrypt_note(
    key: &[u8; KEY_SIZE],
    nonce: &[u8; NONCE_SIZE],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CommonError> {
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CommonError::InvalidKey(format!("invalid AES-256 key: {e}")))?;

    let nonce_ga = Nonce::from(*nonce);

    cipher.decrypt(&nonce_ga, ciphertext).map_err(|_| {
        CommonError::DecryptionFailed(
            "AES-256-GCM authentication failed (wrong key, wrong nonce, or tampered ciphertext)"
                .to_string(),
        )
    })
}

/// Encodes a 32-byte AES key into URL-safe Base64 without padding (`URL_SAFE_NO_PAD`)
/// for safe placement in URL fragments (`#key=<encoded>`).
pub fn encode_key_url_safe(key: &[u8; KEY_SIZE]) -> String {
    URL_SAFE_NO_PAD.encode(key)
}

/// Encodes arbitrary bytes into URL-safe Base64 without padding (`URL_SAFE_NO_PAD`),
/// e.g. for cryptographically random share tokens.
pub fn encode_url_safe(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes a URL-safe Base64 (no padding) string into a zeroizing 32-byte AES key.
pub fn decode_key_url_safe(encoded: &str) -> Result<Zeroizing<[u8; KEY_SIZE]>, CommonError> {
    let decoded = Zeroizing::new(URL_SAFE_NO_PAD.decode(encoded.trim())?);
    if decoded.len() != KEY_SIZE {
        return Err(CommonError::InvalidKey(format!(
            "expected {KEY_SIZE}-byte AES key, got {} bytes",
            decoded.len()
        )));
    }
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    key.copy_from_slice(&decoded);
    Ok(key)
}

/// Encodes arbitrary bytes into Standard Base64 (`STANDARD`) for JSON API payloads.
pub fn encode_standard(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Decodes Standard Base64 (`STANDARD`) bytes from JSON API payloads.
pub fn decode_standard(encoded: &str) -> Result<Vec<u8>, CommonError> {
    Ok(STANDARD.decode(encoded.trim())?)
}

/// Decodes a 12-byte nonce from Standard Base64 (`STANDARD`).
pub fn decode_nonce_standard(encoded: &str) -> Result<[u8; NONCE_SIZE], CommonError> {
    let decoded = STANDARD.decode(encoded.trim())?;
    if decoded.len() != NONCE_SIZE {
        return Err(CommonError::InvalidKey(format!(
            "expected {NONCE_SIZE}-byte nonce, got {} bytes",
            decoded.len()
        )));
    }
    let mut nonce = [0u8; NONCE_SIZE];
    nonce.copy_from_slice(&decoded);
    Ok(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_encrypt_decrypt_text_roundtrip() {
        let key = generate_key();
        let plaintext = b"Invisible Ink - Zero-Knowledge AES-256-GCM Secret Note!";

        let (ciphertext, nonce) = encrypt_note(&key, plaintext).expect("encryption should succeed");
        assert_ne!(ciphertext.as_slice(), plaintext);
        // AES-GCM appends a 16-byte authentication tag
        assert_eq!(ciphertext.len(), plaintext.len() + 16);

        let decrypted =
            decrypt_note(&key, &nonce, &ciphertext).expect("decryption should succeed");
        assert_eq!(decrypted.as_slice(), plaintext);
    }

    #[test]
    fn test_encrypt_decrypt_binary_payload_roundtrip() {
        let key = generate_key();
        // Simulate binary file bytes (e.g. PDF magic header + all byte values 0..=255)
        let mut binary_data = b"%PDF-1.7\n%\xE2\xE3\xCF\xD3\n".to_vec();
        for _ in 0..16 {
            binary_data.extend(0u8..=255u8);
        }

        let (ciphertext, nonce) = encrypt_note(&key, &binary_data).expect("encrypt binary");
        let decrypted = decrypt_note(&key, &nonce, &ciphertext).expect("decrypt binary");
        assert_eq!(decrypted, binary_data);
    }

    #[test]
    fn test_encrypt_decrypt_empty_payload() {
        let key = generate_key();
        let (ciphertext, nonce) = encrypt_note(&key, b"").expect("encrypt empty");
        assert_eq!(ciphertext.len(), 16);
        let decrypted = decrypt_note(&key, &nonce, &ciphertext).expect("decrypt empty");
        assert!(decrypted.is_empty());
    }

    #[test]
    fn test_unique_nonces_for_same_key_and_plaintext() {
        let key = generate_key();
        let plaintext = b"identical message";

        let (ct1, nonce1) = encrypt_note(&key, plaintext).unwrap();
        let (ct2, nonce2) = encrypt_note(&key, plaintext).unwrap();

        assert_ne!(nonce1, nonce2, "nonces must be randomly generated per encryption");
        assert_ne!(ct1, ct2, "ciphertexts must differ when nonces differ");
    }

    #[test]
    fn test_tampered_ciphertext_fails_auth_tag() {
        let key = generate_key();
        let plaintext = b"confidential financial report";

        let (mut ciphertext, nonce) = encrypt_note(&key, plaintext).unwrap();
        // Flip 1 bit in the ciphertext
        ciphertext[0] ^= 0x01;

        let err = decrypt_note(&key, &nonce, &ciphertext).unwrap_err();
        assert!(matches!(err, CommonError::DecryptionFailed(_)));
    }

    #[test]
    fn test_tampered_nonce_fails_auth_tag() {
        let key = generate_key();
        let plaintext = b"confidential financial report";

        let (ciphertext, mut nonce) = encrypt_note(&key, plaintext).unwrap();
        nonce[0] ^= 0xFF;

        let err = decrypt_note(&key, &nonce, &ciphertext).unwrap_err();
        assert!(matches!(err, CommonError::DecryptionFailed(_)));
    }

    #[test]
    fn test_wrong_key_fails_auth_tag() {
        let key1 = generate_key();
        let key2 = generate_key();
        let plaintext = b"secret message";

        let (ciphertext, nonce) = encrypt_note(&key1, plaintext).unwrap();
        let err = decrypt_note(&key2, &nonce, &ciphertext).unwrap_err();
        assert!(matches!(err, CommonError::DecryptionFailed(_)));
    }

    #[test]
    fn test_key_url_safe_base64_roundtrip_no_padding() {
        let key = generate_key();
        let encoded = encode_key_url_safe(&key);

        assert!(!encoded.contains('='), "URL-safe key must not have padding");
        assert!(!encoded.contains('+'), "URL-safe key must not contain '+'");
        assert!(!encoded.contains('/'), "URL-safe key must not contain '/'");

        let decoded = decode_key_url_safe(&encoded).expect("decode key");
        assert_eq!(*decoded, *key);
    }

    #[test]
    fn test_invalid_key_length_rejected() {
        let short_b64 = URL_SAFE_NO_PAD.encode([1u8; 16]);
        let err = decode_key_url_safe(&short_b64).unwrap_err();
        assert!(matches!(err, CommonError::InvalidKey(_)));
    }
}
