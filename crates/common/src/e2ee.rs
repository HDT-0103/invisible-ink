//! End-to-End Encrypted (E2EE) key exchange module (Owner: Person 3).
//!
//! Bài toán: Alice có khóa AES `K` của một note (chỉ nằm trên máy Alice). Cần đưa `K` cho Bob
//! qua server mà server không biết `K`. Cách làm giống ECIES / HPKE (RFC 9180):
//!
//! ```text
//! Alice: e ngẫu nhiên (khóa tạm), E = e·G
//!        S   = X25519(e, B)                       // B = pubkey của Bob lấy từ server
//!        KEK = HKDF-SHA256(salt = E‖B, ikm = S, info = HKDF_INFO)
//!        wrapped = AES-256-GCM(KEK, nonce, K, aad = note_id)
//!        gửi (E, wrapped, nonce) lên server, hủy e
//! Bob:   S   = X25519(b, E)                       // bằng đúng S của Alice vì e·b·G = b·e·G
//!        KEK = HKDF-SHA256(...) giống hệt → mở wrapped ra K
//! ```
//!
//! Server có `E`, `B`, `wrapped`, `nonce` nhưng không có `e` (đã hủy) hay `b` (chỉ Bob giữ)
//! nên không tính được `S` → không có `KEK` → không mở được `K`.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret, StaticSecret};
use zeroize::Zeroizing;

use crate::aes::{generate_nonce, KEY_SIZE, NONCE_SIZE};
use crate::error::CommonError;

/// Độ dài khóa X25519 (cả khóa bí mật lẫn pubkey) tính bằng byte.
pub const X25519_KEY_SIZE: usize = 32;

/// Độ dài khóa note sau khi bọc: 32 byte khóa + 16 byte tag GCM.
/// Server dùng hằng số này để từ chối payload sai độ dài (400).
pub const WRAPPED_KEY_SIZE: usize = KEY_SIZE + 16;

/// Nhãn "mục đích" cho bước Expand của HKDF. Có số phiên bản để sau này đổi thuật toán
/// thì khóa cũ và mới không bao giờ trùng nhau (domain separation).
const HKDF_INFO: &[u8] = b"invisible-ink/e2ee/v1/key-wrap";

/// Kết quả của `wrap_note_key_for_recipient`: `(ephemeral_pubkey E, wrapped_note_key 48 byte, key_nonce)`.
/// Cả ba đều công khai được: client gửi nguyên bộ này lên server.
pub type WrappedNoteKey = ([u8; X25519_KEY_SIZE], Vec<u8>, [u8; NONCE_SIZE]);

/// Sinh cặp khóa danh tính X25519 dài hạn, trả về `(secret_key, public_key)`.
///
/// `secret_key` bọc trong `Zeroizing` để khi biến ra khỏi phạm vi, 32 byte bị ghi đè bằng 0
/// thay vì nằm lại trong RAM. `public_key` công khai nên trả mảng trần.
pub fn generate_identity_keypair() -> (Zeroizing<[u8; X25519_KEY_SIZE]>, [u8; X25519_KEY_SIZE]) {
    // OsRng = nguồn ngẫu nhiên của hệ điều hành (CSPRNG), không dùng rand::thread_rng cho khóa.
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    // `secret` (StaticSecret) tự zeroize khi drop ở cuối hàm; bản sao trả ra cũng được bọc.
    (Zeroizing::new(secret.to_bytes()), public.to_bytes())
}

/// Tính lại pubkey `B = b·G` từ khóa bí mật `b` (chiều dễ; chiều ngược lại là ECDLP).
/// Client dùng để tự in fingerprint của mình mà không phải tin bản pubkey trên server.
pub fn public_key_from_secret(secret: &[u8; X25519_KEY_SIZE]) -> [u8; X25519_KEY_SIZE] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

/// Dấu vân tay (fingerprint) của một pubkey X25519: SHA-256, viết hex, chia nhóm 4 ký tự.
///
/// Chống MITM: server có thể tráo pubkey của Bob bằng pubkey của chính nó. Alice so dấu vân
/// tay CLI in ra với dấu vân tay Bob đọc cho qua kênh khác (gặp mặt, gọi điện). Khớp thì
/// đúng là khóa của Bob. Băm toàn bộ 32 byte nên đổi 1 bit pubkey là đổi hẳn chuỗi này.
pub fn fingerprint(pubkey: &[u8; X25519_KEY_SIZE]) -> String {
    use sha2::Digest;
    let hex: String = Sha256::digest(pubkey)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).expect("hex is ASCII"))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Từ shared secret ECDH dẫn xuất khóa bọc (KEK) 32 byte. Dùng chung cho cả wrap và unwrap
/// để hai bên chắc chắn ra cùng một KEK.
///
/// - `ephemeral_pubkey` = `E`, `recipient_pubkey` = `B`. Salt = `E‖B` ràng buộc KEK với đúng
///   cặp khóa của lần share này.
fn derive_kek(
    shared: &SharedSecret,
    ephemeral_pubkey: &[u8; X25519_KEY_SIZE],
    recipient_pubkey: &[u8; X25519_KEY_SIZE],
) -> Result<Zeroizing<[u8; KEY_SIZE]>, CommonError> {
    // Pubkey "bậc thấp" (ví dụ toàn 0) làm shared secret thành hằng số đã biết (toàn 0), bất
    // kể khóa bí mật là gì → kẻ tấn công đoán được KEK. was_contributory() phát hiện chuyện đó.
    if !shared.was_contributory() {
        return Err(CommonError::InvalidKey(
            "low-order X25519 public key (non-contributory shared secret)".to_string(),
        ));
    }

    let mut salt = [0u8; 2 * X25519_KEY_SIZE];
    salt[..X25519_KEY_SIZE].copy_from_slice(ephemeral_pubkey);
    salt[X25519_KEY_SIZE..].copy_from_slice(recipient_pubkey);

    // Extract: S (tọa độ điểm, không đều) → PRK ngẫu nhiên đều. Expand: PRK + info → KEK.
    let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
    let mut kek = Zeroizing::new([0u8; KEY_SIZE]);
    hk.expand(HKDF_INFO, kek.as_mut())
        .map_err(|e| CommonError::KeyDerivationFailed(format!("HKDF expand: {e}")))?;
    Ok(kek)
}

/// Bọc khóa note 32 byte cho người nhận có pubkey `recipient_pubkey`.
///
/// `note_id` được đưa vào AAD: không mã hóa nhưng được tag GCM bảo vệ. Nếu ai đó lấy
/// `wrapped` của note A gán sang note B thì unwrap với `note_id` của B sẽ lỗi.
///
/// Trả về `(ephemeral_pubkey, wrapped_note_key /* 48 byte */, key_nonce)`.
pub fn wrap_note_key_for_recipient(
    recipient_pubkey: &[u8; X25519_KEY_SIZE],
    note_key: &[u8; KEY_SIZE],
    note_id: &str,
) -> Result<WrappedNoteKey, CommonError> {
    let recipient = PublicKey::from(*recipient_pubkey);

    // Khóa tạm mới cho MỖI lần share. EphemeralSecret không cho lưu/serialize, và
    // diffie_hellman() lấy luôn quyền sở hữu (move) → dùng đúng một lần rồi bị hủy + zeroize.
    let ephemeral_secret = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_public = PublicKey::from(&ephemeral_secret);
    let shared = ephemeral_secret.diffie_hellman(&recipient); // SharedSecret tự zeroize khi drop

    let kek = derive_kek(&shared, ephemeral_public.as_bytes(), recipient_pubkey)?;

    let cipher = Aes256Gcm::new_from_slice(kek.as_ref())
        .map_err(|e| CommonError::InvalidKey(format!("invalid KEK: {e}")))?;
    // KEK mới hoàn toàn cho mỗi lần share nên không có nguy cơ trùng (key, nonce);
    // vẫn dùng nonce ngẫu nhiên cho nhất quán với aes.rs.
    let nonce = generate_nonce();
    let wrapped = cipher
        .encrypt(
            &Nonce::from(nonce),
            Payload {
                msg: note_key,
                aad: note_id.as_bytes(),
            },
        )
        .map_err(|e| CommonError::EncryptionFailed(format!("key wrap: {e}")))?;

    Ok((ephemeral_public.to_bytes(), wrapped, nonce))
}

/// Mở bọc khóa note bằng khóa bí mật của người nhận và `ephemeral_pubkey` của người gửi.
///
/// BÀI CỦA NGƯỜI 3 — làm ngược lại `wrap_note_key_for_recipient`. Gợi ý từng bước:
/// 1. Kiểm tra `encrypted_note_key.len() == WRAPPED_KEY_SIZE`, sai → `CommonError::InvalidKey`.
/// 2. `StaticSecret::from(*recipient_secret)` → `b`;  `PublicKey::from(*ephemeral_pubkey)` → `E`.
/// 3. `S = b.diffie_hellman(&E)`.
/// 4. Pubkey của chính mình `B = PublicKey::from(&b)` (cần cho salt `E‖B`).
/// 5. `derive_kek(&S, ephemeral_pubkey, B.as_bytes())?`.
/// 6. Tạo `Aes256Gcm` từ KEK, `decrypt` với `Payload { msg, aad: note_id }`.
///    Lỗi → `CommonError::DecryptionFailed` (KHÔNG nói rõ lý do: sai khóa hay bị sửa).
/// 7. Kết quả `decrypt` là `Vec<u8>` chứa khóa → bọc ngay trong `Zeroizing`, kiểm tra dài 32,
///    copy sang `Zeroizing<[u8; 32]>` rồi trả về (xem `aes::decode_key_url_safe` làm mẫu).
pub fn unwrap_note_key(
    recipient_secret: &[u8; X25519_KEY_SIZE],
    ephemeral_pubkey: &[u8; X25519_KEY_SIZE],
    encrypted_note_key: &[u8],
    key_nonce: &[u8; NONCE_SIZE],
    note_id: &str,
) -> Result<Zeroizing<[u8; KEY_SIZE]>, CommonError> {
    if encrypted_note_key.len() != WRAPPED_KEY_SIZE {
        return Err(CommonError::InvalidKey(
            "the size of encrypted note key must be equal to the size of wrapped key".to_string(),
        ));
    }
    let b = StaticSecret::from(*recipient_secret);
    let eph_pub = PublicKey::from(*ephemeral_pubkey);
    let shared = b.diffie_hellman(&eph_pub);
    let my_pub = PublicKey::from(&b);
    let kek = derive_kek(&shared, ephemeral_pubkey, my_pub.as_bytes())?;
    let cipher = Aes256Gcm::new_from_slice(kek.as_ref())
        .map_err(|e| CommonError::InvalidKey(format!("invalid KEK: {e}")))?;
    let unwrapped = cipher
        .decrypt(
            key_nonce.into(),
            Payload {
                msg: encrypted_note_key,
                aad: note_id.as_bytes(),
            },
        )
        .map_err(|e| CommonError::DecryptionFailed(format!("key unwrap: {e}")))?;
    let plaintext = Zeroizing::new(unwrapped);
    if plaintext.len() != KEY_SIZE {
        return Err(CommonError::InvalidKey("Decryption failed!".to_string()));
    }
    let mut key = Zeroizing::new([0u8; KEY_SIZE]);
    key.copy_from_slice(&plaintext);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes::generate_key;

    const NOTE_ID: &str = "3f2b8c1e-0000-4000-8000-000000000001";

    // ---------- Chạy được ngay (chỉ cần wrap) ----------

    #[test]
    fn identity_keypair_public_matches_secret() {
        let (secret, public) = generate_identity_keypair();
        let recomputed = PublicKey::from(&StaticSecret::from(*secret));
        assert_eq!(recomputed.to_bytes(), public);
    }

    #[test]
    fn wrapped_key_has_expected_length() {
        let (_, bob_pub) = generate_identity_keypair();
        let k = generate_key();
        let (_, wrapped, _) = wrap_note_key_for_recipient(&bob_pub, &k, NOTE_ID).unwrap();
        assert_eq!(wrapped.len(), WRAPPED_KEY_SIZE);
        assert_ne!(
            &wrapped[..KEY_SIZE],
            k.as_slice(),
            "khóa không được nằm ở dạng rõ"
        );
    }

    #[test]
    fn each_wrap_uses_fresh_ephemeral_key() {
        let (_, bob_pub) = generate_identity_keypair();
        let k = generate_key();
        let (e1, w1, _) = wrap_note_key_for_recipient(&bob_pub, &k, NOTE_ID).unwrap();
        let (e2, w2, _) = wrap_note_key_for_recipient(&bob_pub, &k, NOTE_ID).unwrap();
        assert_ne!(e1, e2, "mỗi lần share phải sinh khóa tạm mới");
        assert_ne!(w1, w2);
    }

    #[test]
    fn all_zero_recipient_pubkey_is_rejected() {
        let k = generate_key();
        let err = wrap_note_key_for_recipient(&[0u8; 32], &k, NOTE_ID).unwrap_err();
        assert!(matches!(err, CommonError::InvalidKey(_)));
    }

    /// Kiểm tra lúc biên dịch: nếu ai đó tắt feature `aes/zeroize` trong Cargo.toml thì test này
    /// không compile được → không thể vô tình mất việc xóa lịch khóa AES (suy ra từ KEK) khi drop.
    #[test]
    fn aes_key_schedule_is_zeroized_on_drop() {
        fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
        assert_zeroize_on_drop::<aes::Aes256>();
    }

    #[test]
    fn fingerprint_is_stable_and_sensitive_to_every_bit() {
        let (_, public) = generate_identity_keypair();
        let fp = fingerprint(&public);
        assert_eq!(fp, fingerprint(&public));
        assert_eq!(fp.len(), 64 + 15, "64 ký tự hex + 15 dấu cách");
        let mut other = public;
        other[31] ^= 0x01;
        assert_ne!(fp, fingerprint(&other));
    }

    // ---------- Cần unwrap_note_key (bài của Người 3) — đây là "đề bài" phải làm cho pass ----------

    #[test]
    fn alice_wraps_bob_unwraps() {
        let (bob_secret, bob_pub) = generate_identity_keypair();
        let k = generate_key();
        let (e, wrapped, nonce) = wrap_note_key_for_recipient(&bob_pub, &k, NOTE_ID).unwrap();
        let got = unwrap_note_key(&bob_secret, &e, &wrapped, &nonce, NOTE_ID).unwrap();
        assert_eq!(*got, *k);
    }

    #[test]
    fn tampered_wrapped_key_fails() {
        let (bob_secret, bob_pub) = generate_identity_keypair();
        let k = generate_key();
        let (e, mut wrapped, nonce) = wrap_note_key_for_recipient(&bob_pub, &k, NOTE_ID).unwrap();
        wrapped[0] ^= 0x01;
        let err = unwrap_note_key(&bob_secret, &e, &wrapped, &nonce, NOTE_ID).unwrap_err();
        assert!(matches!(err, CommonError::DecryptionFailed(_)));
    }

    #[test]
    fn tampered_ephemeral_pubkey_fails() {
        let (bob_secret, bob_pub) = generate_identity_keypair();
        let k = generate_key();
        let (mut e, wrapped, nonce) = wrap_note_key_for_recipient(&bob_pub, &k, NOTE_ID).unwrap();
        e[0] ^= 0x01;
        assert!(unwrap_note_key(&bob_secret, &e, &wrapped, &nonce, NOTE_ID).is_err());
    }

    #[test]
    fn wrapped_key_moved_to_other_note_fails() {
        let (bob_secret, bob_pub) = generate_identity_keypair();
        let k = generate_key();
        let (e, wrapped, nonce) = wrap_note_key_for_recipient(&bob_pub, &k, NOTE_ID).unwrap();
        let err = unwrap_note_key(&bob_secret, &e, &wrapped, &nonce, "other-note").unwrap_err();
        assert!(matches!(err, CommonError::DecryptionFailed(_)));
    }

    #[test]
    fn wrong_length_wrapped_key_rejected() {
        let (bob_secret, bob_pub) = generate_identity_keypair();
        let k = generate_key();
        let (e, wrapped, nonce) = wrap_note_key_for_recipient(&bob_pub, &k, NOTE_ID).unwrap();
        let err = unwrap_note_key(&bob_secret, &e, &wrapped[..40], &nonce, NOTE_ID).unwrap_err();
        assert!(matches!(err, CommonError::InvalidKey(_)));
    }

    #[test]
    fn eve_cannot_unwrap_share_for_bob() {
        let (_bob_secret, bob_pub) = generate_identity_keypair();
        let (eve_secret, _eve_pub) = generate_identity_keypair();
        let k = generate_key();
        let (e, wrapped, nonce) = wrap_note_key_for_recipient(&bob_pub, &k, NOTE_ID).unwrap();
        let err = unwrap_note_key(&eve_secret, &e, &wrapped, &nonce, NOTE_ID).unwrap_err();
        assert!(matches!(err, CommonError::DecryptionFailed(_)));
    }
}
