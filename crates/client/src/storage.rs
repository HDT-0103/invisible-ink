//! Local client-side storage for JWT session tokens and AES-256-GCM note keys.
//!
//! All secret material (AES note keys and session tokens) stays strictly on the client
//! machine and is never transmitted to the Invisible Ink server.

use std::{collections::HashMap, fs, path::PathBuf};

use anyhow::{Context, Result};
use common::{
    aes::{decode_key_url_safe, decode_standard, encode_key_url_safe, encode_standard, KEY_SIZE},
    e2ee::X25519_KEY_SIZE,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionData {
    pub username: String,
    pub access_token: String,
    pub expires_at: i64,
}

#[derive(Debug, Clone)]
pub struct LocalStore {
    dir: PathBuf,
}

impl LocalStore {
    /// Resolves the client data directory from `--data-dir`, `INVISIBLE_INK_DIR`,
    /// or defaults to `~/.invisible-ink`.
    pub fn new(custom_dir: Option<PathBuf>) -> Result<Self> {
        let dir = if let Some(path) = custom_dir {
            path
        } else if let Ok(env_dir) = std::env::var("INVISIBLE_INK_DIR") {
            PathBuf::from(env_dir)
        } else {
            default_data_dir()
        };

        fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create client data directory {}", dir.display()))?;

        Ok(Self { dir })
    }

    fn session_path(&self) -> PathBuf {
        self.dir.join("session.json")
    }

    fn keys_path(&self) -> PathBuf {
        self.dir.join("note_keys.json")
    }

    pub fn save_session(&self, session: &SessionData) -> Result<()> {
        let json = serde_json::to_string_pretty(session)?;
        fs::write(self.session_path(), json).context("failed to write session.json")
    }

    pub fn load_session(&self) -> Result<Option<SessionData>> {
        let path = self.session_path();
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(&path).context("failed to read session.json")?;
        let session = serde_json::from_str(&raw).context("failed to parse session.json")?;
        Ok(Some(session))
    }

    pub fn save_note_key(&self, note_id: &str, key: &[u8; KEY_SIZE]) -> Result<()> {
        let mut keys = self.load_all_note_keys()?;
        keys.insert(note_id.to_string(), encode_key_url_safe(key));
        self.write_all_note_keys(&keys)
    }

    pub fn load_note_key(&self, note_id: &str) -> Result<Option<Zeroizing<[u8; KEY_SIZE]>>> {
        let keys = self.load_all_note_keys()?;
        match keys.get(note_id) {
            Some(encoded) => Ok(Some(decode_key_url_safe(encoded)?)),
            None => Ok(None),
        }
    }

    pub fn remove_note_key(&self, note_id: &str) -> Result<()> {
        let mut keys = self.load_all_note_keys()?;
        if keys.remove(note_id).is_some() {
            self.write_all_note_keys(&keys)?;
        }
        Ok(())
    }

    fn load_all_note_keys(&self) -> Result<HashMap<String, String>> {
        let path = self.keys_path();
        if !path.exists() {
            return Ok(HashMap::new());
        }
        let raw = fs::read_to_string(&path).context("failed to read note_keys.json")?;
        let map = serde_json::from_str(&raw).context("failed to parse note_keys.json")?;
        Ok(map)
    }

    fn write_all_note_keys(&self, keys: &HashMap<String, String>) -> Result<()> {
        let json = serde_json::to_string_pretty(keys)?;
        fs::write(self.keys_path(), json).context("failed to write note_keys.json")
    }

    // --- E2EE identity keys (Person 3) ---------------------------------------------------

    fn identity_path(&self) -> PathBuf {
        self.dir.join("identity_key.json")
    }

    /// Lưu khóa bí mật X25519 của `username`. File là map `username -> secret (Base64)` để
    /// đăng ký tài khoản thứ hai trong cùng thư mục không xóa mất khóa của tài khoản trước
    /// (mất khóa = không bao giờ mở lại được inbox cũ).
    pub fn save_identity_key(&self, username: &str, secret: &[u8; X25519_KEY_SIZE]) -> Result<()> {
        let mut keys = self.load_all_identity_keys()?;
        keys.insert(username.to_string(), encode_standard(secret));
        let json = Zeroizing::new(serde_json::to_string_pretty(&keys)?);
        write_private_file(&self.identity_path(), json.as_bytes())
            .context("failed to write identity_key.json")
    }

    pub fn load_identity_key(
        &self,
        username: &str,
    ) -> Result<Option<Zeroizing<[u8; X25519_KEY_SIZE]>>> {
        let keys = self.load_all_identity_keys()?;
        let Some(encoded) = keys.get(username) else {
            return Ok(None);
        };
        let bytes = Zeroizing::new(decode_standard(encoded)?);
        let mut secret = Zeroizing::new([0u8; X25519_KEY_SIZE]);
        if bytes.len() != X25519_KEY_SIZE {
            anyhow::bail!("identity key for '{username}' is corrupted");
        }
        secret.copy_from_slice(&bytes);
        Ok(Some(secret))
    }

    fn load_all_identity_keys(&self) -> Result<HashMap<String, String>> {
        let path = self.identity_path();
        if !path.exists() {
            return Ok(HashMap::new());
        }
        let raw =
            Zeroizing::new(fs::read_to_string(&path).context("failed to read identity_key.json")?);
        serde_json::from_str(&raw).context("failed to parse identity_key.json")
    }
}

/// Ghi file chỉ chủ sở hữu đọc/ghi được (0600 trên Unix): khóa bí mật không được để
/// người dùng khác trên cùng máy đọc. `set_permissions` sửa cả file đã tồn tại từ trước,
/// vì `mode()` chỉ có tác dụng lúc tạo file mới.
fn write_private_file(path: &std::path::Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(0o600);
        let mut file = options.open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(data)?;
    }
    #[cfg(not(unix))]
    options.open(path)?.write_all(data)?;
    Ok(())
}

fn default_data_dir() -> PathBuf {
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".invisible-ink");
    }
    if let Ok(user_profile) = std::env::var("USERPROFILE") {
        return PathBuf::from(user_profile).join(".invisible-ink");
    }
    PathBuf::from(".invisible-ink")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identity_keys_roundtrip_per_user_with_private_permissions() {
        let dir = std::env::temp_dir().join(format!("ink-identity-test-{}", std::process::id()));
        let store = LocalStore::new(Some(dir.clone())).unwrap();

        store.save_identity_key("alice", &[1u8; 32]).unwrap();
        store.save_identity_key("bob", &[2u8; 32]).unwrap();
        // Tài khoản thứ hai không xóa khóa của tài khoản thứ nhất.
        assert_eq!(
            *store.load_identity_key("alice").unwrap().unwrap(),
            [1u8; 32]
        );
        assert_eq!(*store.load_identity_key("bob").unwrap().unwrap(), [2u8; 32]);
        assert!(store.load_identity_key("carol").unwrap().is_none());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.join("identity_key.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
