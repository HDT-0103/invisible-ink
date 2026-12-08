//! Local client-side storage for JWT session tokens and AES-256-GCM note keys.
//!
//! All secret material (AES note keys and session tokens) stays strictly on the client
//! machine and is never transmitted to the Invisible Ink server.

use std::{collections::HashMap, fs, path::PathBuf};

use anyhow::{Context, Result};
use common::aes::{decode_key_url_safe, encode_key_url_safe, KEY_SIZE};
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
