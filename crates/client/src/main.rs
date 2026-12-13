mod api;
mod storage;

use std::{fs, path::PathBuf};

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use common::{
    aes::{
        decode_key_url_safe, decode_nonce_standard, decode_standard, decrypt_note,
        encode_key_url_safe, encode_standard, encrypt_note, generate_key, KEY_SIZE,
    },
    dto::{CreateShareRequest, LoginRequest, RegisterRequest, UploadNoteRequest},
};
use url::Url;
use zeroize::Zeroizing;

use crate::{
    api::ApiClient,
    storage::{LocalStore, SessionData},
};

/// Invisible Ink — Zero-Knowledge Secure Note Sharing CLI
#[derive(Debug, Parser)]
#[command(name = "invisible-ink", version, about)]
struct Cli {
    /// Base URL of the Invisible Ink server
    #[arg(long, default_value = "http://127.0.0.1:3000")]
    server: String,

    /// Optional local directory for storing session token and note keys
    #[arg(long)]
    data_dir: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Register a new user account and store the returned JWT access token
    Register {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: String,
        /// Optional base64 X25519 public key (Person 3 will wire automatic keypair generation)
        #[arg(long, default_value = "")]
        pubkey: String,
    },
    /// Authenticate and store the returned JWT access token
    Login {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: String,
    },
    /// Encrypt a local file client-side with AES-256-GCM and upload it
    Upload {
        #[arg(long)]
        file: PathBuf,
    },
    /// List encrypted notes owned by the authenticated user
    List,
    /// Download and decrypt a note by ID
    Download {
        #[arg(long)]
        note_id: String,
        /// Optional URL-safe Base64 AES-256 key (defaults to locally stored key)
        #[arg(long)]
        key: Option<String>,
        /// Output file path (defaults to original filename in current directory)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Delete a note by ID
    Delete {
        #[arg(long)]
        note_id: String,
    },
    /// Create a time-limited and view-limited Zero-Knowledge share link for a note
    Share {
        #[arg(long)]
        note_id: String,
        #[arg(long, default_value_t = 3600)]
        expires_in_secs: i64,
        #[arg(long, default_value_t = 1)]
        max_views: i64,
        #[arg(long, default_value_t = false)]
        require_auth: bool,
        /// Optional URL-safe Base64 AES-256 key (defaults to locally stored key)
        #[arg(long)]
        key: Option<String>,
    },
    /// Revoke an existing share link token
    Revoke {
        #[arg(long)]
        token: String,
    },
    /// Fetch and decrypt a note via a Zero-Knowledge share URL or token+key pair
    FetchShare {
        /// Full share URL: http://<host>:<port>/share/<token>#key=<base64url_key>
        #[arg(long)]
        url: Option<String>,
        /// Share token (used when --url is not provided)
        #[arg(long)]
        token: Option<String>,
        /// URL-safe Base64 AES-256 key (used when --url is not provided)
        #[arg(long)]
        key: Option<String>,
        /// Output file path (defaults to original filename in current directory)
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Share a note end-to-end with another user using their X25519 public key
    E2eeShare {
        #[arg(long)]
        note_id: String,
        #[arg(long)]
        recipient: String,
    },
    /// Fetch and decrypt notes shared with you via E2EE
    E2eeInbox,
}

/// Constructs a Zero-Knowledge share URL of the form:
/// `http://<host>:<port>/share/<share_token>#key=<base64url_aes_key>`
///
/// The `#key=...` fragment is strictly client-side and is never transmitted in HTTP requests.
pub fn build_share_url(
    server_base: &str,
    share_token: &str,
    key: &[u8; KEY_SIZE],
) -> Result<String> {
    let mut url = Url::parse(server_base)
        .with_context(|| format!("invalid server base URL: {server_base}"))?;
    url.set_path(&format!("/share/{share_token}"));
    url.set_query(None);
    url.set_fragment(Some(&format!("key={}", encode_key_url_safe(key))));
    Ok(url.to_string())
}

/// Parses a Zero-Knowledge share URL (`http://<host>:<port>/share/<token>#key=<b64url>`)
/// into `(server_origin, share_token, zeroizing_aes_key)`.
pub fn parse_share_url(raw_url: &str) -> Result<(String, String, Zeroizing<[u8; KEY_SIZE]>)> {
    let parsed = Url::parse(raw_url).with_context(|| format!("invalid share URL: {raw_url}"))?;

    let origin = parsed.origin().ascii_serialization();
    if origin == "null" {
        return Err(anyhow!("share URL must have a valid http/https origin"));
    }

    let segments: Vec<&str> = parsed
        .path_segments()
        .ok_or_else(|| anyhow!("share URL is missing path segments"))?
        .filter(|s| !s.is_empty())
        .collect();

    let token = match segments.as_slice() {
        ["share", token] => (*token).to_string(),
        ["api", "share", token] => (*token).to_string(),
        _ => {
            return Err(anyhow!(
                "share URL path must match /share/<token>, got '{}'",
                parsed.path()
            ))
        }
    };

    let fragment = parsed
        .fragment()
        .ok_or_else(|| anyhow!("share URL is missing '#key=<base64url_aes_key>' fragment"))?;

    let key_b64 = fragment
        .split('&')
        .find_map(|pair| pair.strip_prefix("key="))
        .ok_or_else(|| anyhow!("share URL fragment does not contain 'key=' parameter"))?;

    let key = decode_key_url_safe(key_b64).context("failed to decode AES key from URL fragment")?;

    Ok((origin, token, key))
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let store = LocalStore::new(cli.data_dir)?;
    let saved_token = store.load_session()?.map(|s| s.access_token);
    let client = ApiClient::new(&cli.server, saved_token);

    match cli.command {
        Commands::Register {
            username,
            password,
            pubkey,
        } => {
            let resp = client
                .register(&RegisterRequest {
                    username: username.clone(),
                    password,
                    x25519_public_key: pubkey,
                })
                .await?;
            store.save_session(&SessionData {
                username: username.clone(),
                access_token: resp.access_token,
                expires_at: resp.expires_at,
            })?;
            println!(
                "Registered user '{username}' and saved session token (expires_at={}).",
                resp.expires_at
            );
        }

        Commands::Login { username, password } => {
            let resp = client
                .login(&LoginRequest {
                    username: username.clone(),
                    password,
                })
                .await?;
            store.save_session(&SessionData {
                username: username.clone(),
                access_token: resp.access_token,
                expires_at: resp.expires_at,
            })?;
            println!(
                "Logged in as '{username}' and saved session token (expires_at={}).",
                resp.expires_at
            );
        }

        Commands::Upload { file } => {
            let filename = file
                .file_name()
                .and_then(|n| n.to_str())
                .ok_or_else(|| anyhow!("invalid filename for {}", file.display()))?
                .to_string();

            let plaintext = fs::read(&file)
                .with_context(|| format!("failed to read input file {}", file.display()))?;

            let key = generate_key();
            let (ciphertext, nonce) = encrypt_note(&key, &plaintext)?;

            let req = UploadNoteRequest {
                filename: filename.clone(),
                ciphertext_b64: encode_standard(&ciphertext),
                nonce_b64: encode_standard(&nonce),
            };

            let resp = client.upload_note(&req).await?;
            store.save_note_key(&resp.note_id, &key)?;

            println!("Uploaded encrypted note successfully.");
            println!("  Note ID  : {}", resp.note_id);
            println!("  Filename : {filename}");
            println!("  AES Key  : {} (saved locally)", encode_key_url_safe(&key));
        }

        Commands::List => {
            let notes = client.list_notes().await?;
            if notes.is_empty() {
                println!("No notes found.");
            } else {
                println!(
                    "{:<38} {:<30} {:<12} ACTIVE SHARES",
                    "NOTE ID", "FILENAME", "CREATED AT"
                );
                for note in notes {
                    println!(
                        "{:<38} {:<30} {:<12} {}",
                        note.id, note.filename, note.created_at, note.active_shares
                    );
                }
            }
        }

        Commands::Download { note_id, key, out } => {
            let aes_key = resolve_note_key(&store, &note_id, key.as_deref())?;
            let note = client.download_note(&note_id).await?;

            let ciphertext = decode_standard(&note.ciphertext_b64)
                .context("failed to decode ciphertext base64")?;
            let nonce = decode_nonce_standard(&note.nonce_b64)
                .context("failed to decode nonce base64")?;
            let plaintext = decrypt_note(&aes_key, &nonce, &ciphertext)?;

            let out_path = out.unwrap_or_else(|| PathBuf::from(&note.filename));
            fs::write(&out_path, &plaintext)
                .with_context(|| format!("failed to write decrypted file {}", out_path.display()))?;

            println!(
                "Downloaded and decrypted '{}' ({} bytes) -> {}",
                note.filename,
                plaintext.len(),
                out_path.display()
            );
        }

        Commands::Delete { note_id } => {
            client.delete_note(&note_id).await?;
            store.remove_note_key(&note_id)?;
            println!("Deleted note {note_id}.");
        }

        Commands::Share {
            note_id,
            expires_in_secs,
            max_views,
            require_auth,
            key,
        } => {
            let aes_key = resolve_note_key(&store, &note_id, key.as_deref())?;
            let resp = client
                .create_share(
                    &note_id,
                    &CreateShareRequest {
                        expires_in_secs,
                        max_views,
                        require_auth,
                    },
                )
                .await?;

            let share_url = build_share_url(client.base_url(), &resp.share_token, &aes_key)?;
            println!("Created Zero-Knowledge share link:");
            println!("  URL        : {share_url}");
            println!("  Token      : {}", resp.share_token);
            println!("  Expires At : {}", resp.expires_at);
            println!("  Max Views  : {max_views}");
            println!("  Auth Req.  : {require_auth}");
        }

        Commands::Revoke { token } => {
            client.revoke_share(&token).await?;
            println!("Revoked share link token '{token}'.");
        }

        Commands::FetchShare {
            url,
            token,
            key,
            out,
        } => {
            let (fetch_client, share_token, aes_key) = if let Some(raw_url) = url {
                let (origin, parsed_token, parsed_key) = parse_share_url(&raw_url)?;
                let session_token = store.load_session()?.map(|s| s.access_token);
                (ApiClient::new(origin, session_token), parsed_token, parsed_key)
            } else {
                let share_token = token.ok_or_else(|| {
                    anyhow!("either --url or both --token and --key must be provided")
                })?;
                let key_str = key.ok_or_else(|| {
                    anyhow!("either --url or both --token and --key must be provided")
                })?;
                let parsed_key = decode_key_url_safe(&key_str)?;
                (client, share_token, parsed_key)
            };

            let note = fetch_client.fetch_share(&share_token).await?;
            let ciphertext = decode_standard(&note.ciphertext_b64)
                .context("failed to decode ciphertext base64")?;
            let nonce = decode_nonce_standard(&note.nonce_b64)
                .context("failed to decode nonce base64")?;
            let plaintext = decrypt_note(&aes_key, &nonce, &ciphertext)?;

            let out_path = out.unwrap_or_else(|| PathBuf::from(&note.filename));
            fs::write(&out_path, &plaintext)
                .with_context(|| format!("failed to write decrypted file {}", out_path.display()))?;

            println!(
                "Fetched and decrypted shared note '{}' ({} bytes) -> {}",
                note.filename,
                plaintext.len(),
                out_path.display()
            );
        }

        Commands::E2eeShare { note_id, recipient } => {
            println!("TODO(Person 3): E2EE share note {note_id} with {recipient}");
        }
        Commands::E2eeInbox => {
            println!("TODO(Person 3): fetch and decrypt E2EE inbox");
        }
    }

    Ok(())
}

fn resolve_note_key(
    store: &LocalStore,
    note_id: &str,
    explicit_key: Option<&str>,
) -> Result<Zeroizing<[u8; KEY_SIZE]>> {
    if let Some(k) = explicit_key {
        return Ok(decode_key_url_safe(k)?);
    }
    store.load_note_key(note_id)?.ok_or_else(|| {
        anyhow!(
            "no local AES key found for note '{note_id}'; provide one explicitly via --key <base64url_key>"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_build_and_parse_share_url_roundtrip() {
        let key = generate_key();
        let url = build_share_url("http://127.0.0.1:3000", "tok_abc123XYZ", &key)
            .expect("build share URL");

        assert!(url.starts_with("http://127.0.0.1:3000/share/tok_abc123XYZ#key="));

        let (origin, token, parsed_key) = parse_share_url(&url).expect("parse share URL");
        assert_eq!(origin, "http://127.0.0.1:3000");
        assert_eq!(token, "tok_abc123XYZ");
        assert_eq!(*parsed_key, *key);
    }

    #[test]
    fn test_parse_share_url_missing_fragment_fails() {
        let err = parse_share_url("http://127.0.0.1:3000/share/tok_abc123").unwrap_err();
        assert!(err.to_string().contains("fragment"));
    }

    #[test]
    fn test_parse_share_url_invalid_path_fails() {
        let key = generate_key();
        let url = format!(
            "http://127.0.0.1:3000/notes/123#key={}",
            encode_key_url_safe(&key)
        );
        let err = parse_share_url(&url).unwrap_err();
        assert!(err.to_string().contains("/share/<token>"));
    }
}
