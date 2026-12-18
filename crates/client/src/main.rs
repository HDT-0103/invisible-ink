mod api;
mod storage;

use std::{
    fs,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use common::{
    aes::{
        decode_key_url_safe, decode_nonce_standard, decode_standard, decrypt_note,
        encode_key_url_safe, encode_standard, encrypt_note, generate_key, KEY_SIZE,
    },
    dto::{
        CreateShareRequest, E2eeInboxItem, E2eeShareRequest, LoginRequest, RegisterRequest,
        UploadNoteRequest,
    },
    e2ee::{
        fingerprint, generate_identity_keypair, public_key_from_secret, unwrap_note_key,
        wrap_note_key_for_recipient, X25519_KEY_SIZE,
    },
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
    /// Register a new user account, generate its X25519 E2EE identity key locally,
    /// and store the returned JWT access token
    Register {
        #[arg(long)]
        username: String,
        #[arg(long)]
        password: String,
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
        /// Recipient's key fingerprint obtained out-of-band; the share is aborted on mismatch
        #[arg(long)]
        fingerprint: Option<String>,
    },
    /// Fetch and decrypt notes shared with you via E2EE
    E2eeInbox {
        /// Directory for decrypted files (existing files are never overwritten)
        #[arg(long, default_value = ".")]
        out_dir: PathBuf,
    },
    /// Print your own E2EE public key fingerprint, to give to people who share with you
    E2eeFingerprint,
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
        Commands::Register { username, password } => {
            // Khóa bí mật sinh và nằm lại trên máy này; server chỉ nhận pubkey.
            let (secret, public) = generate_identity_keypair();
            let resp = client
                .register(&RegisterRequest {
                    username: username.clone(),
                    password,
                    x25519_public_key: encode_standard(&public),
                })
                .await?;
            // Lưu sau khi server chấp nhận: đăng ký thất bại (trùng tên...) thì không ghi gì.
            store
                .save_identity_key(&username, &secret)
                .context("account created but the E2EE identity key could not be saved")?;
            store.save_session(&SessionData {
                username: username.clone(),
                access_token: resp.access_token,
                expires_at: resp.expires_at,
            })?;
            println!(
                "Registered user '{username}' and saved session token (expires_at={}).",
                resp.expires_at
            );
            println!("E2EE key fingerprint: {}", fingerprint(&public));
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
                println!("{:<38} {:<30} {}", "NOTE ID", "FILENAME", "CREATED AT");
                for note in notes {
                    println!("{:<38} {:<30} {}", note.id, note.filename, note.created_at);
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

        Commands::E2eeShare {
            note_id,
            recipient,
            fingerprint: expected,
        } => {
            let note_key = resolve_note_key(&store, &note_id, None)?;
            let resp = client.get_pubkey(&recipient).await?;
            let pubkey: [u8; X25519_KEY_SIZE] = decode_standard(&resp.x25519_public_key)?
                .try_into()
                .map_err(|_| anyhow!("'{recipient}' has no valid X25519 public key"))?;

            // Pubkey đến từ server, nên server có thể tráo (MITM). Chỉ fingerprint so qua
            // kênh khác mới chứng minh được đây đúng là khóa của người nhận.
            let actual = fingerprint(&pubkey);
            println!("Recipient '{recipient}' key fingerprint: {actual}");
            match expected {
                Some(exp) if normalize_fingerprint(&exp) == normalize_fingerprint(&actual) => {
                    println!("  OK: matches --fingerprint");
                }
                Some(_) => {
                    return Err(anyhow!(
                        "fingerprint mismatch: the server may have substituted '{recipient}''s \
                         key; nothing was shared"
                    ));
                }
                None => println!(
                    "  Not verified: compare it with {recipient} out-of-band, or pass --fingerprint"
                ),
            }

            let (ephemeral, wrapped, key_nonce) =
                wrap_note_key_for_recipient(&pubkey, &note_key, &note_id)?;
            client
                .e2ee_share(&E2eeShareRequest {
                    recipient_username: recipient.clone(),
                    note_id: note_id.clone(),
                    ephemeral_pubkey: encode_standard(&ephemeral),
                    encrypted_note_key_b64: encode_standard(&wrapped),
                    key_nonce_b64: encode_standard(&key_nonce),
                })
                .await?;
            println!("Shared note {note_id} with '{recipient}' (end-to-end encrypted).");
        }

        Commands::E2eeInbox { out_dir } => {
            let secret = load_own_identity_key(&store)?;
            let items = client.e2ee_inbox().await?;
            if items.is_empty() {
                println!("E2EE inbox is empty.");
                return Ok(());
            }
            fs::create_dir_all(&out_dir)
                .with_context(|| format!("failed to create {}", out_dir.display()))?;

            // Một share hỏng (bị sửa, bọc sai khóa) không chặn các share còn lại.
            let mut failed = 0;
            for item in &items {
                match open_inbox_item(&secret, item) {
                    Ok(plaintext) => {
                        let path = write_new_file(&out_dir, &item.filename, &plaintext)?;
                        println!(
                            "  OK  '{}' from '{}' ({} bytes) -> {}",
                            item.filename,
                            item.sender_username,
                            plaintext.len(),
                            path.display()
                        );
                    }
                    Err(e) => {
                        failed += 1;
                        eprintln!(
                            "  ERR share {} from '{}': {e:#}",
                            item.share_id, item.sender_username
                        );
                    }
                }
            }
            if failed > 0 {
                return Err(anyhow!(
                    "{failed} of {} share(s) could not be opened",
                    items.len()
                ));
            }
        }

        Commands::E2eeFingerprint => {
            let secret = load_own_identity_key(&store)?;
            println!("{}", fingerprint(&public_key_from_secret(&secret)));
        }
    }

    Ok(())
}

/// Khóa bí mật E2EE của người đang đăng nhập, đọc từ `identity_key.json` trên máy này.
fn load_own_identity_key(store: &LocalStore) -> Result<Zeroizing<[u8; X25519_KEY_SIZE]>> {
    let session = store
        .load_session()?
        .ok_or_else(|| anyhow!("authentication required: please run `login` first"))?;
    store.load_identity_key(&session.username)?.ok_or_else(|| {
        anyhow!(
            "no E2EE identity key for '{}' in this data directory; it is only stored on the \
             machine where the account was registered",
            session.username
        )
    })
}

/// Unwrap khóa note rồi giải mã note. Trả bản rõ trong `Zeroizing`.
fn open_inbox_item(
    secret: &[u8; X25519_KEY_SIZE],
    item: &E2eeInboxItem,
) -> Result<Zeroizing<Vec<u8>>> {
    let ephemeral: [u8; X25519_KEY_SIZE] = decode_standard(&item.ephemeral_pubkey)?
        .try_into()
        .map_err(|_| anyhow!("ephemeral public key is not 32 bytes"))?;
    let note_key = unwrap_note_key(
        secret,
        &ephemeral,
        &decode_standard(&item.encrypted_note_key_b64)?,
        &decode_nonce_standard(&item.key_nonce_b64)?,
        &item.note_id,
    )?;
    let plaintext = decrypt_note(
        &note_key,
        &decode_nonce_standard(&item.note_nonce_b64)?,
        &decode_standard(&item.ciphertext_b64)?,
    )?;
    Ok(Zeroizing::new(plaintext))
}

/// Ghi `data` vào `dir` dưới tên `filename` mà không bao giờ ghi đè hay thoát khỏi `dir`.
///
/// - Tên file do NGƯỜI GỬI đặt, nên chỉ lấy phần `file_name()`: `../../.ssh/x` → `x`.
/// - Trùng tên thì thử `name (1).ext`, `name (2).ext`... (quyết định 8).
/// - `create_new` tạo file nguyên tử (O_EXCL): không có khoảng hở giữa "kiểm tra tồn tại"
///   và "ghi", và không đi theo symlink có sẵn.
fn write_new_file(dir: &Path, filename: &str, data: &[u8]) -> Result<PathBuf> {
    let name = Path::new(filename)
        .file_name()
        .and_then(|n| n.to_str())
        .filter(|n| !n.is_empty())
        .unwrap_or("e2ee-note");
    let stem = Path::new(name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or(name);
    let ext = Path::new(name).extension().and_then(|e| e.to_str());

    for n in 0..1000 {
        let candidate = match (n, ext) {
            (0, _) => name.to_string(),
            (_, Some(ext)) => format!("{stem} ({n}).{ext}"),
            (_, None) => format!("{stem} ({n})"),
        };
        let path = dir.join(candidate);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(mut file) => {
                file.write_all(data)
                    .with_context(|| format!("failed to write {}", path.display()))?;
                return Ok(path);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(e).with_context(|| format!("failed to create {}", path.display()))
            }
        }
    }
    Err(anyhow!(
        "too many files named '{name}' in {}",
        dir.display()
    ))
}

/// So fingerprint không phân biệt hoa/thường và dấu cách.
fn normalize_fingerprint(fp: &str) -> String {
    fp.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_lowercase()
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
    fn write_new_file_strips_paths_and_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("ink-e2ee-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        let first = write_new_file(&dir, "../../evil/report.txt", b"one").unwrap();
        let second = write_new_file(&dir, "report.txt", b"two").unwrap();
        let third = write_new_file(&dir, "..", b"three").unwrap();

        assert_eq!(first, dir.join("report.txt"));
        assert_eq!(second, dir.join("report (1).txt"));
        assert_eq!(third, dir.join("e2ee-note"));
        assert_eq!(fs::read(&first).unwrap(), b"one");
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fingerprint_comparison_ignores_case_and_spaces() {
        assert_eq!(
            normalize_fingerprint("AB12 cd34"),
            normalize_fingerprint("ab12CD34")
        );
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
