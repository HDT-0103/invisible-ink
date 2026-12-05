mod api;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

use crate::api::ApiClient;

/// Invisible Ink — Zero-Knowledge Secure Note Sharing CLI
#[derive(Debug, Parser)]
#[command(name = "invisible-ink", version, about)]
struct Cli {
    /// Base URL of the Invisible Ink server
    #[arg(long, default_value = "http://127.0.0.1:3000")]
    server: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Register a new user account and generate an X25519 identity keypair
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
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Delete a note by ID
    Delete {
        #[arg(long)]
        note_id: String,
    },
    /// Create a time-limited and view-limited share link for a note
    Share {
        #[arg(long)]
        note_id: String,
        #[arg(long, default_value_t = 3600)]
        expires_in_secs: i64,
        #[arg(long, default_value_t = 1)]
        max_views: i64,
        #[arg(long, default_value_t = false)]
        require_auth: bool,
    },
    /// Revoke an existing share link token
    Revoke {
        #[arg(long)]
        token: String,
    },
    /// Fetch and decrypt a note via a share link token
    FetchShare {
        #[arg(long)]
        token: String,
        #[arg(long)]
        key: String,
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

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let _client = ApiClient::new(&cli.server, None);

    match cli.command {
        Commands::Register { username, .. } => {
            println!("TODO(Person 1/3): register user '{username}' against {}", cli.server);
        }
        Commands::Login { username, .. } => {
            println!("TODO(Person 1): login user '{username}' against {}", cli.server);
        }
        Commands::Upload { file } => {
            println!("TODO(Person 1/2): encrypt and upload {}", file.display());
        }
        Commands::List => {
            println!("TODO(Person 1): list notes");
        }
        Commands::Download { note_id, .. } => {
            println!("TODO(Person 1/2): download and decrypt note {note_id}");
        }
        Commands::Delete { note_id } => {
            println!("TODO(Person 1): delete note {note_id}");
        }
        Commands::Share { note_id, .. } => {
            println!("TODO(Person 2): create share link for note {note_id}");
        }
        Commands::Revoke { token } => {
            println!("TODO(Person 2): revoke share token {token}");
        }
        Commands::FetchShare { token, .. } => {
            println!("TODO(Person 2): fetch and decrypt share token {token}");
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
