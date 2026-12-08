use anyhow::Context;

/// Server runtime configuration loaded from environment variables / `.env`.
#[derive(Clone)]
pub struct Config {
    pub database_url: String,
    pub server_pepper: String,
    pub jwt_secret: String,
    pub server_addr: String,
}

/// Shortest accepted length (bytes) for `SERVER_PEPPER` and `JWT_SECRET`.
const MIN_SECRET_LEN: usize = 32;

/// Manual `Debug` so secrets can never end up in logs.
impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Config")
            .field("database_url", &self.database_url)
            .field("server_addr", &self.server_addr)
            .finish_non_exhaustive()
    }
}

fn required_secret(name: &str) -> anyhow::Result<String> {
    let value = std::env::var(name)
        .with_context(|| format!("{name} must be set in environment or .env"))?;
    anyhow::ensure!(
        value.len() >= MIN_SECRET_LEN,
        "{name} must be at least {MIN_SECRET_LEN} bytes long"
    );
    Ok(value)
}

impl Config {
    /// Loads configuration from `.env` (if present) and process environment variables.
    pub fn from_env() -> anyhow::Result<Self> {
        let _ = dotenvy::dotenv();

        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "sqlite://invisible_ink.db".to_string());
        let server_pepper = required_secret("SERVER_PEPPER")?;
        let jwt_secret = required_secret("JWT_SECRET")?;
        let server_addr = std::env::var("SERVER_ADDR")
            .unwrap_or_else(|_| "127.0.0.1:3000".to_string());

        Ok(Self {
            database_url,
            server_pepper,
            jwt_secret,
            server_addr,
        })
    }
}
