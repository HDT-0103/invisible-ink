use anyhow::Context;

/// Server runtime configuration loaded from environment variables / `.env`.
#[derive(Debug, Clone)]
pub struct Config {
    pub database_url: String,
    pub server_pepper: String,
    pub jwt_secret: String,
    pub server_addr: String,
}

impl Config {
    /// Loads configuration from `.env` (if present) and process environment variables.
    pub fn from_env() -> anyhow::Result<Self> {
        let _ = dotenvy::dotenv();

        let database_url = std::env::var("DATABASE_URL")
            .unwrap_or_else(|_| "sqlite://invisible_ink.db".to_string());
        let server_pepper = std::env::var("SERVER_PEPPER")
            .context("SERVER_PEPPER must be set in environment or .env")?;
        let jwt_secret = std::env::var("JWT_SECRET")
            .context("JWT_SECRET must be set in environment or .env")?;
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
