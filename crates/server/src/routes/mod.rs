pub mod auth;
pub mod e2ee;
pub mod notes;
pub mod share;

use axum::{middleware::map_response, routing::get, Json, Router};
use serde_json::{json, Value};

use crate::{error::normalize_errors, AppState};

/// Combines health check and all feature sub-routers.
pub fn create_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health_check))
        .merge(auth::router())
        .merge(notes::router())
        .merge(share::router())
        .merge(e2ee::router())
        .layer(map_response(normalize_errors))
        .with_state(state)
}

async fn health_check() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}
