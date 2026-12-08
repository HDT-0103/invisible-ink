//! Unified JSON error format `{ "error": "..." }` for the whole server (Owner: Person 1).

use axum::{
    http::{header::CONTENT_TYPE, StatusCode},
    response::{IntoResponse, Response},
    Json,
};
use common::dto::ApiErrorResponse;

pub type ApiError = (StatusCode, Json<ApiErrorResponse>);

pub fn api_error(status: StatusCode, message: impl Into<String>) -> ApiError {
    (
        status,
        Json(ApiErrorResponse {
            error: message.into(),
        }),
    )
}

/// Logs the real cause server-side and returns a generic 500 so internals never leak.
pub fn internal_error(err: impl std::fmt::Display) -> ApiError {
    tracing::error!(error = %err, "internal server error");
    api_error(StatusCode::INTERNAL_SERVER_ERROR, "internal server error")
}

/// Rewrites framework-generated errors (bad JSON, unknown route, wrong method, body too
/// large, ...), which Axum returns as plain text, into the shared JSON format.
pub async fn normalize_errors(response: Response) -> Response {
    let status = response.status();
    let is_error = status.is_client_error() || status.is_server_error();
    let is_json = response
        .headers()
        .get(CONTENT_TYPE)
        .is_some_and(|v| v.as_bytes().starts_with(b"application/json"));

    if !is_error || is_json {
        return response;
    }

    // The API contract only uses 400 for malformed input, so fold 415/422 into it.
    let status = match status {
        StatusCode::UNPROCESSABLE_ENTITY | StatusCode::UNSUPPORTED_MEDIA_TYPE => {
            StatusCode::BAD_REQUEST
        }
        other => other,
    };
    let message = status
        .canonical_reason()
        .unwrap_or("request failed")
        .to_lowercase();

    api_error(status, message).into_response()
}
