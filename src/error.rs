use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;
use thiserror::Error;

/// Unified application error type mapped cleanly to HTTP JSON responses.
#[derive(Debug, Error)]
pub enum AppError {
    #[error("{0}")]
    BadRequest(String),

    #[error("{0}")]
    Unauthorized(String),

    #[error("{0}")]
    Forbidden(String),

    #[error("{0}")]
    NotFound(String),

    #[error("{0}")]
    Conflict(String),

    #[error("{message}")]
    Scraper {
        message: String,
        auth_required: bool,
    },

    #[error("{message}")]
    TelegramApi {
        message: String,
        error_code: Option<u16>,
        retry_after: Option<u64>,
        is_timeout: bool,
    },

    #[error("HTTP {status}: {message}")]
    HttpUpstream { status: u16, message: String },

    #[error("{0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Internal(String),
}

impl AppError {
    pub fn bad_request(message: impl Into<String>) -> Self {
        Self::BadRequest(message.into())
    }

    pub fn unauthorized(message: impl Into<String>) -> Self {
        Self::Unauthorized(message.into())
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::Forbidden(message.into())
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::NotFound(message.into())
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::Conflict(message.into())
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::Internal(message.into())
    }

    pub fn scraper(message: impl Into<String>, auth_required: bool) -> Self {
        Self::Scraper {
            message: message.into(),
            auth_required,
        }
    }

    pub fn telegram_api(
        message: impl Into<String>,
        error_code: Option<u16>,
        retry_after: Option<u64>,
        is_timeout: bool,
    ) -> Self {
        Self::TelegramApi {
            message: message.into(),
            error_code,
            retry_after,
            is_timeout,
        }
    }

    pub fn http_upstream(status: u16, message: impl Into<String>) -> Self {
        Self::HttpUpstream {
            status,
            message: message.into(),
        }
    }

    pub fn auth_required(&self) -> bool {
        matches!(
            self,
            Self::Scraper {
                auth_required: true,
                ..
            }
        )
    }

    pub fn is_timeout(&self) -> bool {
        matches!(
            self,
            Self::TelegramApi {
                is_timeout: true,
                ..
            }
        )
    }

    pub fn retry_after(&self) -> Option<u64> {
        match self {
            Self::TelegramApi { retry_after, .. } => *retry_after,
            _ => None,
        }
    }

    pub fn status_code(&self) -> StatusCode {
        match self {
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            Self::Forbidden(_) => StatusCode::FORBIDDEN,
            Self::NotFound(_) => StatusCode::NOT_FOUND,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::Scraper { .. } | Self::TelegramApi { .. } | Self::HttpUpstream { .. } => {
                StatusCode::BAD_REQUEST
            }
            Self::Io(_) | Self::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = self.status_code();
        let body = json!({
            "ok": false,
            "error": self.to_string(),
        });
        (status, axum::Json(body)).into_response()
    }
}

pub type AppResult<T> = Result<T, AppError>;

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;

    #[test]
    fn status_codes_match_spec() {
        assert_eq!(
            AppError::bad_request("invalid").status_code(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            AppError::unauthorized("missing token").status_code(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            AppError::forbidden("bad host").status_code(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            AppError::not_found("missing page").status_code(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            AppError::conflict("busy").status_code(),
            StatusCode::CONFLICT
        );
        assert_eq!(
            AppError::scraper("login required", true).status_code(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            AppError::telegram_api("rate limit", Some(429), Some(3), false).status_code(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            AppError::http_upstream(502, "Bad Gateway").status_code(),
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            AppError::from(std::io::Error::other("disk full")).status_code(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
        assert_eq!(
            AppError::internal("unexpected").status_code(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn helper_accessors_and_display_behave_accurately() {
        let auth_err = AppError::scraper("Cần đăng nhập Facebook", true);
        assert!(auth_err.auth_required());
        assert_eq!(auth_err.to_string(), "Cần đăng nhập Facebook");

        let non_auth_err = AppError::scraper("Không tìm thấy bài viết", false);
        assert!(!non_auth_err.auth_required());

        let tg_err = AppError::telegram_api("Too Many Requests", Some(429), Some(12), true);
        assert!(!tg_err.auth_required());
        assert!(tg_err.is_timeout());
        assert_eq!(tg_err.retry_after(), Some(12));
        assert_eq!(tg_err.to_string(), "Too Many Requests");

        let upstream = AppError::http_upstream(503, "Service Unavailable");
        assert_eq!(upstream.to_string(), "HTTP 503: Service Unavailable");
        assert!(!upstream.is_timeout());
        assert_eq!(upstream.retry_after(), None);
    }

    #[tokio::test]
    async fn into_response_emits_expected_status_and_json_shape() {
        let response = AppError::forbidden("Forbidden host").into_response();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let content_type = response
            .headers()
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(content_type.starts_with("application/json"));

        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("collect response body")
            .to_bytes();
        let parsed: serde_json::Value =
            serde_json::from_slice(&bytes).expect("parse JSON error response");
        assert_eq!(parsed, json!({ "ok": false, "error": "Forbidden host" }));
    }

    #[tokio::test]
    async fn io_error_maps_to_500_json_response() {
        let io_err = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "access denied");
        let app_err: AppError = io_err.into();
        let response = app_err.into_response();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);

        let bytes = response
            .into_body()
            .collect()
            .await
            .expect("collect response body")
            .to_bytes();
        let parsed: serde_json::Value =
            serde_json::from_slice(&bytes).expect("parse JSON error response");
        assert_eq!(parsed["ok"], json!(false));
        assert!(parsed["error"]
            .as_str()
            .unwrap_or("")
            .contains("access denied"));
    }
}
