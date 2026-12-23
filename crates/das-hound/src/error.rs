use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("{0}")]
    Message(String),
    #[error("configuration error: {0}")]
    Config(String),
    #[error("secret store error: {0}")]
    Secret(String),
    #[error("http error: {0}")]
    Http(String),
    #[error("parse error: {0}")]
    Parse(String),
    #[error(transparent)]
    Store(#[from] das_hound_store::StoreError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

impl AppError {
    pub fn summary(&self) -> String {
        redact_secrets(&self.to_string())
    }
}

/// Strip values that look like credentials from error text before it is stored or logged.
pub fn redact_secrets(input: &str) -> String {
    let mut out = input.to_string();
    for marker in [
        "API-Key:",
        "API-Key ",
        "api-key:",
        "api_key=",
        "Authorization:",
    ] {
        if let Some(idx) = find_ignore_ascii_case(&out, marker) {
            let start = idx + marker.len();
            let rest = &out[start..];
            let end = rest
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'')
                .unwrap_or(rest.len());
            out.replace_range(start..start + end, " [redacted]");
        }
    }
    out
}

fn find_ignore_ascii_case(haystack: &str, needle: &str) -> Option<usize> {
    haystack
        .to_ascii_lowercase()
        .find(&needle.to_ascii_lowercase())
}

pub type Result<T> = std::result::Result<T, AppError>;
