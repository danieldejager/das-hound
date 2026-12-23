use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue, USER_AGENT};
use reqwest::{Client, StatusCode};
use zeroize::Zeroizing;

use crate::error::{redact_secrets, AppError, Result};
use crate::ratelimit::{retry_after_delay, RateLimiter};
use das_hound_store::Store;

const USER_AGENT_VALUE: &str = "das-hound/0.1.0";

pub fn build_client() -> Result<Client> {
    let mut headers = HeaderMap::new();
    headers.insert(USER_AGENT, HeaderValue::from_static(USER_AGENT_VALUE));
    Client::builder()
        .default_headers(headers)
        .timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::limited(5))
        .build()
        .map_err(|err| AppError::Http(format!("could not build HTTP client: {err}")))
}

pub async fn get_text(client: &Client, url: &str) -> Result<String> {
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|err| AppError::Http(redact_secrets(&format!("request failed: {err}"))))?;
    let status = response.status();
    let body = response
        .text()
        .await
        .map_err(|err| AppError::Http(format!("could not read response body: {err}")))?;
    if !status.is_success() {
        return Err(AppError::Http(format!(
            "HTTP {} from {}",
            status.as_u16(),
            strip_query(url)
        )));
    }
    Ok(body)
}

pub async fn msin_get(
    client: &Client,
    store: &Store,
    limiter: &mut RateLimiter,
    url: &str,
    api_key: &Zeroizing<String>,
) -> Result<String> {
    let mut attempt = 0;
    loop {
        limiter.before_request(store).await?;
        let response = client
            .get(url)
            .header("API-Key", api_key.as_str())
            .send()
            .await
            .map_err(|err| {
                AppError::Http(redact_secrets(&format!("MSIN request failed: {err}")))
            })?;

        let status = response.status();
        let retry_after = response
            .headers()
            .get("retry-after")
            .and_then(|value| value.to_str().ok())
            .map(|value| value.to_string());
        let body = response
            .text()
            .await
            .map_err(|err| AppError::Http(format!("could not read MSIN response: {err}")))?;

        if status == StatusCode::TOO_MANY_REQUESTS {
            attempt += 1;
            if attempt > 3 {
                return Err(AppError::Http(
                    "MSIN API returned 429 Too Many Requests after retries".into(),
                ));
            }
            let delay = retry_after_delay(retry_after.as_deref(), attempt);
            tracing::warn!(
                delay_seconds = delay.as_secs(),
                "MSIN API rate limited the request; waiting before retry"
            );
            tokio::time::sleep(delay).await;
            continue;
        }

        if !status.is_success() {
            return Err(AppError::Http(format!(
                "MSIN API returned HTTP {} for {}",
                status.as_u16(),
                strip_query(url)
            )));
        }
        return Ok(body);
    }
}

fn strip_query(url: &str) -> &str {
    url.split('?').next().unwrap_or(url)
}
