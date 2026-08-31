//! HTTP client for the Payzum API: auth, retries, backoff, typed errors.
//!
//! Retry policy, and why it is narrower than it looks like it could be:
//!
//! Only three of the sixteen error codes are retryable. QUOTA_EXCEEDED
//! arrives as a 429 and is NOT one of them — it means too many invoices are
//! open, so retrying makes the situation worse. Treating every 429 as
//! retryable is the obvious mistake.
//!
//! More importantly, an unsafe request is never retried automatically.
//! Invoice creation accepts an Idempotency-Key, but the API documents that as
//! best-effort with roughly 60 seconds of eventual consistency, and it does
//! not enforce order_id uniqueness. So a blind retry can create a second real
//! invoice, and a second charge. Without a key the SDK refuses to retry at
//! all; with one it still waits out the consistency window first.

use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Map, Value};

use crate::errors::{ApiError, ErrorCode, PayzumError};
use crate::json::decode_object;
use crate::transport::{Transport, TransportResponse, UreqTransport};

/// Production API host. `api.payzum.com` does **not** serve the API.
pub const PRODUCTION_URL: &str = "https://merchant.payzum.com";
/// Sandbox host. Isolated data, separate API keys.
pub const SANDBOX_URL: &str = "https://staging.payzum.com";

/// Seconds to wait before the first safe retry of a create call.
pub const CONSISTENCY_WINDOW_SECONDS: u64 = 60;

pub type Sleeper = Box<dyn Fn(u64) + Send + Sync>;

/// Client configuration, validated once at construction.
pub struct Config {
    pub api_key: String,
    pub base_url: String,
    /// Per-request timeout. Every external call needs one.
    pub timeout_seconds: u64,
    /// Attempts after the first, for retryable failures only.
    pub max_retries: u32,
}

impl Config {
    pub fn new(
        api_key: impl Into<String>,
        base_url: impl Into<String>,
    ) -> Result<Self, PayzumError> {
        let api_key = api_key.into();
        let base_url = base_url.into();

        // The server checks length >= 32 and nothing else — no hex, no fixed
        // 64. Being stricter here would reject keys the API accepts, which is
        // a worse failure than a round trip: it is unexplainable from the
        // caller's side.
        if api_key.len() < 32 {
            return Err(PayzumError::Validation(
                "Payzum API key looks wrong: it must be at least 32 characters. \
                 Keys come from Dashboard → Settings → API Keys."
                    .into(),
            ));
        }
        if !base_url.starts_with("https://") {
            return Err(PayzumError::Validation(
                "base_url must be https — API keys travel in a header.".into(),
            ));
        }

        Ok(Config {
            api_key,
            base_url,
            timeout_seconds: 30,
            max_retries: 3,
        })
    }

    pub fn production(api_key: impl Into<String>) -> Result<Self, PayzumError> {
        Config::new(api_key, PRODUCTION_URL)
    }

    /// Point the client at staging.
    pub fn sandbox(api_key: impl Into<String>) -> Result<Self, PayzumError> {
        Config::new(api_key, SANDBOX_URL)
    }
}

/// Everything a single API call needs beyond method + path.
pub struct RequestOptions<'a> {
    pub query: &'a [(String, String)],
    pub json: Option<Value>,
    pub extra_headers: &'a [(String, String)],
    pub authenticated: bool,
    pub retryable: bool,
    /// Floor for every backoff of this request. Used by invoice creation to
    /// wait out the idempotency consistency window before the first retry.
    pub min_retry_delay_seconds: u64,
}

impl Default for RequestOptions<'_> {
    fn default() -> Self {
        RequestOptions {
            query: &[],
            json: None,
            extra_headers: &[],
            authenticated: true,
            retryable: true,
            min_retry_delay_seconds: 0,
        }
    }
}

pub struct Client {
    config: Config,
    transport: Box<dyn Transport + Send + Sync>,
    /// Injectable so tests exercise backoff without waiting for it.
    sleeper: Sleeper,
}

impl Client {
    pub fn new(
        config: Config,
        transport: Option<Box<dyn Transport + Send + Sync>>,
        sleeper: Option<Sleeper>,
    ) -> Self {
        Client {
            config,
            transport: transport.unwrap_or_else(|| Box::new(UreqTransport)),
            sleeper: sleeper.unwrap_or_else(|| {
                Box::new(|s| std::thread::sleep(std::time::Duration::from_secs(s)))
            }),
        }
    }

    /// Perform a request and return the decoded body, numbers kept exact.
    pub fn request(
        &self,
        method: &str,
        path: &str,
        options: RequestOptions<'_>,
    ) -> Result<Map<String, Value>, PayzumError> {
        let headers = self.build_headers(
            options.extra_headers,
            options.authenticated,
            options.json.is_some(),
        );

        // Amounts enter as exact serde_json Numbers (arbitrary_precision), so
        // serialisation reproduces the caller's digits verbatim.
        let body = match &options.json {
            Some(value) => Some(
                serde_json::to_string(value)
                    .map_err(|e| PayzumError::Validation(format!("encoding request body: {e}")))?,
            ),
            None => None,
        };

        let url = format!("{}{}", self.config.base_url.trim_end_matches('/'), path);
        let mut attempt: u32 = 0;

        loop {
            let outcome = self.transport.send(
                method,
                &url,
                &headers,
                options.query,
                body.as_deref(),
                self.config.timeout_seconds,
            );

            let response = match outcome {
                Ok(response) => response,
                Err(PayzumError::Transport(message)) => {
                    // No response came back, so the server's state is unknown.
                    if !options.retryable || attempt >= self.config.max_retries {
                        return Err(PayzumError::Transport(message));
                    }
                    attempt += 1;
                    self.backoff(attempt, None, options.min_retry_delay_seconds);
                    continue;
                }
                Err(other) => return Err(other),
            };

            if (200..300).contains(&response.status) {
                if response.body.is_empty() {
                    return Ok(Map::new());
                }
                return decode_object(&response.body);
            }

            let error = to_api_error(&response);

            if !options.retryable || !error.is_retryable() || attempt >= self.config.max_retries {
                return Err(PayzumError::Api(error));
            }

            attempt += 1;
            self.backoff(
                attempt,
                error.retry_after_seconds,
                options.min_retry_delay_seconds,
            );
        }
    }

    /// Create an invoice.
    ///
    /// Retries are enabled only when the caller supplies an Idempotency-Key,
    /// and even then the first backoff clears the consistency window rather
    /// than firing immediately. See the module docs for why.
    pub fn create_payment(
        &self,
        payload: Value,
        idempotency_key: Option<&str>,
    ) -> Result<Map<String, Value>, PayzumError> {
        let mut extra_headers = Vec::new();
        if let Some(key) = idempotency_key {
            if key.is_empty() || key.len() > 255 {
                return Err(PayzumError::Validation(
                    "Idempotency-Key must be 1-255 characters.".into(),
                ));
            }
            extra_headers.push(("Idempotency-Key".to_string(), key.to_string()));
        }

        self.request(
            "POST",
            "/v1/payment",
            RequestOptions {
                json: Some(payload),
                extra_headers: &extra_headers,
                retryable: idempotency_key.is_some(),
                min_retry_delay_seconds: CONSISTENCY_WINDOW_SECONDS,
                ..Default::default()
            },
        )
    }

    // ------------------------------------------------------------ internals

    fn build_headers(
        &self,
        extra: &[(String, String)],
        authenticated: bool,
        has_body: bool,
    ) -> Vec<(String, String)> {
        let mut headers = vec![
            ("Accept".to_string(), "application/json".to_string()),
            (
                "User-Agent".to_string(),
                format!("payzum-rust/{}", crate::VERSION),
            ),
        ];
        headers.extend(extra.iter().cloned());

        if authenticated {
            headers.push(("x-api-key".to_string(), self.config.api_key.clone()));
        }
        if has_body {
            headers.push(("Content-Type".to_string(), "application/json".to_string()));
        }

        headers
    }

    /// Honour Retry-After when the server sends it; otherwise exponential
    /// backoff with jitter, so a fleet of workers does not resynchronise into
    /// a thundering herd after a shared outage. Either way the delay never
    /// dips below the per-request floor (the consistency window, for creates).
    fn backoff(&self, attempt: u32, retry_after: Option<u64>, floor_seconds: u64) {
        let base = retry_after
            .unwrap_or_else(|| 2u64.saturating_pow(attempt))
            .max(floor_seconds);
        let jitter_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_millis() as u64)
            .unwrap_or(0)
            % 1000;
        (self.sleeper)(base + jitter_ms.div_ceil(1000));
    }
}

fn to_api_error(response: &TransportResponse) -> ApiError {
    let body = decode_object(&response.body).unwrap_or_default();

    let raw_code = body
        .get("code")
        .and_then(Value::as_str)
        .unwrap_or("UNKNOWN")
        .to_string();
    let message = body
        .get("message")
        .and_then(Value::as_str)
        .map(str::to_string)
        .unwrap_or_else(|| {
            let trimmed = response.body.trim();
            if trimmed.is_empty() {
                "Unknown API error".to_string()
            } else {
                trimmed.to_string()
            }
        });

    ApiError {
        status_code: response.status,
        error_code: ErrorCode::from_wire(&raw_code),
        raw_code,
        message,
        legacy_slug: body
            .get("error")
            .and_then(Value::as_str)
            .map(str::to_string),
        retry_after_seconds: response.retry_after_seconds(),
    }
}
