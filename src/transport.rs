//! The seam between the SDK and the network.
//!
//! Exists so the client can be tested without sockets and so a host
//! application can supply its own HTTP stack without this crate insisting on
//! one. The default is a small blocking `ureq` transport.

use crate::errors::PayzumError;

/// A raw HTTP response. The body stays a string so signatures and decimals
/// survive.
#[derive(Debug, Clone)]
pub struct TransportResponse {
    pub status: u16,
    pub body: String,
    /// Lower-cased names.
    pub headers: Vec<(String, String)>,
}

impl TransportResponse {
    pub fn new(status: u16, body: impl Into<String>, headers: Vec<(String, String)>) -> Self {
        TransportResponse {
            status,
            body: body.into(),
            headers: headers
                .into_iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v))
                .collect(),
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        let want = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == want)
            .map(|(_, v)| v.as_str())
    }

    /// Seconds the server asked us to wait, when it said so.
    pub fn retry_after_seconds(&self) -> Option<u64> {
        self.header("retry-after").and_then(|v| v.parse().ok())
    }

    /// Set only when the API replayed an earlier idempotent request.
    pub fn is_idempotent_replay(&self) -> bool {
        self.header("x-payzum-idempotent-replay") == Some("true")
    }
}

pub trait Transport {
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        query: &[(String, String)],
        body: Option<&str>,
        timeout_seconds: u64,
    ) -> Result<TransportResponse, PayzumError>;
}

/// Default blocking transport.
pub struct UreqTransport;

impl Transport for UreqTransport {
    fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        query: &[(String, String)],
        body: Option<&str>,
        timeout_seconds: u64,
    ) -> Result<TransportResponse, PayzumError> {
        let mut request =
            ureq::request(method, url).timeout(std::time::Duration::from_secs(timeout_seconds));

        for (name, value) in headers {
            request = request.set(name, value);
        }
        for (name, value) in query {
            request = request.query(name, value);
        }

        let outcome = match body {
            Some(text) => request.send_string(text),
            None => request.call(),
        };

        let response = match outcome {
            Ok(response) => response,
            // An HTTP error IS a response — the client maps it to a typed
            // ApiError.
            Err(ureq::Error::Status(_, response)) => response,
            Err(ureq::Error::Transport(e)) => {
                return Err(PayzumError::Transport(e.to_string()));
            }
        };

        let status = response.status();
        let headers: Vec<(String, String)> = response
            .headers_names()
            .into_iter()
            .filter_map(|name| {
                response
                    .header(&name)
                    .map(|value| (name.clone(), value.to_string()))
            })
            .collect();
        let body = response
            .into_string()
            .map_err(|e| PayzumError::Transport(format!("reading response body: {e}")))?;

        Ok(TransportResponse::new(status, body, headers))
    }
}
