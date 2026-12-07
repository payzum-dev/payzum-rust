//! Official Rust SDK for the Payzum crypto payment API.
//!
//! Accept stablecoin and crypto payments, verify IPN webhooks. Money never
//! touches an `f64`: `serde_json`'s `arbitrary_precision` keeps every digit
//! in both directions.
//!
//! ```no_run
//! use payzum::{CreatePaymentParams, Payzum};
//!
//! let payzum = Payzum::new("your-api-key")?;
//!
//! let invoice = payzum.payments().create(
//!     "49.99",
//!     "usd",
//!     "all", // the buyer picks the coin on the hosted checkout
//!     CreatePaymentParams {
//!         order_id: Some("ORDER-12345"),
//!         idempotency_key: Some("ORDER-12345"),
//!         ..Default::default()
//!     },
//! )?;
//! let checkout_url = invoice["invoice_url"].as_str().unwrap_or_default();
//! # Ok::<(), payzum::PayzumError>(())
//! ```
//!
//! And in your webhook handler, against the RAW body:
//!
//! ```no_run
//! use payzum::{PaymentStatus, Verifier};
//!
//! # let (raw_body, headers, secret): (&[u8], Vec<(String, String)>, &str) = unimplemented!();
//! let verifier = Verifier::new(secret)?;
//! let payload = verifier.verify_payment_ipn(raw_body, &headers, None)?;
//!
//! let status = PaymentStatus::from_merchant(
//!     payload["payment_status"].as_str().unwrap_or_default(),
//! )?;
//! if status.is_paid() {
//!     // fulfil the order
//! }
//! # Ok::<(), payzum::PayzumError>(())
//! ```

mod client;
mod errors;
mod json;
mod resources;
mod status;
mod transport;
mod webhooks;

pub use client::{
    Client, Config, RequestOptions, Sleeper, CONSISTENCY_WINDOW_SECONDS, PRODUCTION_URL,
    SANDBOX_URL,
};
pub use errors::{ApiError, ErrorCode, PayzumError, SignatureReason, ERROR_CODES};
pub use json::{decode_object, exact_number, is_positive_decimal};
pub use resources::{CreatePaymentParams, Currencies, Invoices, Payments, Rates};
pub use status::{PaymentStatus, PAYMENT_STATUSES};
pub use transport::{Transport, TransportResponse, UreqTransport};
pub use webhooks::{event_id_from_payload, ipn_event_type_from_str, Verifier, IPN_EVENT_TYPES};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Production API host. `api.payzum.com` does **not** serve the API.
pub const BASE_URL: &str = PRODUCTION_URL;

/// Entry point for the Payzum Rust SDK.
pub struct Payzum {
    client: Client,
}

impl Payzum {
    pub fn new(api_key: impl Into<String>) -> Result<Self, PayzumError> {
        Ok(Payzum {
            client: Client::new(Config::production(api_key)?, None, None),
        })
    }

    /// Point the SDK at staging (isolated data, separate API keys).
    pub fn sandbox(api_key: impl Into<String>) -> Result<Self, PayzumError> {
        Ok(Payzum {
            client: Client::new(Config::sandbox(api_key)?, None, None),
        })
    }

    /// Full control: custom base URL, transport, sleeper.
    pub fn with_client(client: Client) -> Self {
        Payzum { client }
    }

    pub fn payments(&self) -> Payments<'_> {
        Payments::new(&self.client)
    }

    pub fn invoices(&self) -> Invoices<'_> {
        Invoices::new(&self.client)
    }

    pub fn currencies(&self) -> Currencies<'_> {
        Currencies::new(&self.client)
    }

    pub fn rates(&self) -> Rates<'_> {
        Rates::new(&self.client)
    }

    /// Webhook verifier for the given signing secret.
    ///
    /// The secret is shown once, at merchant creation or rotation, and is
    /// separate from the API key.
    pub fn webhooks(webhook_secret: impl Into<String>) -> Result<Verifier, PayzumError> {
        Verifier::new(webhook_secret)
    }

    /// API diagnostics (GET /v1/status). Public — useful as a connectivity
    /// probe before blaming your own network. (`/health` exists separately
    /// for the platform's own probes and is deliberately not exposed here.)
    pub fn health(&self) -> Result<serde_json::Map<String, serde_json::Value>, PayzumError> {
        self.client.request(
            "GET",
            "/v1/status",
            RequestOptions {
                authenticated: false,
                ..Default::default()
            },
        )
    }
}

/// Kept from the 0.0.1 name-reservation release so nothing that probed it
/// breaks; the client above is the real thing.
#[deprecated(since = "0.1.0", note = "construct `Payzum::new(api_key)` instead")]
pub fn is_ready() -> bool {
    true
}
