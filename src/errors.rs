//! Typed errors, mirroring the PHP, TypeScript and Python SDKs.
//!
//! The API's own guidance is to branch on `code`, never on `message` —
//! message text changes between releases.

use std::fmt;

/// The 16 error codes the API emits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorCode {
    ApiKeyMissing,
    ApiKeyMalformed,
    ApiKeyNotFound,
    MerchantSuspended,
    RateLimitExceeded,
    InvalidRequest,
    CurrencyNotSupported,
    RateProviderDown,
    QuotaExceeded,
    PaymentNotFound,
    InternalError,
    AmountBelowMinimum,
    NoEligibleCurrencies,
    RangeTooLarge,
    ExportHistoryUnavailable,
    ReportNotFound,
}

/// Every code, in wire form. Kept in one place so the count is testable.
pub const ERROR_CODES: [(&str, ErrorCode); 16] = [
    ("API_KEY_MISSING", ErrorCode::ApiKeyMissing),
    ("API_KEY_MALFORMED", ErrorCode::ApiKeyMalformed),
    ("API_KEY_NOT_FOUND", ErrorCode::ApiKeyNotFound),
    ("MERCHANT_SUSPENDED", ErrorCode::MerchantSuspended),
    ("RATE_LIMIT_EXCEEDED", ErrorCode::RateLimitExceeded),
    ("INVALID_REQUEST", ErrorCode::InvalidRequest),
    ("CURRENCY_NOT_SUPPORTED", ErrorCode::CurrencyNotSupported),
    ("RATE_PROVIDER_DOWN", ErrorCode::RateProviderDown),
    ("QUOTA_EXCEEDED", ErrorCode::QuotaExceeded),
    ("PAYMENT_NOT_FOUND", ErrorCode::PaymentNotFound),
    ("INTERNAL_ERROR", ErrorCode::InternalError),
    ("AMOUNT_BELOW_MINIMUM", ErrorCode::AmountBelowMinimum),
    ("NO_ELIGIBLE_CURRENCIES", ErrorCode::NoEligibleCurrencies),
    ("RANGE_TOO_LARGE", ErrorCode::RangeTooLarge),
    (
        "EXPORT_HISTORY_UNAVAILABLE",
        ErrorCode::ExportHistoryUnavailable,
    ),
    ("REPORT_NOT_FOUND", ErrorCode::ReportNotFound),
];

impl ErrorCode {
    /// Narrow a wire value to a known code. Unknown codes stay visible through
    /// [`ApiError::raw_code`] rather than being swallowed — the API may add some.
    pub fn from_wire(code: &str) -> Option<Self> {
        ERROR_CODES
            .iter()
            .find(|(wire, _)| *wire == code)
            .map(|(_, variant)| *variant)
    }

    /// Only three codes are worth retrying.
    ///
    /// `QuotaExceeded` is deliberately excluded even though it arrives as a
    /// 429: it means too many invoices are open at once, so retrying makes it
    /// worse, not better. Treating every 429 as retryable is the obvious
    /// mistake here.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            ErrorCode::RateLimitExceeded | ErrorCode::InternalError | ErrorCode::RateProviderDown
        )
    }
}

/// Why a webhook failed verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureReason {
    MissingHeader,
    BadSignature,
    StaleEvent,
    MalformedPayload,
}

/// A structured error returned by the API.
///
/// The canonical envelope is `{statusCode, code, message}`. The buyer surface
/// adds a legacy `error` slug (`invalid_invoice_id` | `rate_limited` |
/// `not_found`) additively — it is exposed here but branching on the code is
/// preferred.
#[derive(Debug, Clone)]
pub struct ApiError {
    pub status_code: u16,
    /// The wire code, always present even when unknown.
    pub raw_code: String,
    /// The known code, or `None` when the API sent something new.
    pub error_code: Option<ErrorCode>,
    pub message: String,
    pub legacy_slug: Option<String>,
    pub retry_after_seconds: Option<u64>,
}

impl ApiError {
    pub fn is_retryable(&self) -> bool {
        self.error_code.map(|c| c.is_retryable()).unwrap_or(false)
    }
}

/// Every error this SDK produces.
///
/// Webhook verification fails through here rather than a bool on purpose: a
/// bool can be ignored by accident, a `Result` cannot (the compiler insists).
#[derive(Debug)]
pub enum PayzumError {
    /// A structured error response from the API.
    Api(ApiError),
    /// The request never produced a response — the server's state is unknown.
    Transport(String),
    /// A webhook failed verification and must not be acted on.
    Signature {
        reason: SignatureReason,
        message: String,
    },
    /// Local validation caught the problem before it cost a round trip.
    Validation(String),
}

impl fmt::Display for PayzumError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PayzumError::Api(e) => {
                write!(f, "[{} {}] {}", e.status_code, e.raw_code, e.message)
            }
            PayzumError::Transport(msg) => write!(f, "transport failure: {msg}"),
            PayzumError::Signature { reason, message } => {
                write!(f, "signature rejected ({reason:?}): {message}")
            }
            PayzumError::Validation(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for PayzumError {}
