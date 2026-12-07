//! Verification for the three webhook families Payzum sends.
//!
//! They are NOT interchangeable, and confusing them is the most expensive
//! mistake you can make with this API — 20 of the 21 Payzum cart plugins read
//! `x-payzum-signature` (the mass-payout header) for a payment IPN. The
//! signature never verifies, deliveries 401, the gateway retries five times
//! and dead-letters, and the order is silently never fulfilled.
//!
//! | family           | algorithm    | header              | body            |
//! |------------------|--------------|---------------------|-----------------|
//! | payment IPN      | HMAC-SHA-512 | `x-nowpayments-sig` | key-sorted JSON |
//! | CoinPayments IPN | HMAC-SHA-512 | `HMAC`              | form-urlencoded |
//! | mass payout      | HMAC-SHA-256 | `X-Payzum-Signature`| JSON, not sorted|
//!
//! Header names are fixed and owned by this type. They are deliberately not
//! constructor arguments: a setting is an invitation to fill it with the
//! wrong value, which is precisely how the plugins went wrong.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use serde_json::{Map, Value};
use sha2::{Sha256, Sha512};
use subtle::ConstantTimeEq;

use crate::errors::{PayzumError, SignatureReason};
use crate::json::decode_object;

/// The five event types the payment IPN emits — five, not two. An integration
/// that handles only paid/expired silently discards the three others,
/// including the two that matter for security.
///
/// There is deliberately no `invoice.partial` and no cancellation event: the
/// gateway sends no IPN for those — they are only observable by polling.
pub const IPN_EVENT_TYPES: [&str; 5] = [
    "invoice.paid",
    "invoice.expired",
    "late_deposit_received",
    "wrong_token_received",
    "suspicious_token_received",
];

/// Narrow a wire value to a known IPN event type, or `None` for future ones.
pub fn ipn_event_type_from_str(value: &str) -> Option<&'static str> {
    IPN_EVENT_TYPES.iter().find(|t| **t == value).copied()
}

/// The field names the three families use for the id signed inside the body:
/// the payment IPN signs `event_id`, a mass payout signs `eventId`, and a
/// CoinPayments IPN signs `ipn_id`.
const DEDUP_FIELDS: [&str; 3] = ["event_id", "eventId", "ipn_id"];

/// The deduplication id carried INSIDE the signed body.
///
/// Deduplicate on this, not on the `x-payzum-event-id` header: the header is
/// not covered by the HMAC, so a captured delivery could be replayed with a
/// fresh id. Retries reuse this value, so a second delivery with the same id
/// must be a no-op rather than a second fulfilment — and because it sits inside
/// the signed body, an attacker cannot mint a new one from a captured delivery.
///
/// Non-string and empty values are ignored, so `{"event_id": 42}` yields
/// `None`; an empty `event_id` falls through to the next field name.
pub fn event_id_from_payload(payload: &Map<String, Value>) -> Option<String> {
    DEDUP_FIELDS.iter().find_map(|key| match payload.get(*key) {
        Some(Value::String(id)) if !id.is_empty() => Some(id.clone()),
        _ => None,
    })
}

const HEADER_PAYMENT_IPN: &str = "x-nowpayments-sig";
/// Mass-payout webhooks. Note this is NOT the payment IPN header.
const HEADER_MASS_PAYOUT: &str = "x-payzum-signature";
/// CoinPayments-mode merchants.
const HEADER_COINPAYMENTS: &str = "hmac";
const HEADER_EVENT_ID: &str = "x-payzum-event-id";

fn signature_error(reason: SignatureReason, message: impl Into<String>) -> PayzumError {
    PayzumError::Signature {
        reason,
        message: message.into(),
    }
}

pub struct Verifier {
    secret: String,
    /// Reject events older (or further in the future) than this.
    replay_window_seconds: i64,
}

impl Verifier {
    pub fn new(secret: impl Into<String>) -> Result<Self, PayzumError> {
        Self::with_replay_window(secret, 600)
    }

    pub fn with_replay_window(
        secret: impl Into<String>,
        replay_window_seconds: i64,
    ) -> Result<Self, PayzumError> {
        let secret = secret.into();
        if secret.is_empty() {
            return Err(signature_error(
                SignatureReason::MalformedPayload,
                "Webhook secret is empty. It is shown once, at merchant creation or rotation.",
            ));
        }
        Ok(Verifier {
            secret,
            replay_window_seconds,
        })
    }

    /// Verify a payment IPN and return its decoded payload.
    ///
    /// `raw_body` must be the bytes exactly as received, before any parsing.
    /// `now_epoch_seconds` is injectable so tests never touch the clock.
    pub fn verify_payment_ipn<K: AsRef<str>, V: AsRef<str>>(
        &self,
        raw_body: &[u8],
        headers: &[(K, V)],
        now_epoch_seconds: Option<i64>,
    ) -> Result<Map<String, Value>, PayzumError> {
        self.assert_signature(raw_body, headers, HEADER_PAYMENT_IPN, Algo::Sha512)?;

        let payload = decode_signed_body(raw_body)?;
        self.assert_fresh(payload.get("event_at"), now_epoch_seconds)?;
        assert_event_id_header(headers, &payload, "event_id")?;

        Ok(payload)
    }

    /// Verify a mass-payout webhook and return its decoded payload.
    pub fn verify_mass_payout<K: AsRef<str>, V: AsRef<str>>(
        &self,
        raw_body: &[u8],
        headers: &[(K, V)],
        now_epoch_seconds: Option<i64>,
    ) -> Result<Map<String, Value>, PayzumError> {
        self.assert_signature(raw_body, headers, HEADER_MASS_PAYOUT, Algo::Sha256)?;

        let payload = decode_signed_body(raw_body)?;
        self.assert_fresh(payload.get("eventAt"), now_epoch_seconds)?;
        assert_event_id_header(headers, &payload, "eventId")?;

        Ok(payload)
    }

    /// Verify a CoinPayments-shaped IPN and return its decoded form fields.
    ///
    /// There is no freshness check here because the CoinPayments payload
    /// carries no timestamp — a replay window is simply not possible.
    /// Deduplicating on `ipn_id` is the only defence available, and it is the
    /// caller's job.
    pub fn verify_coinpayments_ipn<K: AsRef<str>, V: AsRef<str>>(
        &self,
        raw_body: &[u8],
        headers: &[(K, V)],
    ) -> Result<Vec<(String, String)>, PayzumError> {
        self.assert_signature(raw_body, headers, HEADER_COINPAYMENTS, Algo::Sha512)?;

        let text = std::str::from_utf8(raw_body).map_err(|_| {
            signature_error(SignatureReason::MalformedPayload, "Body is not UTF-8.")
        })?;

        Ok(parse_form(text))
    }

    /// The `x-payzum-event-id` header, if the delivery carries one.
    ///
    /// The header is NOT covered by the signature, so it is not a safe
    /// deduplication key on its own: a captured body could be replayed with a
    /// fresh id inside the replay window. Use [`event_id_from_payload`] on the
    /// verified payload instead — [`Verifier::verify_payment_ipn`] and
    /// [`Verifier::verify_mass_payout`] already reject a header that disagrees
    /// with the signed id.
    #[deprecated(note = "deduplicate on event_id_from_payload(); the header is not signed")]
    pub fn event_id<K: AsRef<str>, V: AsRef<str>>(&self, headers: &[(K, V)]) -> Option<String> {
        header_lookup(headers, HEADER_EVENT_ID)
    }

    // ------------------------------------------------------------ internals

    fn assert_signature<K: AsRef<str>, V: AsRef<str>>(
        &self,
        raw_body: &[u8],
        headers: &[(K, V)],
        header_name: &str,
        algo: Algo,
    ) -> Result<(), PayzumError> {
        let provided = header_lookup(headers, header_name).unwrap_or_default();

        if provided.is_empty() {
            return Err(signature_error(
                SignatureReason::MissingHeader,
                format!(
                    "Missing \"{header_name}\" header. If you are seeing \"x-payzum-signature\" \
                     instead, that is the mass-payout header and this is a different webhook family."
                ),
            ));
        }

        // Hex is case-insensitive, so normalise, then decode and let the Mac
        // do the constant-time comparison.
        let given = match decode_hex(provided.trim()) {
            Some(bytes) => bytes,
            None => {
                return Err(signature_error(
                    SignatureReason::BadSignature,
                    "Signature header is not valid hex.",
                ))
            }
        };

        let verified = match algo {
            Algo::Sha512 => {
                let mut mac = Hmac::<Sha512>::new_from_slice(self.secret.as_bytes())
                    .expect("HMAC accepts any key length");
                mac.update(raw_body);
                mac.verify_slice(&given).is_ok()
            }
            Algo::Sha256 => {
                let mut mac = Hmac::<Sha256>::new_from_slice(self.secret.as_bytes())
                    .expect("HMAC accepts any key length");
                mac.update(raw_body);
                mac.verify_slice(&given).is_ok()
            }
        };

        if !verified {
            return Err(signature_error(
                SignatureReason::BadSignature,
                "Webhook signature does not match. Verify against the RAW request bytes, \
                 before parsing the JSON — re-serialising reorders keys and breaks it.",
            ));
        }

        Ok(())
    }

    fn assert_fresh(&self, event_at: Option<&Value>, now: Option<i64>) -> Result<(), PayzumError> {
        let ts = match event_at {
            Some(Value::Number(n)) => parse_i64(&n.to_string()),
            Some(Value::String(s)) => parse_i64(s),
            _ => None,
        };

        let ts = ts.ok_or_else(|| {
            signature_error(
                SignatureReason::MalformedPayload,
                "Signed payload carries no usable timestamp, so replay cannot be ruled out.",
            )
        })?;

        let current = now.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });

        // Guard both directions: a far-future timestamp is clock skew or a
        // forged replay, and neither should be accepted.
        if (current - ts).abs() > self.replay_window_seconds {
            return Err(signature_error(
                SignatureReason::StaleEvent,
                format!(
                    "Event timestamp {ts} is outside the {}s window around {current}. \
                     The signature is valid — this is a replay guard.",
                    self.replay_window_seconds
                ),
            ));
        }

        Ok(())
    }
}

enum Algo {
    Sha512,
    Sha256,
}

fn decode_signed_body(raw_body: &[u8]) -> Result<Map<String, Value>, PayzumError> {
    let text = std::str::from_utf8(raw_body)
        .map_err(|_| signature_error(SignatureReason::MalformedPayload, "Body is not UTF-8."))?;
    decode_object(text).map_err(|e| {
        signature_error(
            SignatureReason::MalformedPayload,
            format!("Body is not a JSON object: {e}"),
        )
    })
}

/// Reject a delivery whose unsigned event-id header disagrees with the id
/// signed inside the body.
///
/// The header is only a hint. If it disagrees, this is not the delivery that
/// was signed, and deduplicating on the header would let a captured body be
/// replayed with a fresh id inside the replay window. An absent or empty header
/// is fine: the signed id is still authoritative.
fn assert_event_id_header<K: AsRef<str>, V: AsRef<str>>(
    headers: &[(K, V)],
    payload: &Map<String, Value>,
    field: &str,
) -> Result<(), PayzumError> {
    let header_id = header_lookup(headers, HEADER_EVENT_ID).unwrap_or_default();
    if header_id.is_empty() {
        return Ok(());
    }

    let signed_id = match payload.get(field) {
        Some(Value::String(id)) if !id.is_empty() => id.as_str(),
        _ => "",
    };

    // Constant-time, exactly as the signature compare is: a byte-wise early
    // exit would leak the signed id to anyone who can time a delivery.
    let matches =
        !signed_id.is_empty() && signed_id.as_bytes().ct_eq(header_id.as_bytes()).unwrap_u8() == 1;

    if matches {
        return Ok(());
    }

    Err(signature_error(
        SignatureReason::BadSignature,
        format!("x-payzum-event-id does not match the signed {field}."),
    ))
}

/// Case-insensitive header lookup, per RFC 9110.
///
/// Frameworks normalise header casing differently, and CGI-style environments
/// upper-case into `HTTP_X_NOWPAYMENTS_SIG`. Matching case-sensitively would
/// work in development and fail in production.
fn header_lookup<K: AsRef<str>, V: AsRef<str>>(headers: &[(K, V)], name: &str) -> Option<String> {
    let want = name.to_ascii_lowercase();
    let cgi = format!("http-{want}");

    for (key, value) in headers {
        let normalised = key.as_ref().replace('_', "-").to_ascii_lowercase();
        if normalised == want || normalised == cgi {
            return Some(value.as_ref().to_string());
        }
    }

    None
}

fn decode_hex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).ok())
        .collect()
}

fn parse_i64(text: &str) -> Option<i64> {
    // Accept "123" and "123.0"-style decimals that are still whole seconds.
    if let Ok(v) = text.parse::<i64>() {
        return Some(v);
    }
    let (int_part, frac) = text.split_once('.')?;
    frac.bytes()
        .all(|b| b == b'0')
        .then(|| int_part.parse().ok())?
}

fn parse_form(text: &str) -> Vec<(String, String)> {
    text.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (url_decode(k), url_decode(v))
        })
        .collect()
}

fn url_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            other => {
                out.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}
