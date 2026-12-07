//! JSON handling that does not silently round money.
//!
//! The payments surface returns monetary fields as JSON numbers, frozen for
//! NowPayments compatibility. Parsing those into `f64` turns
//! `0.123456789012345678` into `0.12345678901234568` — digits gone, with no
//! error and no warning.
//!
//! This crate enables `serde_json`'s `arbitrary_precision` feature, so every
//! number keeps its exact wire text in both directions: decoded numbers
//! round-trip verbatim through [`serde_json::Number`], and
//! [`exact_number`] turns a caller-supplied decimal string into a JSON number
//! without ever passing through a float.
//!
//! Worth being honest about the ceiling: the gateway itself casts these
//! values to double before serialising, so the digits are already lost
//! upstream. What this buys is that the SDK adds no *further* loss and hands
//! back exactly what the server sent. For genuinely exact amounts, read the
//! buyer surface (`GET /v1/invoices/{id}/status`), whose amounts are decimal
//! strings end to end.

use serde_json::{Map, Number, Value};

use crate::errors::PayzumError;

/// Decode an API response body into a JSON object, numbers kept exact.
pub fn decode_object(raw: &str) -> Result<Map<String, Value>, PayzumError> {
    match serde_json::from_str::<Value>(raw) {
        Ok(Value::Object(map)) => Ok(map),
        Ok(_) => Err(PayzumError::Validation(
            "Malformed JSON in API response: expected an object".into(),
        )),
        Err(e) => Err(PayzumError::Validation(format!(
            "Malformed JSON in API response: {e}"
        ))),
    }
}

/// A caller-supplied decimal string as an exact JSON number.
///
/// The API types `price_amount` as a JSON number, so it cannot be sent as a
/// string — but going through `f64` to get there is exactly the silent
/// rounding this SDK exists to avoid. `arbitrary_precision` lets the digits
/// travel untouched.
pub fn exact_number(text: &str) -> Result<Value, PayzumError> {
    if !is_positive_decimal(text) {
        return Err(PayzumError::Validation(format!(
            "\"{text}\" is not a positive decimal amount."
        )));
    }
    // With arbitrary_precision, parsing keeps the digits verbatim. It also
    // rejects what JSON forbids but the check above allows (leading zeros such
    // as "007"), so the wire never carries an invalid number.
    text.parse::<Number>().map(Value::Number).map_err(|_| {
        PayzumError::Validation(format!(
            "\"{text}\" is not a valid JSON number (leading zeros are not allowed)."
        ))
    })
}

/// `^\d+(\.\d+)?$` and > 0, without regex.
pub fn is_positive_decimal(text: &str) -> bool {
    let (int_part, frac_part) = match text.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (text, None),
    };

    if int_part.is_empty() || !int_part.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(frac) = frac_part {
        if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
    }

    // Positive means at least one non-zero digit somewhere.
    text.bytes().any(|b| (b'1'..=b'9').contains(&b))
}
