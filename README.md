# payzum — official Rust SDK

Accept crypto and stablecoin payments (USDC/USDT, multi-chain) with
[Payzum](https://merchant.payzum.com). Non-custodial — funds settle to your own
wallet.

- **Money never touches an `f64`.** `serde_json`'s `arbitrary_precision`
  keeps every digit of every JSON number in both directions:
  `0.123456789012345678` round-trips verbatim.
- **Webhook verification you cannot get wrong.** The `Verifier` owns the fixed
  signature headers for the three webhook families (they are *not*
  interchangeable), verifies over the RAW bytes in constant time, and enforces
  a 10-minute replay window on the signed timestamp.
- **A retry policy that will not double-charge.** Invoice creation is never
  retried without an `Idempotency-Key`; with one, the first retry still waits
  out the API's ~60 s idempotency consistency window.
- Small dependency surface: `serde_json`, `hmac`, `sha2`, `ureq` (blocking).
  The `Transport` trait lets you swap the HTTP stack or test without sockets.

```toml
[dependencies]
payzum = "0.1"
```

## Create an invoice

```rust,no_run
use payzum::{CreatePaymentParams, Payzum};

let payzum = Payzum::new("your-api-key")?;        // Payzum::sandbox(...) for staging

let invoice = payzum.payments().create(
    "49.99",                                      // a decimal string — never a float
    "usd",
    "all",                                        // the buyer picks the coin on the hosted checkout
    CreatePaymentParams {
        order_id: Some("ORDER-12345"),
        ipn_callback_url: Some("https://your-shop.example/payzum/ipn"),
        idempotency_key: Some("ORDER-12345"),     // makes a transport retry safe
        ..Default::default()
    },
)?;
let checkout_url = invoice["invoice_url"].as_str().unwrap_or_default();
# Ok::<(), payzum::PayzumError>(())
```

`pay_currency = "all"` defers the coin choice to the buyer, limited to the
allowlist configured in your Payzum dashboard (Merchants → Settings → Accepted
tokens) and enforced server-side.

## Verify an IPN

```rust,no_run
use payzum::{PaymentStatus, Verifier};

# let (raw_body, headers, secret): (&[u8], Vec<(String, String)>, &str) = unimplemented!();
let verifier = Verifier::new(secret)?;
let payload = verifier.verify_payment_ipn(raw_body, &headers, None)?;   // RAW bytes!

let status = PaymentStatus::from_merchant(
    payload["payment_status"].as_str().unwrap_or_default(),
)?;
if status.is_paid() {                             // finished — covers overpayment too
    // fulfil the order
}
# Ok::<(), payzum::PayzumError>(())
```

The verifier reads the fixed `x-nowpayments-sig` header itself
(case-insensitively, CGI `HTTP_` form included). Deduplicate deliveries on
`verifier.event_id(&headers)` — retries reuse it.

## The status vocabulary

The merchant surface emits exactly five statuses: `waiting`,
`partially_paid`, `finished`, `expired`, `failed`. `PaymentStatus` models
those and errors on anything else — a sixth value would be a contract change
that should break loudly, not be guessed at. `from_buyer()` maps the buyer
surface's six values onto the same enum.

## Testing

The suite runs the shared webhook-signature corpus every Payzum SDK verifies:

```
cargo test
```

Docs: <https://merchant.payzum.com/docs> · llms: <https://merchant.payzum.com/llms.txt>
