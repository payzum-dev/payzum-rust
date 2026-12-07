# Changelog

All notable changes to the Payzum Rust SDK are documented here.
This project follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/)
and [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] — 2026-12-05

### Fixed
- The crate failed to compile against `serde_json` 1.0.157, which removed
  `Number::from_string_unchecked`. Numbers are now built with
  `Number::from_str`, which keeps every digit and also rejects input that is
  not valid JSON, such as `007`. Anyone adding 0.1.0 to a fresh project hit
  this build error.

### Security
- Webhook deduplication now uses the event id **inside the signed body**.
  `x-payzum-event-id` is not covered by the HMAC, so a captured delivery could
  be replayed inside the 10-minute window with a fresh header value, and an
  integration that deduplicated on it would fulfil the order again each time.
  `verify_payment_ipn` and `verify_mass_payout` now reject a delivery whose
  header disagrees with the signed `event_id` / `eventId` (`BadSignature`).
  A delivery without the header still verifies. CoinPayments deliveries carry
  no such header: deduplicate on the signed `ipn_id`.

### Added
- `event_id_from_payload()`, which returns the id the signature protects
  (`event_id`, `eventId` or `ipn_id`).
- `llms.txt`, an index of the SDK for AI agents.
- `subtle` as a direct dependency, for the constant-time header comparison. It
  was already in the dependency tree.

### Deprecated
- `Verifier::event_id()`: the header is not signed. Kept for compatibility;
  use `event_id_from_payload()`.

## [0.1.0] — 2026-12-02

### Added
- First release: payments, invoices, currencies and rates, a retrying client
  with idempotency keys, exact decimal handling, and webhook verification for
  the three signature families.
