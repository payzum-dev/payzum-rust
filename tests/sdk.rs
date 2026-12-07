//! Test suite, a port of payzum-php's tests/run.php against the same shared
//! webhook-signature corpus.

use std::cell::RefCell;
use std::sync::Mutex;

use serde_json::{json, Map, Value};

use payzum::{
    event_id_from_payload, exact_number, ipn_event_type_from_str, ApiError, Client, Config,
    CreatePaymentParams, ErrorCode, PaymentStatus, Payzum, PayzumError, SignatureReason, Transport,
    TransportResponse, Verifier, CONSISTENCY_WINDOW_SECONDS, ERROR_CODES, IPN_EVENT_TYPES,
};

const NOW: i64 = 1_788_000_000;
const KEY: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn corpus() -> Value {
    let raw = include_str!("fixtures/webhook-signatures.json");
    serde_json::from_str(raw).expect("corpus parses")
}

fn corpus_verifier(doc: &Value) -> Verifier {
    Verifier::with_replay_window(
        doc["secret"].as_str().unwrap(),
        doc["replay_window_seconds"].as_i64().unwrap(),
    )
    .unwrap()
}

/// Scripted transport: returns queued responses, records every call.
struct FakeTransport {
    queue: RefCell<Vec<Result<TransportResponse, PayzumError>>>,
    calls: Mutex<Vec<RecordedCall>>,
}

#[derive(Clone)]
struct RecordedCall {
    url: String,
    headers: Vec<(String, String)>,
    body: Option<String>,
}

// The RefCell is fine: tests are single-threaded per transport instance.
unsafe impl Sync for FakeTransport {}

impl FakeTransport {
    fn new(queue: Vec<Result<TransportResponse, PayzumError>>) -> Self {
        FakeTransport {
            queue: RefCell::new(queue),
            calls: Mutex::new(Vec::new()),
        }
    }
}

impl Transport for FakeTransport {
    fn send(
        &self,
        _method: &str,
        url: &str,
        headers: &[(String, String)],
        _query: &[(String, String)],
        body: Option<&str>,
        _timeout_seconds: u64,
    ) -> Result<TransportResponse, PayzumError> {
        self.calls.lock().unwrap().push(RecordedCall {
            url: url.to_string(),
            headers: headers.to_vec(),
            body: body.map(str::to_string),
        });
        self.queue.borrow_mut().remove(0)
    }
}

fn json_response(status: u16, body: Value, headers: Vec<(String, String)>) -> TransportResponse {
    TransportResponse::new(status, body.to_string(), headers)
}

fn error_response(status: u16, code: &str, headers: Vec<(String, String)>) -> TransportResponse {
    json_response(
        status,
        json!({"statusCode": status, "code": code, "message": "x"}),
        headers,
    )
}

/// Client + shared call recorder + sleep recorder.
type Recorded = std::sync::Arc<Mutex<Vec<RecordedCall>>>;
type Slept = std::sync::Arc<Mutex<Vec<u64>>>;

fn make_client(queue: Vec<Result<TransportResponse, PayzumError>>) -> (Client, Recorded, Slept) {
    struct SharedTransport {
        inner: FakeTransport,
        record: std::sync::Arc<Mutex<Vec<RecordedCall>>>,
    }
    unsafe impl Sync for SharedTransport {}
    impl Transport for SharedTransport {
        fn send(
            &self,
            method: &str,
            url: &str,
            headers: &[(String, String)],
            query: &[(String, String)],
            body: Option<&str>,
            timeout_seconds: u64,
        ) -> Result<TransportResponse, PayzumError> {
            let result = self
                .inner
                .send(method, url, headers, query, body, timeout_seconds);
            *self.record.lock().unwrap() = self.inner.calls.lock().unwrap().clone();
            result
        }
    }

    let record = std::sync::Arc::new(Mutex::new(Vec::new()));
    let slept = std::sync::Arc::new(Mutex::new(Vec::new()));
    let slept_writer = slept.clone();

    let client = Client::new(
        Config::production(KEY).unwrap(),
        Some(Box::new(SharedTransport {
            inner: FakeTransport::new(queue),
            record: record.clone(),
        })),
        Some(Box::new(move |s| slept_writer.lock().unwrap().push(s))),
    );

    (client, record, slept)
}

fn get(client: &Client, path: &str) -> Result<Map<String, Value>, PayzumError> {
    client.request("GET", path, payzum::RequestOptions::default())
}

// ---------------------------------------------------------------- corpus

#[test]
fn webhook_corpus_vectors() {
    let doc = corpus();
    let verifier = corpus_verifier(&doc);

    for (scheme, spec) in doc["schemes"].as_object().unwrap() {
        let header = match scheme.as_str() {
            "payment_ipn" => "x-nowpayments-sig",
            "coinpayments_ipn" => "HMAC",
            "mass_payout" => "X-Payzum-Signature",
            other => panic!("unknown scheme {other}"),
        };

        for case in spec["cases"].as_array().unwrap() {
            let body = case["body"].as_str().unwrap().as_bytes();
            let headers = vec![(header, case["signature"].as_str().unwrap())];
            let accepted = match scheme.as_str() {
                "payment_ipn" => verifier
                    .verify_payment_ipn(body, &headers, Some(NOW))
                    .is_ok(),
                "coinpayments_ipn" => verifier.verify_coinpayments_ipn(body, &headers).is_ok(),
                _ => verifier
                    .verify_mass_payout(body, &headers, Some(NOW))
                    .is_ok(),
            };
            assert_eq!(
                accepted,
                case["valid"].as_bool().unwrap(),
                "{scheme}/{}",
                case["name"]
            );
        }

        for case in spec["replay_cases"].as_array().unwrap_or(&Vec::new()) {
            let body = case["body"].as_str().unwrap().as_bytes();
            let headers = vec![(header, case["signature"].as_str().unwrap())];
            let now = Some(case["now"].as_i64().unwrap());
            let accepted = match scheme.as_str() {
                "payment_ipn" => verifier.verify_payment_ipn(body, &headers, now).is_ok(),
                "coinpayments_ipn" => verifier.verify_coinpayments_ipn(body, &headers).is_ok(),
                _ => verifier.verify_mass_payout(body, &headers, now).is_ok(),
            };
            assert_eq!(
                accepted,
                case["accept"].as_bool().unwrap(),
                "{scheme}/replay/{}",
                case["name"]
            );
        }
    }
}

#[test]
fn cross_scheme_confusion_is_rejected() {
    let doc = corpus();
    let verifier = corpus_verifier(&doc);
    let ipn = &doc["schemes"]["payment_ipn"]["cases"][0];
    let body = ipn["body"].as_str().unwrap().as_bytes();
    let signature = ipn["signature"].as_str().unwrap();

    // The mass-payout header must NOT satisfy a payment IPN — the bug that
    // hit 20 of 21 plugins.
    let outcome =
        verifier.verify_payment_ipn(body, &[("X-Payzum-Signature", signature)], Some(NOW));
    match outcome {
        Err(PayzumError::Signature { reason, .. }) => {
            assert_eq!(reason, SignatureReason::MissingHeader)
        }
        other => panic!("expected MissingHeader, got {other:?}"),
    }

    // A SHA-256 signature must not satisfy the SHA-512 verifier.
    let mp = &doc["schemes"]["mass_payout"]["cases"][0];
    assert!(verifier
        .verify_payment_ipn(
            mp["body"].as_str().unwrap().as_bytes(),
            &[("x-nowpayments-sig", mp["signature"].as_str().unwrap())],
            Some(NOW),
        )
        .is_err());
}

#[test]
fn header_lookup_variants() {
    let doc = corpus();
    let verifier = corpus_verifier(&doc);
    let ipn = &doc["schemes"]["payment_ipn"]["cases"][0];
    let body = ipn["body"].as_str().unwrap().as_bytes();
    let signature = ipn["signature"].as_str().unwrap();

    for variant in [
        "X-NowPayments-Sig",
        "x-nowpayments-sig",
        "HTTP_X_NOWPAYMENTS_SIG",
    ] {
        assert!(
            verifier
                .verify_payment_ipn(body, &[(variant, signature)], Some(NOW))
                .is_ok(),
            "variant {variant} rejected"
        );
    }

    #[allow(deprecated)] // The header accessor stays testable while it is deprecated.
    {
        assert_eq!(
            verifier.event_id(&[("X-Payzum-Event-Id", "pzie_abc")]),
            Some("pzie_abc".to_string())
        );
    }
}

#[test]
fn event_id_from_payload_reads_the_signed_id() {
    let pick = |body: &str| event_id_from_payload(&payzum::decode_object(body).unwrap());

    assert_eq!(pick(r#"{"event_id":"pzie_a"}"#), Some("pzie_a".to_string()));
    assert_eq!(pick(r#"{"eventId":"pzwe_b"}"#), Some("pzwe_b".to_string()));
    assert_eq!(pick(r#"{"ipn_id":"cp_c"}"#), Some("cp_c".to_string()));

    // Non-strings and empty values are ignored, never coerced.
    assert_eq!(pick(r#"{"event_id":42}"#), None);
    assert_eq!(pick(r#"{"event_id":""}"#), None);
    assert_eq!(pick(r#"{"event_id":null}"#), None);
    assert_eq!(pick("{}"), None);

    // An empty name falls through to the next one.
    assert_eq!(
        pick(r#"{"event_id":"","eventId":"pzwe_d"}"#),
        Some("pzwe_d".to_string())
    );
}

#[test]
fn signed_event_id_wins_over_the_unsigned_header() {
    let doc = corpus();
    let verifier = corpus_verifier(&doc);

    for (scheme, sig_header) in [
        ("payment_ipn", "x-nowpayments-sig"),
        ("mass_payout", "X-Payzum-Signature"),
    ] {
        let case = &doc["schemes"][scheme]["cases"][0];
        let text = case["body"].as_str().unwrap();
        let signature = case["signature"].as_str().unwrap();

        // The corpus names the field that carries the id the gateway signs.
        let field = doc["schemes"][scheme]["dedup_field"].as_str().unwrap();
        let signed_payload = payzum::decode_object(text).unwrap();
        let signed_id = signed_payload[field].as_str().unwrap();
        assert_eq!(
            event_id_from_payload(&signed_payload).as_deref(),
            Some(signed_id),
            "{scheme}: the signed id is readable from {field}"
        );

        let body = text.as_bytes();
        let verify = |headers: &[(&str, &str)]| match scheme {
            "payment_ipn" => verifier.verify_payment_ipn(body, headers, Some(NOW)).ok(),
            _ => verifier.verify_mass_payout(body, headers, Some(NOW)).ok(),
        };

        // A header that agrees with the signed id is fine, and the payload
        // helper hands back the signed value.
        let agreeing = verify(&[(sig_header, signature), ("X-Payzum-Event-Id", signed_id)])
            .unwrap_or_else(|| panic!("{scheme}: a matching header must verify"));
        assert_eq!(
            event_id_from_payload(&agreeing).as_deref(),
            Some(signed_id),
            "{scheme}"
        );

        // An absent or empty header is fine too — the signed id is what counts.
        assert!(verify(&[(sig_header, signature)]).is_some(), "{scheme}");
        assert!(
            verify(&[(sig_header, signature), ("X-Payzum-Event-Id", "")]).is_some(),
            "{scheme}"
        );

        // A header that disagrees was never signed: reject, do not dedupe on it.
        let forged = [
            (sig_header, signature),
            ("X-Payzum-Event-Id", "pzie_forged"),
        ];
        let outcome = match scheme {
            "payment_ipn" => verifier.verify_payment_ipn(body, &forged, Some(NOW)),
            _ => verifier.verify_mass_payout(body, &forged, Some(NOW)),
        };
        match outcome {
            Err(PayzumError::Signature { reason, .. }) => {
                assert_eq!(reason, SignatureReason::BadSignature, "{scheme}")
            }
            other => panic!("{scheme}: expected BadSignature, got {other:?}"),
        }
    }
}

#[test]
fn ipn_event_types_are_complete() {
    assert_eq!(IPN_EVENT_TYPES.len(), 5);
    assert!(ipn_event_type_from_str("wrong_token_received").is_some());
    assert!(ipn_event_type_from_str("suspicious_token_received").is_some());
    assert!(ipn_event_type_from_str("invoice.partial").is_none());
}

// ---------------------------------------------------------------- decimals

#[test]
fn money_keeps_its_digits() {
    let exact = "0.123456789012345678";
    let decoded = payzum::decode_object(&format!("{{\"pay_amount\":{exact}}}")).unwrap();
    assert_eq!(decoded["pay_amount"].to_string(), exact);
    // An f64 would have lost them.
    assert_ne!(format!("{}", exact.parse::<f64>().unwrap()), exact);

    let tricky = payzum::decode_object(
        "{\"order_id\":\"ORDER-12345\",\"desc\":\"say \\\"42\\\" now\",\"amt\":1.5}",
    )
    .unwrap();
    assert_eq!(tricky["order_id"], "ORDER-12345");
    assert_eq!(tricky["desc"], "say \"42\" now");
    assert_eq!(tricky["amt"].to_string(), "1.5");
}

#[test]
fn exact_number_validation() {
    assert!(exact_number("49.99").is_ok());
    assert!(exact_number("0.123456789012345678").is_ok());
    assert!(exact_number("0").is_err());
    assert!(exact_number("-1").is_err());
    assert!(exact_number("abc").is_err());
    assert!(exact_number("1.").is_err());
    // Leading zeros are not valid JSON; they must never reach the wire.
    assert!(exact_number("007").is_err());
    // Digits survive verbatim, trailing zeros included.
    assert_eq!(
        serde_json::to_string(&exact_number("0.1000000000000000000001").unwrap()).unwrap(),
        "0.1000000000000000000001"
    );
}

// ---------------------------------------------------------------- statuses

#[test]
fn status_mapping() {
    assert_eq!(
        PaymentStatus::from_merchant("finished").unwrap(),
        PaymentStatus::Finished
    );
    assert_eq!(
        PaymentStatus::from_buyer("paid").unwrap(),
        PaymentStatus::Finished
    );
    assert_eq!(
        PaymentStatus::from_buyer("overpaid").unwrap(),
        PaymentStatus::Finished
    );
    assert_eq!(
        PaymentStatus::from_buyer("cancelled").unwrap(),
        PaymentStatus::Failed
    );
    assert_eq!(
        PaymentStatus::from_buyer("pending").unwrap(),
        PaymentStatus::Waiting
    );

    assert!(PaymentStatus::Finished.is_terminal());
    assert!(!PaymentStatus::Waiting.is_terminal());
    assert!(PaymentStatus::Finished.is_paid());
    assert!(!PaymentStatus::PartiallyPaid.is_paid());

    // unconfirmed does not exist.
    assert!(PaymentStatus::from_merchant("unconfirmed").is_err());
}

// ---------------------------------------------------------------- errors

#[test]
fn error_codes() {
    assert_eq!(ERROR_CODES.len(), 16);
    assert!(ErrorCode::RateLimitExceeded.is_retryable());
    assert!(ErrorCode::InternalError.is_retryable());
    assert!(ErrorCode::RateProviderDown.is_retryable());
    // QUOTA_EXCEEDED is NOT retryable despite being a 429.
    assert!(!ErrorCode::QuotaExceeded.is_retryable());
    assert!(!ErrorCode::PaymentNotFound.is_retryable());

    let retryable = ERROR_CODES.iter().filter(|(_, c)| c.is_retryable()).count();
    assert_eq!(retryable, 3);
}

// ---------------------------------------------------------------- client

#[test]
fn retries_internal_error_then_succeeds() {
    let (client, calls, _) = make_client(vec![
        Ok(error_response(500, "INTERNAL_ERROR", vec![])),
        Ok(json_response(200, json!({"ok": true}), vec![])),
    ]);
    get(&client, "/v1/payment").unwrap();
    assert_eq!(calls.lock().unwrap().len(), 2);
}

#[test]
fn quota_exceeded_not_retried() {
    let (client, calls, _) = make_client(vec![Ok(error_response(429, "QUOTA_EXCEEDED", vec![]))]);
    match get(&client, "/v1/payment") {
        Err(PayzumError::Api(e)) => assert!(!e.is_retryable()),
        other => panic!("expected ApiError, got {other:?}"),
    }
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn honours_retry_after() {
    let (client, _, slept) = make_client(vec![
        Ok(error_response(
            429,
            "RATE_LIMIT_EXCEEDED",
            vec![("retry-after".into(), "60".into())],
        )),
        Ok(json_response(200, json!({}), vec![])),
    ]);
    get(&client, "/v1/payment").unwrap();
    let slept = slept.lock().unwrap();
    assert!(!slept.is_empty() && slept[0] >= 60, "slept={slept:?}");
}

#[test]
fn create_without_key_is_not_retried() {
    let (client, calls, _) = make_client(vec![Ok(error_response(500, "INTERNAL_ERROR", vec![]))]);
    assert!(client
        .create_payment(json!({"price_amount": 1}), None)
        .is_err());
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn create_with_key_retries_and_waits_out_consistency_window() {
    let (client, calls, slept) = make_client(vec![
        Ok(error_response(500, "INTERNAL_ERROR", vec![])),
        Ok(json_response(201, json!({"payment_id": "pzi_x"}), vec![])),
    ]);
    client
        .create_payment(json!({"price_amount": 1}), Some("order-12345"))
        .unwrap();
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 2);
    assert!(calls[0]
        .headers
        .iter()
        .any(|(k, v)| k == "Idempotency-Key" && v == "order-12345"));
    let slept = slept.lock().unwrap();
    assert!(
        !slept.is_empty() && slept[0] >= CONSISTENCY_WINDOW_SECONDS,
        "slept={slept:?}"
    );
}

#[test]
fn transport_failure_on_create_is_not_retried() {
    let (client, calls, _) = make_client(vec![Err(PayzumError::Transport("timeout".into()))]);
    match client.create_payment(json!({"price_amount": 1}), None) {
        Err(PayzumError::Transport(_)) => {}
        other => panic!("expected Transport, got {other:?}"),
    }
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[test]
fn maps_404_to_payment_not_found() {
    let (client, _, _) = make_client(vec![Ok(error_response(404, "PAYMENT_NOT_FOUND", vec![]))]);
    match get(&client, "/v1/payment/nope") {
        Err(PayzumError::Api(ApiError {
            status_code: 404,
            error_code: Some(ErrorCode::PaymentNotFound),
            ..
        })) => {}
        other => panic!("expected PAYMENT_NOT_FOUND, got {other:?}"),
    }
}

#[test]
fn client_preserves_decimals_end_to_end() {
    let (client, _, _) = make_client(vec![Ok(TransportResponse::new(
        200,
        "{\"pay_amount\":0.123456789012345678}",
        vec![],
    ))]);
    let body = get(&client, "/v1/payment/x").unwrap();
    assert_eq!(body["pay_amount"].to_string(), "0.123456789012345678");
}

#[test]
fn outbound_amount_keeps_all_digits_as_json_number() {
    let (client, calls, _) = make_client(vec![Ok(json_response(
        201,
        json!({"payment_id": "pzi_x"}),
        vec![],
    ))]);
    let payzum = Payzum::with_client(client);
    payzum
        .payments()
        .create(
            "0.123456789012345678",
            "usd",
            "usdcmatic",
            CreatePaymentParams::default(),
        )
        .unwrap();
    let sent = calls.lock().unwrap()[0].body.clone().unwrap();
    assert!(
        sent.contains("\"price_amount\":0.123456789012345678"),
        "{sent}"
    );
    assert!(!sent.contains("\"price_amount\":\""), "{sent}");
}

#[test]
fn lookalike_values_stay_quoted() {
    let (client, calls, _) = make_client(vec![Ok(json_response(201, json!({}), vec![]))]);
    let payzum = Payzum::with_client(client);
    payzum
        .payments()
        .create(
            "49.99",
            "usd",
            "usdcmatic",
            CreatePaymentParams {
                order_id: Some("ORDER-49.99"),
                ..Default::default()
            },
        )
        .unwrap();
    let sent = calls.lock().unwrap()[0].body.clone().unwrap();
    assert!(sent.contains("\"order_id\":\"ORDER-49.99\""), "{sent}");
}

#[test]
fn api_key_only_on_authenticated_endpoints() {
    let (client, calls, _) = make_client(vec![Ok(json_response(200, json!({}), vec![]))]);
    client
        .request(
            "GET",
            "/v1/currencies",
            payzum::RequestOptions {
                authenticated: false,
                ..Default::default()
            },
        )
        .unwrap();
    assert!(!calls.lock().unwrap()[0]
        .headers
        .iter()
        .any(|(k, _)| k == "x-api-key"));

    let (client, calls, _) = make_client(vec![Ok(json_response(200, json!({}), vec![]))]);
    get(&client, "/v1/payment").unwrap();
    assert!(calls.lock().unwrap()[0]
        .headers
        .iter()
        .any(|(k, v)| k == "x-api-key" && v == KEY));
}

#[test]
fn config_guards() {
    assert!(Config::production("too-short").is_err());
    assert!(Config::production("k".repeat(32)).is_ok());
    assert!(Config::new(KEY, "http://merchant.payzum.com").is_err());
}

// ---------------------------------------------------------------- resources

#[test]
fn resource_guards() {
    let (client, _, _) = make_client(vec![]);
    let payzum = Payzum::with_client(client);

    // direct + all rejected locally.
    assert!(payzum
        .payments()
        .create(
            "49.99",
            "usd",
            "all",
            CreatePaymentParams {
                pricing_mode: Some("direct"),
                ..Default::default()
            },
        )
        .is_err());

    // Bad sort_by rejected (the server would silently ignore it).
    assert!(payzum.payments().list(10, 0, "nonsense", "desc").is_err());

    // Malformed invoice id rejected locally.
    assert!(payzum.invoices().status("not-an-id").is_err());
}

#[test]
fn health_hits_v1_status_unauthenticated() {
    let (client, calls, _) = make_client(vec![Ok(json_response(
        200,
        json!({"message": "OK"}),
        vec![],
    ))]);
    let payzum = Payzum::with_client(client);
    let body = payzum.health().unwrap();
    assert_eq!(body["message"], "OK");
    let calls = calls.lock().unwrap();
    assert!(calls[0].url.ends_with("/v1/status"));
    assert!(!calls[0].headers.iter().any(|(k, _)| k == "x-api-key"));
}
