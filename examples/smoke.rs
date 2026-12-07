//! Live smoke: health + create draft + idempotent replay + get + IPN round trip.
use hmac::{Hmac, Mac};
use payzum::{CreatePaymentParams, Payzum, Verifier};
use sha2::Sha512;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let api_key = std::env::var("PAYZUM_API_KEY")?;
    let payzum = Payzum::new(api_key)?;

    println!("health: {:?}", payzum.health()?.get("message"));

    let params = |key: &'static str| CreatePaymentParams {
        order_id: Some("rustsdk-smoke-1"),
        idempotency_key: Some(key),
        ..Default::default()
    };
    let a = payzum
        .payments()
        .create("6.44", "usd", "all", params("rustsdk-smoke-1"))?;
    let b = payzum
        .payments()
        .create("6.44", "usd", "all", params("rustsdk-smoke-1"))?;
    println!("create: {} {}", a["payment_id"], a["payment_status"]);
    println!("idempotent replay: {}", a["payment_id"] == b["payment_id"]);

    let got = payzum.payments().get(a["payment_id"].as_str().unwrap())?;
    println!("get: {}", got["payment_id"] == a["payment_id"]);

    // A real 4 USDC WooCommerce payment, to check the amounts come back exact:
    let woo = payzum.payments().get("pzi_jzn5uah50yqhdq8wpfhpadj1")?;
    println!(
        "woo payment: {} actually_paid={}",
        woo["payment_status"], woo["actually_paid"]
    );

    // IPN round trip, signed locally:
    let secret = "sec_local_test_123";
    let body = format!(
        "{{\"order_id\":\"x\",\"payment_status\":\"finished\",\"event_at\":{}}}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs()
    );
    let mut mac = Hmac::<Sha512>::new_from_slice(secret.as_bytes())?;
    mac.update(body.as_bytes());
    let sig = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<String>();
    let verifier = Verifier::new(secret)?;
    let data = verifier.verify_payment_ipn(
        body.as_bytes(),
        &[("HTTP_X_NOWPAYMENTS_SIG", sig.as_str())],
        None,
    )?;
    println!(
        "verify ipn (CGI + uppercase hex): {}",
        data["payment_status"]
    );
    Ok(())
}
