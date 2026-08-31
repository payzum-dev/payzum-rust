//! API resources, mirroring the PHP, TypeScript and Python SDKs.

use serde_json::{Map, Value};

use crate::client::{Client, RequestOptions};
use crate::errors::PayzumError;
use crate::json::exact_number;

/// Parameters for [`Payments::create`]. Amounts are decimal strings so
/// nothing is rounded on the way in.
#[derive(Default)]
pub struct CreatePaymentParams<'a> {
    pub order_id: Option<&'a str>,
    pub order_description: Option<&'a str>,
    pub network: Option<&'a str>,
    pub ipn_callback_url: Option<&'a str>,
    pub success_url: Option<&'a str>,
    pub cancel_url: Option<&'a str>,
    /// `"fiat"` (default) or `"direct"`.
    pub pricing_mode: Option<&'a str>,
    /// Supply one to make a retry safe. See [`Client`] for why a retry
    /// without it is never automatic.
    pub idempotency_key: Option<&'a str>,
}

/// Invoices on the merchant surface.
pub struct Payments<'c> {
    client: &'c Client,
}

impl<'c> Payments<'c> {
    pub(crate) fn new(client: &'c Client) -> Self {
        Payments { client }
    }

    /// Create an invoice.
    ///
    /// `pay_currency` is an NP code (`usdttrc20`), a bare symbol combined
    /// with `params.network`, or `"all"` to let the buyer pick.
    pub fn create(
        &self,
        price_amount: &str,
        price_currency: &str,
        pay_currency: &str,
        params: CreatePaymentParams<'_>,
    ) -> Result<Map<String, Value>, PayzumError> {
        let pricing_mode = params.pricing_mode.unwrap_or("fiat");

        // The API rejects this combination with INVALID_REQUEST; catching it
        // here saves a round trip and names the problem plainly.
        if pricing_mode == "direct" && pay_currency == "all" {
            return Err(PayzumError::Validation(
                "pricing_mode \"direct\" cannot be combined with pay_currency \"all\": \
                 a direct price needs to know which asset it is denominated in."
                    .into(),
            ));
        }

        let mut payload = Map::new();
        // Stays exact here on purpose: the amount becomes an
        // arbitrary-precision JSON number, never an f64.
        payload.insert("price_amount".into(), exact_number(price_amount)?);
        payload.insert(
            "price_currency".into(),
            Value::String(price_currency.into()),
        );
        payload.insert("pay_currency".into(), Value::String(pay_currency.into()));
        payload.insert("pricing_mode".into(), Value::String(pricing_mode.into()));

        for (key, value) in [
            ("order_id", params.order_id),
            ("order_description", params.order_description),
            ("network", params.network),
            ("ipn_callback_url", params.ipn_callback_url),
            ("success_url", params.success_url),
            ("cancel_url", params.cancel_url),
        ] {
            if let Some(text) = value {
                payload.insert(key.into(), Value::String(text.into()));
            }
        }

        self.client
            .create_payment(Value::Object(payload), params.idempotency_key)
    }

    /// Read one invoice.
    ///
    /// Accepts either the Payzum `payment_id` or your own `order_id`, so
    /// there is no need to keep a mapping table on your side.
    pub fn get(&self, id_or_order_id: &str) -> Result<Map<String, Value>, PayzumError> {
        let encoded = percent_encode(id_or_order_id);
        self.client.request(
            "GET",
            &format!("/v1/payment/{encoded}"),
            RequestOptions::default(),
        )
    }

    /// List invoices, newest first by default.
    ///
    /// Pagination is `page` (zero-based) plus `limit` — not an offset. Drafts
    /// created with pay_currency="all" that the buyer never resolved are not
    /// listed; fetch those by id.
    pub fn list(
        &self,
        limit: u32,
        page: u32,
        sort_by: &str,
        order_by: &str,
    ) -> Result<Map<String, Value>, PayzumError> {
        if !(1..=100).contains(&limit) {
            return Err(PayzumError::Validation(
                "limit must be between 1 and 100.".into(),
            ));
        }
        // The server silently falls back to created_at for anything it does
        // not recognise, which turns a typo into quietly wrong ordering.
        if !["created_at", "updated_at"].contains(&sort_by) {
            return Err(PayzumError::Validation(
                "sort_by must be \"created_at\" or \"updated_at\".".into(),
            ));
        }
        if !["asc", "desc"].contains(&order_by) {
            return Err(PayzumError::Validation(
                "order_by must be \"asc\" or \"desc\".".into(),
            ));
        }

        let query = [
            ("limit".to_string(), limit.to_string()),
            ("page".to_string(), page.to_string()),
            ("sortBy".to_string(), sort_by.to_string()),
            ("orderBy".to_string(), order_by.to_string()),
        ];
        self.client.request(
            "GET",
            "/v1/payment",
            RequestOptions {
                query: &query,
                ..Default::default()
            },
        )
    }
}

/// The buyer-facing invoice status endpoint.
///
/// Unauthenticated, with its own rate limit keyed by client IP, so polling it
/// does not eat the merchant's 60/minute budget.
///
/// Two things worth knowing. The invoice id is a bearer token — roughly 120
/// bits of entropy, and whoever holds it can read that invoice's status. Keep
/// it out of access logs and shareable URLs. And unlike the merchant surface,
/// the amounts here are exact decimal strings, so this is the surface to read
/// when you need precision.
pub struct Invoices<'c> {
    client: &'c Client,
}

impl<'c> Invoices<'c> {
    pub(crate) fn new(client: &'c Client) -> Self {
        Invoices { client }
    }

    /// Fetch buyer-facing status. No API key is sent.
    ///
    /// Returns camelCase names, decimal-string amounts, epoch-millisecond
    /// timestamps, and the buyer status vocabulary
    /// (pending|partial|paid|overpaid|expired|cancelled).
    pub fn status(&self, payment_id: &str) -> Result<Map<String, Value>, PayzumError> {
        if !is_invoice_id(payment_id) {
            return Err(PayzumError::Validation(format!(
                "\"{payment_id}\" is not a Payzum invoice id \
                 (expected pzi_ + 24-32 lowercase alphanumerics)."
            )));
        }

        self.client.request(
            "GET",
            &format!("/v1/invoices/{payment_id}/status"),
            RequestOptions {
                authenticated: false,
                ..Default::default()
            },
        )
    }
}

/// Supported assets.
///
/// Always read `currencies_detailed`, never the flat `currencies` array: the
/// flat one loses the chain for native assets, so `eth` appears four times —
/// Arbitrum, Base, Ethereum and Optimism — with no way to tell them apart.
pub struct Currencies<'c> {
    client: &'c Client,
}

impl<'c> Currencies<'c> {
    pub(crate) fn new(client: &'c Client) -> Self {
        Currencies { client }
    }

    /// Every supported (asset, chain) pair, with contract address, decimals
    /// and per-network minimum.
    pub fn list(&self) -> Result<Vec<Value>, PayzumError> {
        let body = self.client.request(
            "GET",
            "/v1/currencies",
            RequestOptions {
                authenticated: false,
                ..Default::default()
            },
        )?;

        Ok(match body.get("currencies_detailed") {
            Some(Value::Array(items)) => items.clone(),
            _ => Vec::new(),
        })
    }
}

/// Conversion estimates and network minimums. Neither needs an API key.
pub struct Rates<'c> {
    client: &'c Client,
}

impl<'c> Rates<'c> {
    pub(crate) fn new(client: &'c Client) -> Self {
        Rates { client }
    }

    /// Estimate what a fiat amount comes to in a crypto asset.
    ///
    /// Note the response mixes types: `estimated_amount` is a decimal string
    /// while `amount_from` and `min_amount_usd` are numbers. That is
    /// deliberate on the API's side.
    pub fn estimate(
        &self,
        amount: &str,
        currency_from: &str,
        currency_to: &str,
    ) -> Result<Map<String, Value>, PayzumError> {
        let query = [
            ("amount".to_string(), amount.to_string()),
            ("currency_from".to_string(), currency_from.to_string()),
            ("currency_to".to_string(), currency_to.to_string()),
        ];
        self.client.request(
            "GET",
            "/v1/estimate",
            RequestOptions {
                query: &query,
                authenticated: false,
                ..Default::default()
            },
        )
    }

    /// Minimum payable amount for a currency pair.
    ///
    /// Worth calling before creating an invoice: an amount below the network
    /// minimum is rejected with AMOUNT_BELOW_MINIMUM, and finding that out
    /// after the buyer has already committed is a bad moment to discover it.
    pub fn min_amount(
        &self,
        currency_from: &str,
        currency_to: &str,
    ) -> Result<Map<String, Value>, PayzumError> {
        let query = [
            ("currency_from".to_string(), currency_from.to_string()),
            ("currency_to".to_string(), currency_to.to_string()),
        ];
        self.client.request(
            "GET",
            "/v1/min-amount",
            RequestOptions {
                query: &query,
                authenticated: false,
                ..Default::default()
            },
        )
    }
}

fn is_invoice_id(text: &str) -> bool {
    let Some(rest) = text.strip_prefix("pzi_") else {
        return false;
    };
    (24..=32).contains(&rest.len())
        && rest
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char)
            }
            other => out.push_str(&format!("%{other:02X}")),
        }
    }
    out
}
