//! Placeholder for the official Payzum Rust SDK.
//!
//! This `0.0.1` release exists to reserve the crate name. It intentionally
//! ships no client: publishing a half-working payment client would be worse
//! than publishing none. See the README for what v1 will contain.
//!
//! Rust support is scheduled after PHP, TypeScript and Python, and is tied to
//! the x402 agent-payments work rather than to shopping carts.

/// Production API host. `api.payzum.com` does **not** serve the API.
pub const BASE_URL: &str = "https://merchant.payzum.com";

/// Sandbox host. Isolated data, separate API keys.
pub const SANDBOX_URL: &str = "https://staging.payzum.com";

/// Always `false` in this release — it is a name reservation, not a client.
pub fn is_ready() -> bool {
    false
}

#[cfg(test)]
mod tests {
    #[test]
    fn placeholder_is_not_ready() {
        assert!(!super::is_ready());
        assert!(super::BASE_URL.starts_with("https://"));
    }
}
