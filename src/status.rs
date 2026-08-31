//! One canonical status, mapped from the two vocabularies the API uses.
//!
//! The merchant surface emits five values and the buyer surface emits six,
//! with no name in common. Without a single enum every integrator invents
//! their own mapping, and the interesting cases are exactly where they get it
//! wrong.
//!
//! Deliberately absent: overpaid. The gateway treats overpayment as internal
//! — excess and fees go to treasury and the merchant is told "paid". The
//! merchant surface therefore has no way to detect it, and this SDK does not
//! invent one. The buyer surface does expose it; that asymmetry is
//! intentional.

use crate::errors::PayzumError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaymentStatus {
    Waiting,
    PartiallyPaid,
    Finished,
    Expired,
    Failed,
}

/// The five statuses, as wire strings.
pub const PAYMENT_STATUSES: [&str; 5] =
    ["waiting", "partially_paid", "finished", "expired", "failed"];

impl PaymentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            PaymentStatus::Waiting => "waiting",
            PaymentStatus::PartiallyPaid => "partially_paid",
            PaymentStatus::Finished => "finished",
            PaymentStatus::Expired => "expired",
            PaymentStatus::Failed => "failed",
        }
    }

    /// Map `payment_status` from the merchant surface.
    ///
    /// Only these five ever appear. `unconfirmed` does not exist — older docs
    /// listed it. `overpaid` arrives as `finished` and `cancelled` as
    /// `failed`.
    pub fn from_merchant(value: &str) -> Result<Self, PayzumError> {
        match value {
            "waiting" => Ok(PaymentStatus::Waiting),
            "partially_paid" => Ok(PaymentStatus::PartiallyPaid),
            "finished" => Ok(PaymentStatus::Finished),
            "expired" => Ok(PaymentStatus::Expired),
            "failed" => Ok(PaymentStatus::Failed),
            other => Err(PayzumError::Validation(format!(
                "Unknown merchant payment_status \"{other}\". Expected one of: {}",
                PAYMENT_STATUSES.join(", ")
            ))),
        }
    }

    /// Map `status` from the buyer surface (GET /v1/invoices/{id}/status).
    ///
    /// `overpaid` collapses to `Finished` and `cancelled` to `Failed`, so
    /// that both surfaces produce the same canonical value for the same
    /// invoice.
    pub fn from_buyer(value: &str) -> Result<Self, PayzumError> {
        match value {
            "pending" => Ok(PaymentStatus::Waiting),
            "partial" => Ok(PaymentStatus::PartiallyPaid),
            "paid" | "overpaid" => Ok(PaymentStatus::Finished),
            "expired" => Ok(PaymentStatus::Expired),
            "cancelled" => Ok(PaymentStatus::Failed),
            other => Err(PayzumError::Validation(format!(
                "Unknown buyer status \"{other}\""
            ))),
        }
    }

    /// No further transitions happen from here.
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            PaymentStatus::Finished | PaymentStatus::Expired | PaymentStatus::Failed
        )
    }

    /// The invoice was paid in full. Safe to fulfil.
    pub fn is_paid(&self) -> bool {
        matches!(self, PaymentStatus::Finished)
    }
}
