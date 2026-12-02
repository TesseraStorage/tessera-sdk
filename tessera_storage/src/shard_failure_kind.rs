//! Classification of one failed shard read.
//!
//! [`crate::ShardFailure::error`] is the `Display` text of the failure.
//! [`crate::ShardFailure::kind`] is decided here from the SDK error type
//! while that type still exists. The message classifier covers the same
//! cases from text, including probe reports recorded before `kind` existed.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::hosts::RPCError;
use crate::rhp4::Error as RhpError;
use sia_core::rhp4::protocol::{self, RPCError as HostStatus};

/// RHP4 `ErrorCodeTransport`. Hosts use this status for a connectivity
/// failure rather than an application rejection.
const RHP4_CODE_TRANSPORT: u8 = 1;

/// RHP4 `ErrorCodePayment`. The defined payment failure is the description
/// `not enough funds`, which a host renders as `not enough funds (5)`.
const RHP4_CODE_PAYMENT: u8 = 5;

/// Why one shard read failed.
///
/// Only [`ShardFailureKind::OutOfFunds`] means the renter account on that
/// host could not pay for the read. A funding decision must ignore the
/// other kinds: they are connectivity, a different host rejection, or an
/// error this classifier does not recognize.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShardFailureKind {
    /// The host rejected the read because the renter account could not pay.
    ///
    /// Real hosts report RHP4 payment code 5 with description `not enough
    /// funds`. The in-memory transport reports `insufficient funds`.
    OutOfFunds,
    /// The read never got a host application response: no endpoint, a
    /// connection failure, or a timeout. An RHP4 transport status (code 1)
    /// is included.
    Transport,
    /// The host answered with an RPC error that is not account exhaustion.
    /// Sector problems and the host's own wallet (`not enough host funds`)
    /// are this kind.
    HostRefusedOther,
    /// The failure did not match a known read error.
    Unknown,
}

impl ShardFailureKind {
    /// Stable name used in the shard-failure report.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::OutOfFunds => "out_of_funds",
            Self::Transport => "transport",
            Self::HostRefusedOther => "host_refused_other",
            Self::Unknown => "unknown",
        }
    }
}

impl Serialize for ShardFailureKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ShardFailureKind {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        match text.as_str() {
            "out_of_funds" => Ok(Self::OutOfFunds),
            "transport" => Ok(Self::Transport),
            "host_refused_other" => Ok(Self::HostRefusedOther),
            "unknown" => Ok(Self::Unknown),
            other => Err(serde::de::Error::unknown_variant(
                other,
                &["out_of_funds", "transport", "host_refused_other", "unknown"],
            )),
        }
    }
}

/// Classifies a shard-read failure from the SDK error that produced it.
pub fn classify_rpc_error(err: &RPCError) -> ShardFailureKind {
    match err {
        RPCError::UnknownHost(_) | RPCError::Elapsed(_) => ShardFailureKind::Transport,
        RPCError::Rhp(err) => classify_rhp_error(err),
    }
}

fn classify_rhp_error(err: &RhpError) -> ShardFailureKind {
    match err {
        RhpError::Io(_) | RhpError::Timeout(_) | RhpError::DialRefused(_) => {
            ShardFailureKind::Transport
        }
        // The mock transport reports a depleted account on this variant.
        // A real connectivity failure does not use the fund wordings.
        RhpError::Transport(message) => {
            if wording_is_renter_out_of_funds(message) {
                ShardFailureKind::OutOfFunds
            } else {
                ShardFailureKind::Transport
            }
        }
        RhpError::Rpc(err) => classify_protocol_error(err),
        RhpError::Encoding(_) | RhpError::InvalidPrices | RhpError::InvalidSignature => {
            ShardFailureKind::Unknown
        }
    }
}

fn classify_protocol_error(err: &protocol::Error) -> ShardFailureKind {
    match err {
        protocol::Error::Io(_) => ShardFailureKind::Transport,
        protocol::Error::RPC(status) => classify_host_status(status),
        // The host's own wallet, not the renter account on that host.
        protocol::Error::NotEnoughHostFunds(_, _) => ShardFailureKind::HostRefusedOther,
        protocol::Error::Encoding(_)
        | protocol::Error::InvalidResponse(_)
        | protocol::Error::InvalidSignature
        | protocol::Error::ExpectedContractTransaction(_)
        | protocol::Error::ExpectedTransactionSet
        | protocol::Error::ProofValidation(_)
        | protocol::Error::SectorRootMismatch { .. } => ShardFailureKind::Unknown,
    }
}

fn classify_host_status(status: &HostStatus) -> ShardFailureKind {
    if status.code == RHP4_CODE_PAYMENT && wording_is_renter_out_of_funds(&status.description) {
        ShardFailureKind::OutOfFunds
    } else if status.code == RHP4_CODE_TRANSPORT {
        ShardFailureKind::Transport
    } else {
        ShardFailureKind::HostRefusedOther
    }
}

/// Renter-account exhaustion, as opposed to the host's own wallet.
///
/// `not enough host funds` contains neither wording below: the word `host`
/// sits between `enough` and `funds`. The explicit check keeps a combined
/// message from being counted as the renter signal.
fn wording_is_renter_out_of_funds(text: &str) -> bool {
    let text = text.to_ascii_lowercase();
    if text.contains("not enough host funds") {
        return false;
    }
    text.contains("insufficient funds") || text.contains("not enough funds")
}

/// Classifies the `Display` text of a shard failure.
///
/// Live downloads use [`classify_rpc_error`] and store the result on
/// [`crate::ShardFailure::kind`]. This function is the same rules applied
/// to text, so a recorded report can be checked without the original error
/// value. It agrees with [`classify_rpc_error`] on the `Display` of every
/// error that function classifies.
pub fn classify_shard_failure_message(message: &str) -> ShardFailureKind {
    let message = message.to_ascii_lowercase();
    if message_is_out_of_funds(&message) {
        ShardFailureKind::OutOfFunds
    } else if message_is_transport(&message) {
        ShardFailureKind::Transport
    } else if message_is_host_refused_other(&message) {
        ShardFailureKind::HostRefusedOther
    } else {
        ShardFailureKind::Unknown
    }
}

fn message_is_out_of_funds(message: &str) -> bool {
    if message.contains("not enough host funds") {
        return false;
    }
    if message.contains("insufficient funds") {
        return true;
    }
    // Code 5 is the parenthetical hosts append: `not enough funds (5)`.
    // `(50)` and `(15)` do not contain the exact `(5)` token.
    message.contains("not enough funds") && message.contains("(5)")
}

fn message_is_transport(message: &str) -> bool {
    message.contains("transport error")
        || message.contains("no endpoint")
        || message.contains("timeout")
        || message.contains("time out")
        || message.contains("i/o error")
        || message.contains("io error:")
        || message.contains("connection refused")
        || message.contains("connection reset")
        || message.contains("handshake refused")
        || message.contains("unknown host:")
        || message.contains("host has no addresses")
        || (message.contains("rpc error:") && message.contains("(1)"))
}

fn message_is_host_refused_other(message: &str) -> bool {
    message.contains("rpc error:")
        || message.contains("not enough host funds")
        || message.contains("sector not found")
        || message.contains("sector corrupt")
        || message.contains("prices expired")
        || message.contains("host is shutting down")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DownloadError;
    use sia_core::signing::PrivateKey;
    use sia_core::types::{Currency, Hash256};

    fn assert_message(err: RPCError, kind: ShardFailureKind) {
        let text = DownloadError::from(err).to_string();
        assert_eq!(
            classify_shard_failure_message(&text),
            kind,
            "message classifier disagreed on {text}"
        );
    }

    fn payment(code: u8, description: &str) -> RPCError {
        RPCError::Rhp(RhpError::Rpc(protocol::Error::RPC(HostStatus {
            code,
            description: description.to_string(),
        })))
    }

    #[test]
    fn kind_json_uses_the_report_names() {
        for (kind, name) in [
            (ShardFailureKind::OutOfFunds, "out_of_funds"),
            (ShardFailureKind::Transport, "transport"),
            (ShardFailureKind::HostRefusedOther, "host_refused_other"),
            (ShardFailureKind::Unknown, "unknown"),
        ] {
            let json = serde_json::to_string(&kind).unwrap();
            assert_eq!(json, format!("\"{name}\""));
            let back: ShardFailureKind = serde_json::from_str(&json).unwrap();
            assert_eq!(back, kind);
        }
    }

    #[test]
    fn host_payment_code_5_is_out_of_funds() {
        let err = payment(RHP4_CODE_PAYMENT, "not enough funds");
        assert_eq!(classify_rpc_error(&err), ShardFailureKind::OutOfFunds);
        let text = DownloadError::from(err).to_string();
        assert_eq!(
            text,
            "rhp4 error: RHP error: rhp error: RPC error: not enough funds (5)"
        );
        assert_eq!(
            classify_shard_failure_message(&text),
            ShardFailureKind::OutOfFunds
        );
        // The host line on its own, which is what shows up inside that chain.
        assert_eq!(
            classify_shard_failure_message("not enough funds (5)"),
            ShardFailureKind::OutOfFunds
        );
    }

    #[test]
    fn mock_insufficient_funds_wording_is_out_of_funds() {
        // The in-memory transport carries this on the transport variant.
        // The wording is still account exhaustion, not a dead connection.
        let message = "insufficient funds: account balance below marginal read cost";
        let err = RPCError::Rhp(RhpError::Transport(message.to_string()));
        assert_eq!(classify_rpc_error(&err), ShardFailureKind::OutOfFunds);
        let text = DownloadError::from(err).to_string();
        assert!(text.contains(message), "{text}");
        assert_eq!(
            classify_shard_failure_message(&text),
            ShardFailureKind::OutOfFunds
        );
        assert_eq!(
            classify_shard_failure_message(message),
            ShardFailureKind::OutOfFunds
        );
        assert_eq!(
            classify_shard_failure_message("insufficient funds"),
            ShardFailureKind::OutOfFunds
        );
    }

    #[test]
    fn payment_code_without_the_fund_wording_is_not_out_of_funds() {
        let err = payment(RHP4_CODE_PAYMENT, "payment rejected");
        assert_eq!(classify_rpc_error(&err), ShardFailureKind::HostRefusedOther);
        assert_message(
            payment(RHP4_CODE_PAYMENT, "payment rejected"),
            ShardFailureKind::HostRefusedOther,
        );
    }

    #[test]
    fn fund_wording_with_a_different_code_is_not_out_of_funds() {
        let err = payment(2, "not enough funds");
        assert_eq!(classify_rpc_error(&err), ShardFailureKind::HostRefusedOther);
        assert_message(
            payment(2, "not enough funds"),
            ShardFailureKind::HostRefusedOther,
        );
        // Without the RPC wrapper or payment code 5, the words alone are not
        // a fund refusal and not enough to call it a host rejection.
        assert_eq!(
            classify_shard_failure_message("not enough funds (2)"),
            ShardFailureKind::Unknown
        );
    }

    #[test]
    fn host_wallet_shortfall_is_not_the_renter_signal() {
        let err = RPCError::Rhp(RhpError::Rpc(protocol::Error::NotEnoughHostFunds(
            Currency::zero(),
            Currency::new(1),
        )));
        assert_eq!(classify_rpc_error(&err), ShardFailureKind::HostRefusedOther);
        let text = DownloadError::from(err).to_string();
        assert!(text.contains("not enough host funds"), "{text}");
        assert_eq!(
            classify_shard_failure_message(&text),
            ShardFailureKind::HostRefusedOther
        );
        assert_eq!(
            classify_shard_failure_message("not enough host funds 0 < 1"),
            ShardFailureKind::HostRefusedOther
        );
    }

    #[test]
    fn recorded_no_endpoint_text_is_transport() {
        // Current `Display`, and the shorter form recorded by an earlier
        // probe build. Both are connectivity, not a fund refusal.
        let err = RPCError::Rhp(RhpError::Transport("no endpoint".to_string()));
        assert_eq!(classify_rpc_error(&err), ShardFailureKind::Transport);
        let text = DownloadError::from(err).to_string();
        assert_eq!(text, "rhp4 error: RHP error: transport error: no endpoint");
        assert_eq!(
            classify_shard_failure_message(&text),
            ShardFailureKind::Transport
        );
        assert_eq!(
            classify_shard_failure_message("rhp4 error: transport error: no endpoint"),
            ShardFailureKind::Transport
        );
    }

    #[test]
    fn other_connectivity_failures_are_transport() {
        let cases = [
            RPCError::Rhp(RhpError::Transport("connection refused".to_string())),
            RPCError::Rhp(RhpError::Transport("connection reset by peer".to_string())),
            RPCError::Rhp(RhpError::Io(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "Connection reset by peer",
            ))),
            RPCError::Rhp(RhpError::DialRefused("handshake".to_string())),
            RPCError::Rhp(RhpError::Transport("host has no addresses".to_string())),
            RPCError::UnknownHost(PrivateKey::from_seed(&[9; 32]).public_key()),
            payment(RHP4_CODE_TRANSPORT, "dial failed"),
        ];
        for err in cases {
            assert_eq!(
                classify_rpc_error(&err),
                ShardFailureKind::Transport,
                "{err}"
            );
            let text = DownloadError::from(err).to_string();
            assert_eq!(
                classify_shard_failure_message(&text),
                ShardFailureKind::Transport,
                "{text}"
            );
        }
    }

    #[test]
    fn host_application_rejections_are_not_fund_or_transport() {
        let err = payment(2, "sector not found");
        assert_eq!(classify_rpc_error(&err), ShardFailureKind::HostRefusedOther);
        assert_message(
            payment(2, "sector not found"),
            ShardFailureKind::HostRefusedOther,
        );
        assert_eq!(
            classify_shard_failure_message("sector not found (2)"),
            ShardFailureKind::HostRefusedOther
        );
        assert_eq!(
            classify_shard_failure_message("prices expired (3)"),
            ShardFailureKind::HostRefusedOther
        );
    }

    #[test]
    fn unrecognized_read_errors_stay_unknown() {
        let err = RPCError::Rhp(RhpError::InvalidSignature);
        assert_eq!(classify_rpc_error(&err), ShardFailureKind::Unknown);
        assert_message(
            RPCError::Rhp(RhpError::InvalidSignature),
            ShardFailureKind::Unknown,
        );

        let mismatch = RPCError::Rhp(RhpError::Rpc(protocol::Error::SectorRootMismatch {
            expected: Hash256::new([0; 32]),
            got: Hash256::new([1; 32]),
        }));
        assert_eq!(classify_rpc_error(&mismatch), ShardFailureKind::Unknown);
        assert_message(
            RPCError::Rhp(RhpError::Rpc(protocol::Error::SectorRootMismatch {
                expected: Hash256::new([0; 32]),
                got: Hash256::new([1; 32]),
            })),
            ShardFailureKind::Unknown,
        );
        assert_eq!(
            classify_shard_failure_message("proof validation failed"),
            ShardFailureKind::Unknown
        );
        assert_eq!(
            classify_shard_failure_message("something new"),
            ShardFailureKind::Unknown
        );
    }

    #[sia_core_derive::cross_target_test]
    async fn timeouts_are_transport() {
        let elapsed = crate::time::timeout(
            crate::time::Duration::from_millis(1),
            std::future::pending::<()>(),
        )
        .await
        .expect_err("pending future must time out");
        let err = RPCError::from(elapsed);
        assert_eq!(classify_rpc_error(&err), ShardFailureKind::Transport);
        let text = DownloadError::from(err).to_string();
        assert_eq!(
            classify_shard_failure_message(&text),
            ShardFailureKind::Transport,
            "{text}"
        );

        let elapsed = crate::time::timeout(
            crate::time::Duration::from_millis(1),
            std::future::pending::<()>(),
        )
        .await
        .expect_err("pending future must time out");
        let err = RPCError::Rhp(RhpError::from(elapsed));
        assert_eq!(classify_rpc_error(&err), ShardFailureKind::Transport);
        let text = DownloadError::from(err).to_string();
        assert_eq!(
            classify_shard_failure_message(&text),
            ShardFailureKind::Transport,
            "{text}"
        );
    }
}
