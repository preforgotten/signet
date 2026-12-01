//! Cryptographic identities, sealed messages, and local paths for Signet Chat.
//!
//! The wire protocol lives in `signet-protocol`. This crate holds the
//! mailbox and storage keys, and the `crypto_box` seal used inside an
//! envelope. The server never sees plaintext.

pub mod account;
pub mod crypto;
pub mod enroll;
pub mod keys;
pub mod paths;
pub mod rotate;
pub mod util;

/// A convenience alias for a boxed error used across the crates.
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
