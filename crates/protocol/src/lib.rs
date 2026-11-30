//! Signet, version 0.
//!
//! This crate is the wire definition: a length-prefixed binary frame and the
//! message layout inside it. It depends on nothing beyond `std`. A peer
//! needs a TCP socket and this byte layout. The normative specification is
//! `docs/protocol.md`. `docs/protocol.html` teaches the same version.
//!
//! Cryptographic identities and local key storage live in `signet-common`.

mod codec;
pub mod frame;
mod messages;

pub use codec::decode_body;
pub use frame::{body_len, encode_frame, read_frame, write_frame, MAX_FRAME_BYTES};
pub use messages::{tag, Envelope, Message, Rotation, PROTOCOL_VERSION};
