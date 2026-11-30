//! Relay messages.
//!
//! The server only ever sees [`Envelope`]s: ciphertext plus routing metadata.
//! It never sees plaintext.
//!
//! Delivery is at-least-once. The server's per-recipient queue is the single
//! source of truth. Every message is queued first, and is removed from the
//! queue only when the recipient ACKs it. If the recipient is online, a copy
//! is also pushed to their live connection, but the queued copy stays until
//! the ACK.
//!
//! The byte layout is specified in `docs/protocol.md` and implemented in
//! [`crate::codec`].

/// The current protocol version. Bump on any incompatible wire change.
pub const PROTOCOL_VERSION: u32 = 0;

/// First byte of a frame body. The numbers are part of the version 0 layout.
pub mod tag {
    pub const HELLO: u8 = 1;
    pub const HELLO_OK: u8 = 2;
    pub const HELLO_ERROR: u8 = 3;
    pub const REGISTER: u8 = 4;
    pub const REGISTER_OK: u8 = 5;
    pub const REGISTER_ERROR: u8 = 6;
    pub const LOOKUP: u8 = 7;
    pub const LOOKUP_RESULT: u8 = 8;
    pub const RESOLVE_KEY: u8 = 9;
    pub const RESOLVE_KEY_RESULT: u8 = 10;
    pub const LIST_USERS: u8 = 11;
    pub const USER_LIST: u8 = 12;
    pub const SEND: u8 = 13;
    pub const SEND_OK: u8 = 14;
    pub const SEND_ERROR: u8 = 15;
    pub const DELIVER: u8 = 16;
    pub const ACK: u8 = 17;
    pub const SYNC: u8 = 18;
    pub const ROTATE: u8 = 19;
    pub const ROTATE_OK: u8 = 20;
    pub const ROTATE_ERROR: u8 = 21;
    pub const REGISTER_CHALLENGE: u8 = 22;
    pub const REGISTER_FINISH: u8 = 23;
}

/// A message sent between client and server.
///
/// On the wire each value is one length-prefixed binary frame. See [`crate::frame`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// Client → Server: version handshake (must be the first message).
    Hello { version: u32 },
    /// Server → Client: handshake accepted.
    HelloOk,
    /// Server → Client: handshake rejected (e.g. version mismatch).
    HelloError { reason: String },

    /// Client → Server: register a username + public key.
    Register {
        username: String,
        public_key: [u8; 32],
        /// Ed25519 public key. Signs a later rotation.
        signing_key: [u8; 32],
    },
    /// Server → Client: a fresh nonce and the relay's challenge key.
    ///
    /// The client must answer with [`Message::RegisterFinish`]. The challenge
    /// key is only for this proof. It is not a mailbox key.
    RegisterChallenge {
        nonce: [u8; 32],
        challenge_key: [u8; 32],
    },
    /// Client → Server: proof that both private keys are held.
    RegisterFinish {
        /// Nonce of the seal around the challenge.
        box_nonce: [u8; 24],
        /// Challenge nonce sealed to `challenge_key` by the mailbox key.
        ciphertext: Vec<u8>,
        /// Ed25519 signature by the signing key over the registration statement.
        signature: [u8; 64],
    },
    /// Server → Client: registration result.
    RegisterOk,
    /// Server → Client: registration failed (e.g. username taken).
    RegisterError { reason: String },

    /// Client → Server: request a user's public key.
    Lookup { username: String },
    /// Server → Client: the requested public key (or not found).
    LookupResult {
        username: String,
        public_key: Option<[u8; 32]>,
        /// Ed25519 public key, present whenever `public_key` is.
        signing_key: Option<[u8; 32]>,
        /// The latest signed rotation, if this account has rotated.
        rotation: Option<Rotation>,
    },

    /// Client → Server: resolve a public key to its username (for display).
    ResolveKey { key: [u8; 32] },
    /// Server → Client: the username for a key, if registered.
    ResolveKeyResult { username: Option<String> },

    /// Client → Server: request the list of registered usernames.
    ListUsers,
    /// Server → Client: the list of registered usernames.
    UserList { usernames: Vec<String> },

    /// Client → Server: deliver an envelope to a recipient.
    Send {
        /// The recipient's public key (routing only; server never decrypts).
        to: [u8; 32],
        /// The encrypted payload.
        envelope: Envelope,
    },
    /// Server → Client: the envelope was accepted and queued.
    SendOk { id: String },
    /// Server → Client: the envelope was rejected (e.g. recipient unknown).
    SendError { id: String, reason: String },
    /// Server → Client: an envelope queued for us.
    Deliver { envelope: Envelope },
    /// Client → Server: acknowledge receipt of a message (by id).
    Ack { id: String },

    /// Client → Server: fetch all queued messages (used after reconnect).
    Sync,

    /// Client → Server: replace this connection's mailbox and signing keys.
    ///
    /// The signature is Ed25519 over the statement in `signet_common::rotate`,
    /// made by the signing key currently registered for this connection.
    Rotate {
        public_key: [u8; 32],
        signing_key: [u8; 32],
        signature: [u8; 64],
    },
    /// Server → Client: the directory and queue now use the new key.
    RotateOk,
    /// Server → Client: the rotation was rejected.
    RotateError { reason: String },
}

/// A signed key replacement stored by the relay and returned with lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rotation {
    pub previous_public_key: [u8; 32],
    pub previous_signing_key: [u8; 32],
    pub signature: [u8; 64],
}

/// A single encrypted message as seen by the server.
///
/// `from` and `to` are the sender's and recipient's public keys, their real
/// identities. Usernames are not used for routing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// Unique message id (client-generated) for dedup and ACK.
    pub id: String,
    /// Sender's public key (identity).
    pub from: [u8; 32],
    /// Recipient's public key (identity).
    pub to: [u8; 32],
    /// When the sender created it (Unix milliseconds).
    pub created_at: u64,
    /// Random per-message nonce.
    pub nonce: [u8; 24],
    /// The sealed ciphertext. Opaque to the server.
    pub ciphertext: Vec<u8>,
}
