//! Networking: connect to the relay, send/receive encrypted envelopes.
//!
//! The client encrypts each message with the recipient's public key using
//! the sealed-box construction, wraps it in an `Envelope`, and hands it to
//! the server over a length-prefixed TCP frame. Incoming envelopes are
//! decrypted with our private key and stored locally.
//!
//! The **public key is the identity**: envelopes are routed by key, and
//! messages are stored by key. Usernames are resolved to keys on the way out
//! (when sending) and back to usernames only for display (when receiving).
//!
//! A chat session holds a single persistent connection. A background reader
//! task owns the socket and handles both incoming deliveries and outgoing
//! sends (driven by messages on a channel from the main loop).

use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result};
use crypto_box::{PublicKey, SecretKey};
use ed25519_dalek::SigningKey;
use rand::rngs::OsRng;
use rand::RngCore;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::warn;

use signet_common::crypto;
use signet_common::enroll;
use signet_common::keys::Identity;
use signet_protocol::{self, Envelope, Message, PROTOCOL_VERSION};

use crate::db::{key_hex, Store};

/// Commands the main loop sends to the reader task.
pub enum ClientMsg {
    /// Send a message. One envelope is sealed to each confirmed device key.
    Send {
        recipient: String,
        recipient_keys: Vec<[u8; 32]>,
        body: String,
    },
}

/// Prefix of a sealed account-key grant. The next 32 bytes are the signing seed.
pub const GRANT_PREFIX: &[u8] = b"signet.grant.v0\0";

/// A directory entry returned by lookup.
pub struct FoundUser {
    pub signing_key: [u8; 32],
    pub devices: Vec<[u8; 32]>,
    pub epoch: u64,
    pub account_signature: Vec<u8>,
}

/// Accept `host:port`. A leading `ws://` or `wss://` is stripped so an old
/// default still reaches the relay.
/// Where the relay is, and the certificate that authenticates it.
///
/// `tls_cert` is the relay's PEM certificate, or the CA that signed it.
/// It is the only trust anchor. When it is absent the socket is plain TCP.
#[derive(Clone)]
pub struct Relay {
    pub addr: String,
    pub tls_cert: Option<PathBuf>,
    /// Invite the relay requires. Empty when the relay has none.
    pub invite: String,
}

/// A connected socket, plain or TLS. The frames on it are the same either way.
enum Conn {
    Plain(TcpStream),
    Tls(tokio_rustls::client::TlsStream<TcpStream>),
}

impl AsyncRead for Conn {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Conn::Tls(stream) => Pin::new(stream).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Conn {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            Conn::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Conn::Tls(stream) => Pin::new(stream).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Conn::Tls(stream) => Pin::new(stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            Conn::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Conn::Tls(stream) => Pin::new(stream).poll_shutdown(cx),
        }
    }
}

fn relay_addr(server: &str) -> &str {
    let server = server.trim();
    server
        .strip_prefix("ws://")
        .or_else(|| server.strip_prefix("wss://"))
        .unwrap_or(server)
}

async fn connect_io(relay: &Relay) -> Result<Conn> {
    let addr = relay_addr(&relay.addr);
    let stream = TcpStream::connect(addr)
        .await
        .with_context(|| format!("failed to connect to {addr}"))?;
    let _ = stream.set_nodelay(true);
    if let Some(cert) = &relay.tls_cert {
        let tls = tls_connect(stream, addr, cert).await?;
        Ok(Conn::Tls(tls))
    } else {
        Ok(Conn::Plain(stream))
    }
}

async fn tls_connect(
    stream: TcpStream,
    addr: &str,
    cert_path: &Path,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let certs = load_certs(cert_path)?;
    let mut roots = rustls::RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .with_context(|| format!("trust anchor in {}", cert_path.display()))?;
    }
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("tls protocol versions")?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = server_name(addr)?;
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
    connector
        .connect(name, stream)
        .await
        .context("tls handshake")
}

fn server_name(addr: &str) -> Result<rustls::pki_types::ServerName<'static>> {
    let host = addr
        .rsplit_once(':')
        .map(|(host, _)| host)
        .unwrap_or(addr)
        .trim_matches(['[', ']']);
    rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|e| anyhow::anyhow!("relay host '{host}' is not a DNS name or IP address: {e}"))
}

fn load_certs(path: &Path) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut reader = std::io::BufReader::new(file);
    rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("read certificates from {}", path.display()))
}

/// Version handshake. Must be the first exchange on a new connection.
async fn handshake<S>(stream: &mut S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_frame(
        stream,
        &Message::Hello {
            version: PROTOCOL_VERSION,
        },
    )
    .await
    .context("send hello")?;
    match read_frame(stream).await.context("read hello")? {
        Some(Message::HelloOk) => Ok(()),
        Some(Message::HelloError { reason }) => anyhow::bail!("handshake rejected: {reason}"),
        Some(_) => anyhow::bail!("unexpected handshake response"),
        None => anyhow::bail!("connection closed during handshake"),
    }
}

/// Open a bound session. The caller sends `sync` when this socket should be the inbox.
async fn connect(relay: &Relay, id: &Identity) -> Result<Conn> {
    let mut stream = connect_io(relay).await?;
    handshake(&mut stream).await?;

    open_session(&mut stream, relay, id).await?;
    Ok(stream)
}

/// Bind this mailbox key. Register creates the account. Attach joins one that already lists the key.
async fn open_session<S>(stream: &mut S, relay: &Relay, id: &Identity) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mailbox = id.public_key.to_bytes();
    write_frame(
        stream,
        &Message::Register {
            username: id.username.clone(),
            public_key: mailbox,
            signing_key: id.signing_public,
        },
    )
    .await
    .context("send register")?;
    while let Some(msg) = read_frame(stream).await? {
        match msg {
            Message::RegisterChallenge {
                nonce,
                challenge_key,
            } => {
                let signature = enroll::sign(
                    &id.signing_key,
                    &id.username,
                    &mailbox,
                    &id.signing_public,
                    &nonce,
                    &relay.invite,
                );
                let (box_nonce, ciphertext) =
                    enroll::seal_challenge(&id.secret_key, &challenge_key, &nonce)
                        .context("seal registration challenge")?;
                write_frame(
                    stream,
                    &Message::RegisterFinish {
                        box_nonce,
                        ciphertext,
                        signature,
                    },
                )
                .await
                .context("send registration proof")?;
            }
            Message::RegisterOk => return Ok(()),
            Message::RegisterError { reason } if reason == "username or key already registered" => {
                return attach_device(stream, id).await;
            }
            Message::RegisterError { reason } => anyhow::bail!("registration failed: {reason}"),
            _ => {}
        }
    }
    anyhow::bail!("connection closed before registration completed")
}

/// Prove this mailbox key and attach the connection to an account that already lists it.
async fn attach_device<S>(stream: &mut S, id: &Identity) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let public_key = id.public_key.to_bytes();
    write_frame(stream, &Message::Prove { public_key })
        .await
        .context("send device proof")?;
    while let Some(msg) = read_frame(stream).await? {
        match msg {
            Message::RegisterChallenge {
                nonce,
                challenge_key,
            } => {
                let (box_nonce, ciphertext) =
                    enroll::seal_challenge(&id.secret_key, &challenge_key, &nonce)
                        .context("seal device proof")?;
                write_frame(
                    stream,
                    &Message::ProveFinish {
                        box_nonce,
                        ciphertext,
                    },
                )
                .await
                .context("send device proof finish")?;
            }
            Message::ProveOk => {
                write_frame(
                    stream,
                    &Message::Attach {
                        username: id.username.clone(),
                    },
                )
                .await
                .context("send attach")?;
            }
            Message::AttachOk => return Ok(()),
            Message::AttachError { reason } => anyhow::bail!("attach failed: {reason}"),
            Message::PublishError { reason } => anyhow::bail!("device proof failed: {reason}"),
            _ => {}
        }
    }
    anyhow::bail!("connection closed before this device attached")
}

/// Register with the relay (one-shot, used by the `register` command).
pub async fn register(relay: &Relay, id: &Identity) -> Result<()> {
    connect(relay, id).await?;
    Ok(())
}

/// Look up a user's current keys on the relay.
pub async fn lookup(relay: &Relay, username: &str) -> Result<Option<FoundUser>> {
    let mut stream = connect_io(relay).await?;
    handshake(&mut stream).await?;
    write_frame(
        &mut stream,
        &Message::Lookup {
            username: username.to_string(),
        },
    )
    .await
    .context("send lookup")?;
    while let Some(msg) = read_frame(&mut stream).await? {
        if let Message::LookupResult {
            signing_key,
            devices,
            epoch,
            account_signature,
            ..
        } = msg
        {
            return Ok(match signing_key {
                Some(signing_key) if signing_key != [0u8; 32] && !devices.is_empty() => {
                    Some(FoundUser {
                        signing_key,
                        devices,
                        epoch,
                        account_signature,
                    })
                }
                _ => None,
            });
        }
    }
    Ok(None)
}

/// Prove this device's mailbox key so a holder of the account signing secret can add it.
pub async fn prove_device(relay: &Relay, id: &Identity) -> Result<()> {
    prove_mailbox(relay, &id.secret_key).await
}

/// Prove `secret` without attaching the connection as an inbox.
pub async fn prove_mailbox(relay: &Relay, secret: &SecretKey) -> Result<()> {
    let mut stream = connect_io(relay).await?;
    handshake(&mut stream).await?;
    let public_key = secret.public_key().to_bytes();
    write_frame(&mut stream, &Message::Prove { public_key })
        .await
        .context("send device proof")?;
    while let Some(msg) = read_frame(&mut stream).await? {
        match msg {
            Message::RegisterChallenge {
                nonce,
                challenge_key,
            } => {
                let (box_nonce, ciphertext) =
                    enroll::seal_challenge(secret, &challenge_key, &nonce)
                        .context("seal device proof")?;
                write_frame(
                    &mut stream,
                    &Message::ProveFinish {
                        box_nonce,
                        ciphertext,
                    },
                )
                .await
                .context("send device proof finish")?;
            }
            Message::ProveOk => return Ok(()),
            Message::PublishError { reason } => anyhow::bail!("device proof failed: {reason}"),
            _ => {}
        }
    }
    anyhow::bail!("connection closed before device proof completed")
}

/// Publish the next account document. `signing_key` is the account key that signs it.
pub async fn publish_account(
    relay: &Relay,
    id: &Identity,
    epoch: u64,
    signing_key: [u8; 32],
    devices: Vec<[u8; 32]>,
) -> Result<()> {
    use signet_common::account::{self, AccountDoc};
    let doc = AccountDoc {
        epoch,
        signing_key,
        devices: devices.clone(),
    };
    let signature = account::sign(&id.signing_key, &doc);
    let mut stream = connect(relay, id).await?;
    write_frame(
        &mut stream,
        &Message::Publish {
            epoch,
            signing_key,
            devices,
            signature,
        },
    )
    .await
    .context("send account document")?;
    while let Some(msg) = read_frame(&mut stream).await? {
        match msg {
            Message::PublishOk => return Ok(()),
            Message::PublishError { reason } => anyhow::bail!("device list rejected: {reason}"),
            _ => {}
        }
    }
    anyhow::bail!("connection closed before the device list was accepted")
}

/// Seal the account signing secret to one device mailbox key.
pub async fn send_grant(relay: &Relay, id: &Identity, device_key: [u8; 32]) -> Result<()> {
    let mut body = GRANT_PREFIX.to_vec();
    body.extend_from_slice(&id.signing_key.to_bytes());
    let mut stream = connect(relay, id).await?;
    let recipient_pk = crypto_box::PublicKey::from(device_key);
    let sealed = crypto::seal(&body, &recipient_pk, &id.secret_key)?;
    let envelope = Envelope {
        id: uuid::Uuid::new_v4().to_string(),
        from: id.public_key.to_bytes(),
        to: device_key,
        created_at: chrono::Utc::now().timestamp_millis() as u64,
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext,
    };
    write_frame(
        &mut stream,
        &Message::Send {
            to: device_key,
            envelope,
        },
    )
    .await
    .context("send account grant")?;
    while let Some(msg) = read_frame(&mut stream).await? {
        match msg {
            Message::SendOk { .. } => return Ok(()),
            Message::SendError { reason, .. } => anyhow::bail!("grant failed: {reason}"),
            _ => {}
        }
    }
    anyhow::bail!("connection closed before the grant was accepted")
}

/// Publish the next account document: one new mailbox key and a new signing key.
///
/// The new secret is written beside `identity.json` before the relay sees it.
/// `publish_ok` renames that file into place. A rejection deletes it. A crash
/// in between is settled by [`reconcile_pending`], which keeps whichever secret
/// the relay is publishing.
pub async fn rotate_account(relay: &Relay, id: &mut Identity, passphrase: &str) -> Result<()> {
    let new_secret = SecretKey::generate(&mut OsRng);
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let new_signing = SigningKey::from_bytes(&seed);
    let new_signing_public = new_signing.verifying_key().to_bytes();
    id.write_pending_rotation(&new_secret, &new_signing)
        .context("write pending rotation")?;
    if let Err(e) = publish_rotation(relay, id, &new_secret, new_signing_public).await {
        let _ = id.discard_pending();
        return Err(e);
    }
    id.promote_pending(passphrase)
        .context("save rotated identity")?;
    Ok(())
}

async fn publish_rotation(
    relay: &Relay,
    id: &Identity,
    new_secret: &SecretKey,
    new_signing_public: [u8; 32],
) -> Result<()> {
    prove_mailbox(relay, new_secret).await?;
    let found = lookup(relay, &id.username)
        .await?
        .context("this account is not registered")?;
    publish_account(
        relay,
        id,
        found.epoch.max(1) + 1,
        new_signing_public,
        vec![new_secret.public_key().to_bytes()],
    )
    .await
}

/// If a pending rotation matches the published account, keep it. If the relay
/// still has the previous keys, delete it. A lookup failure leaves the file.
pub async fn reconcile_pending(relay: &Relay, id: &mut Identity, passphrase: &str) -> Result<()> {
    if !id.pending_path().exists() {
        return Ok(());
    }
    let pending = signet_common::keys::load(&id.pending_path(), passphrase)
        .context("read pending rotation")?;
    let found = lookup(relay, &id.username).await?;
    let published = found.is_some_and(|found| {
        found.signing_key == pending.signing_public
            && found.devices.contains(&pending.public_key.to_bytes())
    });
    if published {
        id.promote_pending(passphrase)
            .context("keep the published rotation")?;
    } else {
        id.discard_pending().context("discard unpublished rotation")?;
    }
    Ok(())
}

/// Resolve a public key to its username on the relay (for display).
pub async fn resolve_key(relay: &Relay, key: &[u8; 32]) -> Result<Option<String>> {
    let mut stream = connect_io(relay).await?;
    handshake(&mut stream).await?;
    write_frame(&mut stream, &Message::ResolveKey { key: *key })
        .await
        .context("send resolve key")?;
    while let Some(msg) = read_frame(&mut stream).await? {
        if let Message::ResolveKeyResult { username } = msg {
            return Ok(username);
        }
    }
    Ok(None)
}

/// Fetch the list of registered usernames from the relay.
pub async fn list_users(relay: &Relay) -> Result<Vec<String>> {
    let mut stream = connect_io(relay).await?;
    handshake(&mut stream).await?;
    write_frame(&mut stream, &Message::ListUsers)
        .await
        .context("send list users")?;
    while let Some(msg) = read_frame(&mut stream).await? {
        if let Message::UserList { usernames } = msg {
            return Ok(usernames);
        }
    }
    Ok(Vec::new())
}

/// Run the network loop: receive envelopes and handle outgoing sends.
///
/// This runs as a background task for the duration of a chat session. It
/// owns the socket; the main loop drives sends through `rx`. If the
/// connection drops, it reconnects with backoff and re-syncs (safe because
/// delivery is at-least-once with client-side dedup).
pub async fn run_reader(
    mut id: Identity,
    store: Arc<Store>,
    relay: Relay,
    mut rx: mpsc::Receiver<ClientMsg>,
) {
    // In-flight sends awaiting a SendOk/SendError, keyed by message id.
    let mut pending: std::collections::HashMap<String, PendingSend> =
        std::collections::HashMap::new();

    let mut backoff = Duration::from_millis(500);
    loop {
        let conn = match connect(&relay, &id).await {
            Ok(c) => c,
            Err(e) => {
                warn!(
                    "connect failed: {e:#}; retrying in {}ms",
                    backoff.as_millis()
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
                continue;
            }
        };
        backoff = Duration::from_millis(500);

        // Run the session until the connection drops.
        if session(conn, &mut id, &store, &relay, &mut rx, &mut pending).await {
            break; // rx closed (main loop exited)
        }
        warn!("connection lost; reconnecting");
    }
}

/// A send awaiting its acknowledgment from the server.
struct PendingSend {
    /// Recipient's public key (hex) — used for local storage.
    recipient_key: String,
    /// Recipient's username — used for display.
    recipient_name: String,
    body: String,
    /// Only the first device copy is written into the local history.
    keep_local: bool,
}

/// Run one connected session. Returns true if the main loop closed `rx`
/// (we should stop), false if the connection dropped (we should reconnect).
async fn session(
    conn: Conn,
    id: &mut Identity,
    store: &Arc<Store>,
    relay: &Relay,
    rx: &mut mpsc::Receiver<ClientMsg>,
    pending: &mut std::collections::HashMap<String, PendingSend>,
) -> bool {
    let (mut reader, mut writer) = tokio::io::split(conn);
    let (incoming_tx, mut incoming_rx) = mpsc::channel::<Message>(64);

    // Reads stay on their own task. `read_exact` is not cancel-safe, so the
    // session loop must not select on a half-finished frame.
    let reader_task = tokio::spawn(async move {
        loop {
            match read_frame(&mut reader).await {
                Ok(Some(msg)) => {
                    if incoming_tx.send(msg).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    warn!("read failed: {e}");
                    break;
                }
            }
        }
    });

    // Request any queued messages on connect.
    if let Err(e) = write_frame(&mut writer, &Message::Sync).await {
        warn!("failed to send sync: {e}");
        reader_task.abort();
        return false;
    }

    let stop = loop {
        tokio::select! {
            msg = incoming_rx.recv() => {
                match msg {
                    Some(parsed) => {
                        match parsed {
                            Message::Deliver { envelope } => {
                                // Ack only after the body is stored. A failed
                                // open leaves the envelope on the relay.
                                if handle_deliver(id, store, relay, &envelope).await {
                                    let _ = write_frame(&mut writer, &Message::Ack { id: envelope.id }).await;
                                }
                            }
                            Message::SendOk { id: msg_id } => {
                                if let Some(p) = pending.remove(&msg_id) {
                                    if p.keep_local {
                                        let _ = store.save_outgoing(
                                            &key_hex(&id.public_key.to_bytes()),
                                            &p.recipient_key,
                                            &p.body,
                                        );
                                        println!("sent to {}", p.recipient_name);
                                        print_prompt();
                                    }
                                }
                            }
                            Message::SendError { id: msg_id, reason } => {
                                if let Some(p) = pending.remove(&msg_id) {
                                    println!("failed to send to {}: {reason}", p.recipient_name);
                                    print_prompt();
                                }
                            }
                            _ => {}
                        }
                    }
                    None => break false,
                }
            }
            cmd = rx.recv() => {
                match cmd {
                    Some(ClientMsg::Send { recipient, recipient_keys, body }) => {
                        for (i, recipient_key) in recipient_keys.iter().enumerate() {
                            if let Err(e) = send_over(
                                &mut writer,
                                id,
                                store,
                                &recipient,
                                *recipient_key,
                                &body,
                                i == 0,
                                pending,
                            )
                            .await
                            {
                                warn!("failed to send to {recipient}: {e:#}");
                            }
                        }
                    }
                    None => break true,
                }
            }
        }
    };
    reader_task.abort();
    stop
}

/// Encrypt and send a message over an existing connection.
///
/// Resolves the recipient username to a key, seals the message, and records
/// the send as pending so the SendOk/SendError reply can be correlated.
async fn send_over<W>(
    writer: &mut W,
    id: &Identity,
    store: &Store,
    recipient: &str,
    pk_bytes: [u8; 32],
    body: &str,
    keep_local: bool,
    pending: &mut std::collections::HashMap<String, PendingSend>,
) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let recipient_pk = PublicKey::from(pk_bytes);

    // Cache the recipient's key -> username mapping for display.
    let _ = store.set_contact(&key_hex(&pk_bytes), recipient);

    // Seal the message with our secret key (authenticates us as the sender).
    let sealed = crypto::seal(body.as_bytes(), &recipient_pk, &id.secret_key)?;

    let envelope = Envelope {
        id: uuid::Uuid::new_v4().to_string(),
        from: id.public_key.to_bytes(),
        to: pk_bytes,
        created_at: chrono::Utc::now().timestamp_millis() as u64,
        nonce: sealed.nonce,
        ciphertext: sealed.ciphertext,
    };

    // Record as pending before sending.
    pending.insert(
        envelope.id.clone(),
        PendingSend {
            recipient_key: key_hex(&pk_bytes),
            recipient_name: recipient.to_string(),
            body: body.to_string(),
            keep_local,
        },
    );

    write_frame(
        writer,
        &Message::Send {
            to: pk_bytes,
            envelope,
        },
    )
    .await
    .context("send message")?;
    Ok(())
}

/// Print the input prompt (used after async output so the prompt is visible).
fn print_prompt() {
    print!("> ");
    use std::io::Write;
    let _ = std::io::stdout().flush();
}

/// Decrypt and store a delivered envelope, printing it to the console.
///
/// Returns true only when the body is in the local store. The caller acks
/// only in that case.
async fn handle_deliver(
    id: &mut Identity,
    store: &Store,
    relay: &Relay,
    envelope: &Envelope,
) -> bool {
    let sealed = signet_common::crypto::SealedMessage {
        sender_pk: envelope.from,
        nonce: envelope.nonce,
        ciphertext: envelope.ciphertext.clone(),
    };
    let opened = crypto::open(&sealed, &id.secret_key).or_else(|_| {
        id.previous_secret
            .as_ref()
            .ok_or(crypto_box::aead::Error)
            .and_then(|prev| crypto::open(&sealed, prev))
    });
    match opened {
        Ok(plaintext) => {
            let from_hex = key_hex(&envelope.from);
            let to_hex = key_hex(&envelope.to);
            if plaintext.len() == GRANT_PREFIX.len() + 32 && plaintext.starts_with(GRANT_PREFIX) {
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&plaintext[GRANT_PREFIX.len()..]);
                let offered = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
                match lookup(relay, &id.username).await {
                    Ok(Some(found)) if found.signing_key == offered => {
                        if let Err(e) = id.adopt_account_key(seed) {
                            warn!("failed to store the account signing key: {e}");
                            return false;
                        }
                        println!(
                            "\nThis phone can now change the account. It holds the only new copy of the signing secret unless another device still has one."
                        );
                        println!("Signing fingerprint: {}", id.signing_fingerprint());
                        print_prompt();
                        return true;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        warn!("could not check a grant against the account: {e:#}");
                        return false;
                    }
                }
            }
            let body = String::from_utf8_lossy(&plaintext).into_owned();
            if let Err(e) =
                store.save_incoming(&envelope.id, &from_hex, &to_hex, &body, envelope.created_at)
            {
                warn!("failed to store message {}: {e:#}", envelope.id);
                return false;
            }

            // Resolve the sender's username for display (and cache it).
            let sender_name = resolve_key(relay, &envelope.from)
                .await
                .ok()
                .flatten()
                .unwrap_or_else(|| short_key(&from_hex));
            let _ = store.set_contact(&from_hex, &sender_name);

            println!("\n[{}] {}: {}", sender_name, sender_name, body);
            print_prompt();
            true
        }
        Err(e) => {
            warn!(
                "failed to decrypt message from key {:?}: {e}",
                &envelope.from[..4]
            );
            false
        }
    }
}

/// A short, readable form of a hex key for display when no username is known.
fn short_key(hex: &str) -> String {
    format!("{}…{}", &hex[..8], &hex[hex.len() - 8..])
}

/// Read one frame. The bytes are defined by `signet-protocol`; tokio only fills the buffer.
async fn read_frame<R>(r: &mut R) -> std::io::Result<Option<Message>>
where
    R: AsyncRead + Unpin,
{
    let mut header = [0u8; 4];
    let mut filled = 0;
    while filled < 4 {
        match r.read(&mut header[filled..]).await {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated frame header",
                ))
            }
            Ok(n) => filled += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    let len = signet_protocol::body_len(header)?;
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(Some(signet_protocol::decode_body(&body)?))
}

/// Write one frame.
async fn write_frame<W>(w: &mut W, msg: &Message) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let bytes = signet_protocol::encode_frame(msg)?;
    w.write_all(&bytes).await?;
    w.flush().await?;
    Ok(())
}
