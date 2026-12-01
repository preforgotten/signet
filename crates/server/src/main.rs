//! The Signet relay. Signet Chat is the reference application that speaks to it.
//!
//! The server is a dumb relay: it only ever sees ciphertext envelopes and
//! routing metadata. It holds messages in a per-recipient queue until the
//! recipient ACKs them, then deletes them. Old messages are dropped after a
//! TTL, so the server has no long-term memory.

mod state;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tracing::{info, warn};

use signet_protocol::{self, Message, PROTOCOL_VERSION};

use crate::state::ServerState;

/// The Signet relay.
#[derive(Parser, Debug)]
#[command(name = "signet-relay", about = "Relay for the Signet protocol")]
struct Args {
    /// Address to bind, e.g. 127.0.0.1:8080
    #[arg(long, default_value = "127.0.0.1:8080")]
    bind: SocketAddr,

    /// How long to keep undelivered messages before dropping them.
    #[arg(long, default_value = "604800")]
    ttl_secs: u64,

    /// Directory for server data (user directory and undelivered queue).
    /// Defaults to the configured server dir under ~/.signet-chat.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// PEM certificate for the relay. Requires `--tls-key`.
    /// When both are set, clients must connect with TLS.
    #[arg(long)]
    tls_cert: Option<PathBuf>,

    /// PEM private key for `--tls-cert`.
    #[arg(long)]
    tls_key: Option<PathBuf>,

    /// Invite required inside a registration signature.
    /// When omitted, anyone who can prove both private keys may register.
    #[arg(long)]
    invite: Option<String>,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let args = Args::parse();

    // Resolve the server data dir: explicit flag, else the configured one.
    let data_dir = match &args.data_dir {
        Some(d) => signet_common::paths::expand_tilde(d),
        None => signet_common::paths::TopConfig::load().server_dir(),
    };
    let mut state = ServerState::new(Duration::from_secs(args.ttl_secs), &data_dir)?;
    if let Some(invite) = args.invite.clone() {
        state.set_invite(invite);
    }
    let state = Arc::new(state);
    info!("server data dir: {}", data_dir.display());

    let listener = TcpListener::bind(args.bind)
        .await
        .with_context(|| format!("failed to bind {}", args.bind))?;
    let acceptor = match (&args.tls_cert, &args.tls_key) {
        (Some(cert), Some(key)) => {
            info!("tls enabled, certificate {}", cert.display());
            Some(tls_acceptor(cert, key)?)
        }
        (None, None) => {
            info!("plain tcp (pass --tls-cert and --tls-key to wrap the frames)");
            None
        }
        _ => anyhow::bail!("--tls-cert and --tls-key must be set together"),
    };
    info!("signet relay listening on {}", args.bind);

    // Background task to reap expired messages.
    let reap_state = state.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        loop {
            interval.tick().await;
            reap_state.reap_expired();
        }
    });

    loop {
        let (stream, addr) = listener.accept().await?;
        let _ = stream.set_nodelay(true);
        let state = state.clone();
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let result = if let Some(acceptor) = acceptor {
                match acceptor.accept(stream).await {
                    Ok(tls) => handle_connection(state, tls, addr).await,
                    Err(e) => Err(e).context("tls handshake"),
                }
            } else {
                handle_connection(state, stream, addr).await
            };
            if let Err(e) = result {
                warn!("connection {addr} ended: {e:#}");
            }
        });
    }
}

struct PendingReg {
    username: String,
    public_key: [u8; 32],
    signing_key: [u8; 32],
    nonce: [u8; 32],
}

enum Pending {
    Register(PendingReg),
    Prove {
        public_key: [u8; 32],
        nonce: [u8; 32],
    },
}

fn tls_acceptor(
    cert_path: &std::path::Path,
    key_path: &std::path::Path,
) -> Result<tokio_rustls::TlsAcceptor> {
    let certs = load_certs(cert_path)?;
    let key = load_key(key_path)?;
    let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("tls protocol versions")?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("tls certificate")?;
    Ok(tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(config)))
}

fn load_certs(path: &std::path::Path) -> Result<Vec<rustls::pki_types::CertificateDer<'static>>> {
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut reader = std::io::BufReader::new(file);
    rustls_pemfile::certs(&mut reader)
        .collect::<std::result::Result<Vec<_>, _>>()
        .with_context(|| format!("read certificates from {}", path.display()))
}

fn load_key(path: &std::path::Path) -> Result<rustls::pki_types::PrivateKeyDer<'static>> {
    let file = std::fs::File::open(path).with_context(|| format!("open {}", path.display()))?;
    let mut reader = std::io::BufReader::new(file);
    rustls_pemfile::private_key(&mut reader)
        .with_context(|| format!("read private key from {}", path.display()))?
        .with_context(|| format!("no private key in {}", path.display()))
}

/// Handle one connection. `stream` is a plain TCP socket or a TLS stream.
async fn handle_connection<S>(state: Arc<ServerState>, stream: S, addr: SocketAddr) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut reader, mut writer) = tokio::io::split(stream);

    // A channel to push outgoing messages to this connection.
    let (tx, mut rx) = mpsc::channel::<Message>(256);

    // The public key this connection is registered as, if any.
    let mut my_key: Option<[u8; 32]> = None;
    // Mailbox key proved on this connection, so it can attach without a new username.
    let mut proved: Option<[u8; 32]> = None;

    // Whether the version handshake has completed.
    let mut handshaken = false;

    // A register request waiting for its proof.
    let mut pending: Option<Pending> = None;

    // Task that drains the outgoing channel to the socket.
    let sink_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            if write_frame(&mut writer, &msg).await.is_err() {
                break;
            }
        }
    });

    loop {
        let parsed = match read_frame(&mut reader).await {
            Ok(Some(m)) => m,
            Ok(None) => break,
            Err(e) => {
                warn!("{addr}: {e}");
                break;
            }
        };

        // The version handshake must be the first message.
        if !handshaken {
            match parsed {
                Message::Hello { version } if version == PROTOCOL_VERSION => {
                    handshaken = true;
                    let _ = tx.send(Message::HelloOk).await;
                }
                Message::Hello { version } => {
                    let _ = tx
                        .send(Message::HelloError {
                            reason: format!(
                                "unsupported protocol version {version} (server is {PROTOCOL_VERSION})"
                            ),
                        })
                        .await;
                    break;
                }
                _ => {
                    warn!("{addr}: expected Hello handshake first");
                    break;
                }
            }
            continue;
        }

        match parsed {
            Message::Register {
                username: u,
                public_key,
                signing_key,
            } => {
                if !state.registration_allowed(&u, public_key, signing_key) {
                    let _ = tx
                        .send(Message::RegisterError {
                            reason: "username or key already registered".into(),
                        })
                        .await;
                    continue;
                }
                pending = Some(Pending::Register(PendingReg {
                    username: u,
                    public_key,
                    signing_key,
                    nonce: signet_common::enroll::fresh_nonce(),
                }));
                let Pending::Register(challenge) = pending.as_ref().unwrap() else {
                    continue;
                };
                let _ = tx
                    .send(Message::RegisterChallenge {
                        nonce: challenge.nonce,
                        challenge_key: state.challenge_public(),
                    })
                    .await;
            }
            Message::RegisterFinish {
                box_nonce,
                ciphertext,
                signature,
            } => {
                let Some(Pending::Register(challenge)) = pending.as_ref() else {
                    let _ = tx
                        .send(Message::RegisterError {
                            reason: "no registration in progress".into(),
                        })
                        .await;
                    continue;
                };
                match state.accept_proof(
                    &challenge.username,
                    challenge.public_key,
                    challenge.signing_key,
                    &challenge.nonce,
                    &box_nonce,
                    &ciphertext,
                    &signature,
                ) {
                    Ok(()) => {
                        my_key = Some(challenge.public_key);
                        state.connect(&challenge.public_key, tx.clone());
                        info!("{addr}: registered as {}", challenge.username);
                        pending = None;
                        let _ = tx.send(Message::RegisterOk).await;
                    }
                    Err(reason) => {
                        let _ = tx.send(Message::RegisterError { reason }).await;
                    }
                }
            }
            Message::Lookup { username: u } => {
                let found = state.lookup(&u);
                let _ = tx
                    .send(Message::LookupResult {
                        username: u,
                        public_key: found.as_ref().map(|r| r.public_key),
                        signing_key: found.as_ref().map(|r| r.signing_key),
                        devices: found.as_ref().map(|r| r.device_keys()).unwrap_or_default(),
                        epoch: found.as_ref().map(|r| r.epoch.max(1)).unwrap_or(0),
                        account_signature: found
                            .as_ref()
                            .map(|r| r.account_signature.clone())
                            .unwrap_or_default(),
                        rotation: found.and_then(|r| {
                            r.rotation.and_then(|rot| {
                                let signature: [u8; 64] = rot.signature.try_into().ok()?;
                                Some(signet_protocol::Rotation {
                                    previous_public_key: rot.previous_public_key,
                                    previous_signing_key: rot.previous_signing_key,
                                    signature,
                                })
                            })
                        }),
                    })
                    .await;
            }
            Message::Prove { public_key } => {
                pending = Some(Pending::Prove {
                    public_key,
                    nonce: signet_common::enroll::fresh_nonce(),
                });
                let Pending::Prove { nonce, .. } = pending.as_ref().unwrap() else {
                    continue;
                };
                let _ = tx
                    .send(Message::RegisterChallenge {
                        nonce: *nonce,
                        challenge_key: state.challenge_public(),
                    })
                    .await;
            }
            Message::ProveFinish {
                box_nonce,
                ciphertext,
            } => {
                let Some((public_key, nonce)) = (match pending.as_ref() {
                    Some(Pending::Prove { public_key, nonce }) => Some((*public_key, *nonce)),
                    _ => None,
                }) else {
                    continue;
                };
                let opened = state.open_challenge(&public_key, &box_nonce, &ciphertext);
                if opened == Some(nonce) {
                    state.note_proof(public_key);
                    proved = Some(public_key);
                    pending = None;
                    let _ = tx.send(Message::ProveOk).await;
                } else {
                    let _ = tx
                        .send(Message::PublishError {
                            reason: "device proof failed".into(),
                        })
                        .await;
                }
            }
            Message::Publish {
                epoch,
                signing_key,
                devices,
                signature,
            } => {
                let Some(current) = my_key else {
                    let _ = tx
                        .send(Message::PublishError {
                            reason: "not registered".into(),
                        })
                        .await;
                    continue;
                };
                match state.publish(current, epoch, signing_key, devices, signature) {
                    Ok(Some(attached)) => {
                        my_key = Some(attached);
                        state.connect(&attached, tx.clone());
                        let _ = tx.send(Message::PublishOk).await;
                    }
                    Ok(None) => {
                        if let Some(k) = my_key.take() {
                            state.disconnect(&k);
                        }
                        let _ = tx.send(Message::PublishOk).await;
                    }
                    Err(reason) => {
                        let _ = tx.send(Message::PublishError { reason }).await;
                    }
                }
            }
            Message::Attach { username } => {
                let Some(key) = proved else {
                    let _ = tx
                        .send(Message::AttachError {
                            reason: "prove the mailbox key first".into(),
                        })
                        .await;
                    continue;
                };
                let on_account = state
                    .lookup(&username)
                    .is_some_and(|record| record.device_keys().contains(&key));
                if on_account {
                    my_key = Some(key);
                    state.connect(&key, tx.clone());
                    let _ = tx.send(Message::AttachOk).await;
                } else {
                    let _ = tx
                        .send(Message::AttachError {
                            reason: "this mailbox key is not on the account".into(),
                        })
                        .await;
                }
            }
            Message::Rotate {
                public_key,
                signing_key,
                signature,
            } => {
                let Some(old) = my_key else {
                    warn!("{addr}: rotate from unregistered connection");
                    continue;
                };
                match state.rotate(old, public_key, signing_key, signature) {
                    Ok(()) => {
                        my_key = Some(public_key);
                        let _ = tx.send(Message::RotateOk).await;
                        info!("{addr}: rotated key");
                    }
                    Err(reason) => {
                        let _ = tx.send(Message::RotateError { reason }).await;
                    }
                }
            }
            Message::ResolveKey { key } => {
                let _ = tx
                    .send(Message::ResolveKeyResult {
                        username: state.resolve(&key),
                    })
                    .await;
            }
            Message::ListUsers => {
                let _ = tx
                    .send(Message::UserList {
                        usernames: state.list_users(),
                    })
                    .await;
            }
            Message::Send { to, envelope } => {
                // Only accept sends from a registered connection.
                let from = match &my_key {
                    Some(k) => *k,
                    None => {
                        warn!("{addr}: send from unregistered connection");
                        continue;
                    }
                };
                // Trust the envelope's `from` field to match the
                // registered key.
                let mut env = envelope;
                env.from = from;
                let id = env.id.clone();
                if state.enqueue(&to, env).await {
                    info!("send queued for key {:?}", &to[..4]);
                    let _ = tx.send(Message::SendOk { id }).await;
                } else {
                    warn!("recipient key not found");
                    let _ = tx
                        .send(Message::SendError {
                            id,
                            reason: "recipient not found".into(),
                        })
                        .await;
                }
            }
            Message::Ack { id } => {
                if let Some(k) = &my_key {
                    state.ack(k, &id);
                }
            }
            Message::Sync => {
                if let Some(k) = &my_key {
                    let pending = state.pending_messages(k);
                    for env in pending {
                        let _ = tx.send(Message::Deliver { envelope: env }).await;
                    }
                }
            }
            _ => {
                warn!("{addr}: unexpected message");
            }
        }
    }

    // Connection closed: remove from the online map.
    if let Some(k) = &my_key {
        state.disconnect(k);
    }
    sink_task.abort();
    Ok(())
}

/// Read one frame. The layout lives in `signet-protocol`; this only pulls bytes off the socket.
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    use crypto_box::{PublicKey, SecretKey};
    use ed25519_dalek::SigningKey;
    use signet_common::{crypto, enroll};
    use signet_protocol::{Envelope, Message, PROTOCOL_VERSION};
    use tokio::net::TcpStream;

    async fn register_peer(
        stream: &mut TcpStream,
        username: &str,
        mailbox: &SecretKey,
        signing: &SigningKey,
    ) {
        write_frame(
            stream,
            &Message::Hello {
                version: PROTOCOL_VERSION,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_frame(stream).await.unwrap(),
            Some(Message::HelloOk)
        ));
        let public_key = mailbox.public_key().to_bytes();
        let signing_key = signing.verifying_key().to_bytes();
        write_frame(
            stream,
            &Message::Register {
                username: username.to_string(),
                public_key,
                signing_key,
            },
        )
        .await
        .unwrap();
        let (nonce, challenge_key) = match read_frame(stream).await.unwrap() {
            Some(Message::RegisterChallenge {
                nonce,
                challenge_key,
            }) => (nonce, challenge_key),
            other => panic!("expected challenge, got {other:?}"),
        };
        let signature = enroll::sign(signing, username, &public_key, &signing_key, &nonce, "");
        let (box_nonce, ciphertext) =
            enroll::seal_challenge(mailbox, &challenge_key, &nonce).unwrap();
        write_frame(
            stream,
            &Message::RegisterFinish {
                box_nonce,
                ciphertext,
                signature,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_frame(stream).await.unwrap(),
            Some(Message::RegisterOk)
        ));
    }

    #[tokio::test]
    async fn undelivered_mail_survives_restart() {
        let dir = std::env::temp_dir().join(format!("echat-test-session-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = Arc::new(ServerState::new(Duration::from_secs(3600), &dir).unwrap());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
        let conns: Arc<StdMutex<Vec<tokio::task::JoinHandle<()>>>> =
            Arc::new(StdMutex::new(Vec::new()));
        let accept_state = state.clone();
        let accept_conns = conns.clone();
        let accept = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = stop_rx.changed() => {
                        if changed.is_err() || *stop_rx.borrow() {
                            break;
                        }
                    }
                    incoming = listener.accept() => {
                        let Ok((stream, peer)) = incoming else { break };
                        let state = accept_state.clone();
                        let handle = tokio::spawn(async move {
                            let _ = handle_connection(state, stream, peer).await;
                        });
                        accept_conns.lock().unwrap().push(handle);
                    }
                }
            }
        });

        let bob_mail = enroll::new_challenge_key();
        let bob_sign = SigningKey::from_bytes(&[2u8; 32]);
        let alice_mail = enroll::new_challenge_key();
        let alice_sign = SigningKey::from_bytes(&[3u8; 32]);

        let mut bob = TcpStream::connect(addr).await.unwrap();
        register_peer(&mut bob, "bob", &bob_mail, &bob_sign).await;
        let mut alice = TcpStream::connect(addr).await.unwrap();
        register_peer(&mut alice, "alice", &alice_mail, &alice_sign).await;

        let bob_public = bob_mail.public_key().to_bytes();
        let sealed = crypto::seal(b"hello", &PublicKey::from(bob_public), &alice_mail).unwrap();
        write_frame(
            &mut alice,
            &Message::Send {
                to: bob_public,
                envelope: Envelope {
                    id: "m-restart".into(),
                    from: alice_mail.public_key().to_bytes(),
                    to: bob_public,
                    created_at: 1,
                    nonce: sealed.nonce,
                    ciphertext: sealed.ciphertext,
                },
            },
        )
        .await
        .unwrap();
        loop {
            match read_frame(&mut alice).await.unwrap() {
                Some(Message::SendOk { id }) => {
                    assert_eq!(id, "m-restart");
                    break;
                }
                Some(_) => {}
                None => panic!("connection closed before send_ok"),
            }
        }

        let _ = stop_tx.send(true);
        accept.abort();
        for handle in conns.lock().unwrap().drain(..) {
            handle.abort();
        }
        drop(alice);
        drop(bob);
        drop(state);

        let state = ServerState::new(Duration::from_secs(3600), &dir).unwrap();
        let pending = state.pending_messages(&bob_public);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "m-restart");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn tls_hello_uses_the_pinned_certificate() {
        let dir = std::env::temp_dir().join(format!("echat-test-tls-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let certified = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, certified.cert.pem()).unwrap();
        std::fs::write(&key_path, certified.key_pair.serialize_pem()).unwrap();

        let _state = Arc::new(ServerState::new(Duration::from_secs(60), &dir).unwrap());
        let acceptor = tls_acceptor(&cert_path, &key_path).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = _state.clone();
        tokio::spawn(async move {
            let (stream, peer) = listener.accept().await.unwrap();
            let tls = acceptor.accept(stream).await.unwrap();
            let _ = handle_connection(state, tls, peer).await;
        });

        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_pemfile::certs(&mut std::io::BufReader::new(
            std::fs::File::open(&cert_path).unwrap(),
        )) {
            roots.add(cert.unwrap()).unwrap();
        }
        let provider = std::sync::Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(config));
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        write_frame(
            &mut tls,
            &Message::Hello {
                version: PROTOCOL_VERSION,
            },
        )
        .await
        .unwrap();
        assert!(matches!(
            read_frame(&mut tls).await.unwrap(),
            Some(Message::HelloOk)
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
