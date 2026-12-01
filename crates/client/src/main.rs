//! Signet Chat, the reference application for the Signet protocol.
//!
//! Responsibilities:
//! - Manage local users (identity keypairs) via a config registry.
//! - Persist all conversations locally in an encrypted SQLite store.
//! - Connect to the relay, send/receive encrypted envelopes, and ACK them.
//! - Provide a small interactive CLI.

mod config;
mod db;
mod net;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio::sync::mpsc;
use tracing_subscriber::EnvFilter;

use signet_common::keys;
use signet_common::paths::expand_tilde;

use crate::config::{default_user_rel, Config};
use crate::db::{key_hex, parse_key, Store};

/// Signet Chat, the reference application for the Signet protocol.
#[derive(Parser, Debug)]
#[command(
    name = "signet-chat",
    about = "Signet Chat, a client for the Signet protocol"
)]
struct Args {
    /// The user to act as (resolves to their configured data directory).
    #[arg(long)]
    user: Option<String>,

    /// Override the data directory for the selected user (advanced).
    /// Defaults to the user's configured path.
    #[arg(long)]
    data_dir: Option<PathBuf>,

    /// Relay server address, as host:port.
    #[arg(long, default_value = "127.0.0.1:8080")]
    server: String,

    /// PEM certificate of the relay, or of the CA that signed it.
    /// When set, the connection is TLS and this file is the only trust anchor.
    #[arg(long)]
    tls_cert: Option<PathBuf>,

    /// Invite string the relay was started with. Empty when the relay has none.
    #[arg(long, default_value = "")]
    invite: String,

    #[command(subcommand)]
    command: Command,
}

/// Resolve the data directory for the current invocation.
///
/// Precedence: explicit `--data-dir` > `--user` > the active user > a bare
/// default. The directory is created if needed.
fn resolve_data_dir(args: &Args) -> Result<PathBuf> {
    if let Some(d) = &args.data_dir {
        let dir = expand_tilde(d);
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create data dir {}", dir.display()))?;
        return Ok(dir);
    }
    if let Some(u) = &args.user {
        return resolve_user_dir(u);
    }
    // No explicit user: fall back to the active user.
    let cfg = Config::load()?;
    if let Some(u) = cfg.active_user() {
        return resolve_user_dir(u);
    }
    // No user at all: fall back to a bare default under the client dir.
    let dir = Config::client_dir().join(default_user_rel("default"));
    std::fs::create_dir_all(&dir)?;
    Ok(dir)
}

/// Resolve a registered user's data directory, creating it if needed.
fn resolve_user_dir(username: &str) -> Result<PathBuf> {
    let cfg = Config::load()?;
    if let Some(dir) = cfg.user_dir(username) {
        std::fs::create_dir_all(&dir)
            .with_context(|| format!("failed to create data dir {}", dir.display()))?;
        return Ok(dir);
    }
    anyhow::bail!(
        "user '{username}' is not registered. Create it with: signet-chat user create {username}"
    )
}

/// Path to the identity key file for the resolved data dir.
fn relay_of(args: &Args) -> net::Relay {
    net::Relay {
        addr: args.server.clone(),
        tls_cert: args.tls_cert.clone().map(|p| expand_tilde(&p)),
        invite: args.invite.clone(),
    }
}

fn identity_path(dir: &Path) -> PathBuf {
    dir.join("identity.json")
}

/// Path to the local message store for the resolved data dir.
///
/// `echat.db` is the name used before the application was called Signet Chat.
fn db_path(dir: &Path) -> PathBuf {
    let current = dir.join("signet.db");
    let previous = dir.join("echat.db");
    if current.exists() || !previous.exists() {
        current
    } else {
        previous
    }
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Manage local users (create, move, clean, list).
    User {
        #[command(subcommand)]
        action: UserAction,
    },
    /// Print your public key fingerprint (for out-of-band verification).
    Fingerprint,
    /// Register your identity with the relay server.
    Register,
    /// Replace your mailbox key and signing key. Contacts must confirm the new fingerprint.
    Rotate,
    /// Look up another user's public key on the server.
    Lookup { username: String },
    /// Start the interactive chat session.
    Chat,
    /// Show the signed device list for a username.
    Devices { username: String },
    /// Prove this phone's mailbox key so a device that holds the account signing secret can add it.
    DeviceProve,
    /// Add a proved mailbox key. This device's signing key must match the account.
    DeviceAdd { key: String },
    /// Seal the account signing secret to a device that should also be able to change the account.
    DeviceGrant { key: String },
    /// Remove a mailbox key from this account.
    DeviceRemove { key: String },
}

#[derive(Subcommand, Debug)]
enum UserAction {
    /// Create a new user (generates an identity keypair).
    Create {
        /// The username.
        username: String,
    },
    /// Show, or move, a user's data directory.
    Path {
        /// The username.
        username: String,
        /// Optional new location to move the user's data to.
        new_path: Option<PathBuf>,
    },
    /// Delete a user's local data (identity + message history).
    Clean {
        /// The username.
        username: String,
    },
    /// List all registered users and their data directories.
    List,
    /// Set the active user (so `--user` can be omitted).
    Use {
        /// The username.
        username: String,
    },
    /// Show the currently active user.
    Active,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let args = Args::parse();

    match args.command {
        Command::User { action } => match action {
            UserAction::Create { username } => user_create(&username)?,
            UserAction::Path { username, new_path } => user_path(&username, new_path)?,
            UserAction::Clean { username } => user_clean(&username)?,
            UserAction::List => user_list()?,
            UserAction::Use { username } => user_use(&username)?,
            UserAction::Active => user_active()?,
        },
        Command::Fingerprint => fingerprint(&args)?,
        Command::Register => register(&args).await?,
        Command::Rotate => rotate_keys(&args).await?,
        Command::Lookup { ref username } => lookup(&args, username).await?,
        Command::Chat => chat(&args).await?,
        Command::Devices { ref username } => devices(&args, username).await?,
        Command::DeviceProve => device_prove(&args).await?,
        Command::DeviceAdd { ref key } => device_add(&args, key).await?,
        Command::DeviceGrant { ref key } => device_grant(&args, key).await?,
        Command::DeviceRemove { ref key } => device_remove(&args, key).await?,
    }
    Ok(())
}

/// Prompt for a passphrase on the terminal (no echo).
fn prompt_passphrase(prompt: &str) -> Result<String> {
    use std::io::{BufRead, Write};
    use std::process::Command as Proc;

    // Use `stty -echo` to hide input, restoring it afterwards.
    let _ = Proc::new("stty").arg("-echo").status();
    print!("{prompt}");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let _ = Proc::new("stty").arg("echo").status();
    println!();
    Ok(line.trim().to_string())
}

/// Prompt for a yes/no confirmation.
fn prompt_confirm(prompt: &str) -> Result<bool> {
    use std::io::{BufRead, Write};
    print!("{prompt} [y/N] ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    let a = line.trim().to_lowercase();
    Ok(a == "y" || a == "yes")
}

/// Create a new user: generate an identity in the default location and
/// register it in the config.
fn user_create(username: &str) -> Result<()> {
    let mut cfg = Config::load()?;
    if cfg.user_dir(username).is_some() {
        anyhow::bail!("user '{username}' already exists");
    }

    let rel = default_user_rel(username);
    let dir = Config::client_dir().join(&rel);
    std::fs::create_dir_all(&dir).with_context(|| format!("failed to create {}", dir.display()))?;
    let identity = identity_path(&dir);
    if identity.exists() {
        anyhow::bail!("identity file already exists at {}", identity.display());
    }

    let pass = prompt_passphrase("Choose a passphrase: ")?;
    if pass.is_empty() {
        anyhow::bail!("passphrase cannot be empty");
    }
    let confirm = prompt_passphrase("Confirm passphrase: ")?;
    if pass != confirm {
        anyhow::bail!("passphrases do not match");
    }

    let id = keys::generate_and_save(&identity, username, &pass)?;
    cfg.add_user(username, rel);
    cfg.save()?;

    println!(
        "Created user '{username}'.\nData: {}\nPublic key fingerprint: {}\nKeep your passphrase safe.\n\nThis phone holds the account signing secret. If this is the only copy, losing the phone and this file means no new device can be added and the account cannot be rotated. Keep a backup of identity.json and the passphrase.",
        dir.display(),
        id.fingerprint()
    );
    Ok(())
}

/// Show or move a user's data directory.
fn user_path(username: &str, new_path: Option<PathBuf>) -> Result<()> {
    let mut cfg = Config::load()?;
    let current = cfg
        .user_dir(username)
        .with_context(|| format!("user '{username}' is not registered"))?;

    match new_path {
        None => {
            println!("{}: {}", username, current.display());
            Ok(())
        }
        Some(new) => {
            let new = expand_tilde(&new);
            if new == current {
                println!("{}: {}", username, current.display());
                return Ok(());
            }
            if new.exists() {
                anyhow::bail!("destination already exists: {}", new.display());
            }
            // Move the data directory.
            if let Some(parent) = new.parent() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("failed to create {}", parent.display()))?;
            }
            std::fs::rename(&current, &new).with_context(|| {
                format!("failed to move {} to {}", current.display(), new.display())
            })?;
            // Store the new path relative to the client dir.
            let client = Config::client_dir();
            let rel = new.strip_prefix(&client).unwrap_or(&new).to_path_buf();
            cfg.set_user_dir(username, rel);
            cfg.save()?;
            println!("Moved '{username}' data to {}", new.display());
            Ok(())
        }
    }
}

/// Delete a user's local data (identity + message history).
fn user_clean(username: &str) -> Result<()> {
    let mut cfg = Config::load()?;
    let dir = cfg
        .user_dir(username)
        .with_context(|| format!("user '{username}' is not registered"))?;

    if !prompt_confirm(&format!(
        "Delete all local data for '{username}' at {}?",
        dir.display()
    ))? {
        println!("aborted");
        return Ok(());
    }

    std::fs::remove_dir_all(&dir).with_context(|| format!("failed to remove {}", dir.display()))?;
    cfg.remove_user(username);
    cfg.save()?;
    println!("Cleaned data for '{username}'.");
    Ok(())
}

/// List all registered users and their data directories.
fn user_list() -> Result<()> {
    let cfg = Config::load()?;
    let entries = cfg.entries();
    if entries.is_empty() {
        println!("(no users. Create one with: signet-chat user create <name>)");
    } else {
        for (name, dir) in entries {
            println!("{name}: {}", dir.display());
        }
    }
    Ok(())
}

/// Set the active user.
fn user_use(username: &str) -> Result<()> {
    let mut cfg = Config::load()?;
    if !cfg.set_active_user(username) {
        anyhow::bail!(
            "user '{username}' is not registered. Create it with: signet-chat user create {username}"
        );
    }
    cfg.save()?;
    println!("Active user set to '{username}'.");
    Ok(())
}

/// Show the currently active user.
fn user_active() -> Result<()> {
    let cfg = Config::load()?;
    match cfg.active_user() {
        Some(u) => println!("{u}"),
        None => println!("(no active user. Set one with: signet-chat user use <name>)"),
    }
    Ok(())
}

/// Print the fingerprint of the selected user's identity.
fn fingerprint(args: &Args) -> Result<()> {
    let dir = resolve_data_dir(args)?;
    let identity = identity_path(&dir);
    let pass = prompt_passphrase("Passphrase: ")?;
    let id = keys::load(&identity, &pass).context("failed to load identity")?;
    println!("{}:", id.username);
    println!("  mailbox {}", id.fingerprint());
    println!("  signing {}", id.signing_fingerprint());
    Ok(())
}

/// Register the selected user's identity with the relay server.
async fn register(args: &Args) -> Result<()> {
    let dir = resolve_data_dir(args)?;
    let identity = identity_path(&dir);
    let pass = prompt_passphrase("Passphrase: ")?;
    let mut id = keys::load(&identity, &pass).context("failed to load identity")?;
    net::reconcile_pending(&relay_of(args), &mut id, &pass).await?;
    net::register(&relay_of(args), &id).await?;
    println!("Registered {} with {}", id.username, args.server);
    println!("  mailbox {}", id.fingerprint());
    println!("  signing {}", id.signing_fingerprint());
    Ok(())
}

/// Rotate the mailbox key and the signing key.
async fn rotate_keys(args: &Args) -> Result<()> {
    let dir = resolve_data_dir(args)?;
    let identity = identity_path(&dir);
    let pass = prompt_passphrase("Passphrase: ")?;
    let mut id = keys::load(&identity, &pass).context("failed to load identity")?;
    net::reconcile_pending(&relay_of(args), &mut id, &pass).await?;
    let found = lookup_account(args, &id.username).await?;
    ensure_account_signer(&id, &found)?;
    let old_box = id.fingerprint();
    let old_sign = id.signing_fingerprint();
    net::rotate_account(&relay_of(args), &mut id, &pass).await?;
    println!("Rotated {}.", id.username);
    println!("  was mailbox {old_box}");
    println!("  was signing {old_sign}");
    println!("  now mailbox {}", id.fingerprint());
    println!("  now signing {}", id.signing_fingerprint());
    println!("Other clients must confirm the new signing fingerprint before they seal to you.");
    Ok(())
}

/// Look up a user's public key on the server.
async fn lookup(args: &Args, username: &str) -> Result<()> {
    match net::lookup(&relay_of(args), username).await? {
        Some(found) => {
            println!("{username}:");
            println!(
                "  signing {}",
                signet_common::crypto::fingerprint_bytes(&found.signing_key)
            );
            for device in &found.devices {
                println!(
                    "  device {}",
                    signet_common::crypto::fingerprint_bytes(device)
                );
            }
        }
        None => println!("{username}: not found"),
    }
    Ok(())
}

/// Run the interactive chat session.
async fn chat(args: &Args) -> Result<()> {
    let dir = resolve_data_dir(args)?;
    let identity = identity_path(&dir);
    let pass = prompt_passphrase("Passphrase: ")?;
    let mut id = keys::load(&identity, &pass).context("failed to load identity")?;
    net::reconcile_pending(&relay_of(args), &mut id, &pass).await?;

    let store = Arc::new(Store::open(&db_path(&dir), &id.storage_key)?);

    println!("Connected as {}. Type /help for commands.", id.username);

    // Channel for the main loop to drive sends through the reader task.
    let (tx, rx) = mpsc::channel(256);

    // Spawn the network reader loop (handles connect + auto-reconnect).
    let store_rx = store.clone();
    let id_rx = id.clone();
    let relay = relay_of(args);
    let net_task = tokio::spawn(net::run_reader(id_rx, store_rx, relay.clone(), rx));

    // Main input loop.
    let mut input = String::new();
    loop {
        input.clear();
        use std::io::Write;
        print!("> ");
        std::io::stdout().flush()?;
        let n = std::io::stdin().read_line(&mut input)?;
        if n == 0 {
            break;
        }
        let line = input.trim().to_string();
        if line.is_empty() {
            continue;
        }
        if let Some(cmd) = line.strip_prefix('/') {
            match cmd.split_whitespace().next().unwrap_or("") {
                "help" => print_help(),
                "quit" | "exit" => break,
                "sync" => {
                    println!("messages are fetched automatically on connect");
                }
                "lookup" => {
                    let name = cmd.split_whitespace().nth(1).unwrap_or("");
                    if name.is_empty() {
                        println!("usage: /lookup <username>");
                    } else {
                        match net::lookup(&relay, name).await? {
                            Some(found) => {
                                println!(
                                    "{name}: signing {}",
                                    signet_common::crypto::fingerprint_bytes(&found.signing_key)
                                );
                                for device in &found.devices {
                                    println!(
                                        "  device {}",
                                        signet_common::crypto::fingerprint_bytes(device)
                                    );
                                }
                            }
                            None => println!("{name}: not found"),
                        }
                    }
                }
                "history" => {
                    let name = cmd.split_whitespace().nth(1);
                    let msgs = match name {
                        Some(partner) => {
                            let Some(keys) = confirmed_devices(&relay, &store, partner).await?
                            else {
                                continue;
                            };
                            store.history(
                                &key_hex(&id.public_key.to_bytes()),
                                &key_hex(&keys[0]),
                                100,
                            )?
                        }
                        None => store.recent(50)?,
                    };
                    if msgs.is_empty() {
                        println!("(no messages)");
                    } else {
                        let my_key = key_hex(&id.public_key.to_bytes());
                        for m in msgs {
                            let from = display_name(&store, &my_key, &id.username, &m.from);
                            let to = display_name(&store, &my_key, &id.username, &m.to);
                            println!("[{}] {} -> {}: {}", m.created_at, from, to, m.body);
                        }
                    }
                }
                "chats" => {
                    let convs = store.conversations()?;
                    if convs.is_empty() {
                        println!("(no conversations yet — send a message to start one)");
                    } else {
                        let my_key = key_hex(&id.public_key.to_bytes());
                        for c in convs {
                            let name = display_name(&store, &my_key, &id.username, &c.partner_key);
                            println!("{}: {} ({} msg)", name, c.last_body, c.count);
                        }
                    }
                }
                "users" => {
                    let users = net::list_users(&relay).await?;
                    if users.is_empty() {
                        println!("(no users registered)");
                    } else {
                        println!("registered users:");
                        for u in users {
                            println!("  {u}");
                        }
                    }
                }
                other => println!("unknown command: /{other}"),
            }
            continue;
        }

        // Parse "recipient: message" form.
        let (recipient, body) = match line.split_once(':') {
            Some((r, b)) if !b.trim().is_empty() => (r.trim().to_string(), b.trim().to_string()),
            _ => {
                println!("usage: <recipient>: <message>  (or /help)");
                continue;
            }
        };

        let Some(recipient_keys) = confirmed_devices(&relay, &store, &recipient).await? else {
            continue;
        };
        let _ = tx
            .send(net::ClientMsg::Send {
                recipient,
                recipient_keys,
                body,
            })
            .await;
    }

    net_task.abort();
    Ok(())
}

/// Resolve a username to the pinned device keys, stopping on an unconfirmed change.
async fn confirmed_devices(
    relay: &net::Relay,
    store: &Store,
    username: &str,
) -> Result<Option<Vec<[u8; 32]>>> {
    let Some(found) = net::lookup(relay, username).await? else {
        println!("{username}: not found");
        return Ok(None);
    };
    let doc = signet_common::account::AccountDoc {
        epoch: found.epoch,
        signing_key: found.signing_key,
        devices: found.devices.clone(),
    };
    let signature: Option<[u8; 64]> = found.account_signature.as_slice().try_into().ok();
    let account_signed_by = |signer: &[u8; 32]| {
        signature.is_some_and(|sig| signet_common::account::verify(signer, &sig, &doc))
    };
    let signing = signet_common::crypto::fingerprint_bytes(&found.signing_key);
    match store.pin(username)? {
        None => {
            store.set_pin(
                username,
                &found.devices,
                &found.signing_key,
                found.epoch.max(1),
            )?;
            println!("Pinned {username}.");
            println!("  signing {signing}");
            for device in &found.devices {
                println!(
                    "  device {}",
                    signet_common::crypto::fingerprint_bytes(device)
                );
            }
            Ok(Some(found.devices))
        }
        Some((pinned_mailbox, pinned_signing, pinned_epoch)) => {
            let known = store.pinned_devices(username)?;
            let same_signing = pinned_signing == found.signing_key;
            let same_devices = same_device_set(&known, &found.devices);
            if same_signing && same_devices && (pinned_epoch == 0 || found.epoch == pinned_epoch) {
                if pinned_epoch == 0 {
                    store.set_pin(
                        username,
                        &found.devices,
                        &found.signing_key,
                        found.epoch.max(1),
                    )?;
                }
                return Ok(Some(known));
            }
            let newer = found.epoch > pinned_epoch;
            if newer && account_signed_by(&pinned_signing) {
                if !same_signing {
                    println!("{username} changed account signing key.");
                    println!("  signing {signing}");
                    if !prompt_confirm("Accept it after comparing that fingerprint out of band?")?
                    {
                        println!("not accepted");
                        return Ok(None);
                    }
                }
                let mut accepted = known.clone();
                for device in &found.devices {
                    if accepted.contains(device) {
                        continue;
                    }
                    println!(
                        "{username} added a device: {}",
                        signet_common::crypto::fingerprint_bytes(device)
                    );
                    if !prompt_confirm(
                        "Seal messages to this device after comparing the fingerprint?",
                    )? {
                        println!("skipping that device");
                        continue;
                    }
                    accepted.push(*device);
                }
                accepted.retain(|d| found.devices.contains(d));
                if accepted.is_empty() {
                    println!("no confirmed devices for {username}");
                    return Ok(None);
                }
                if !accepted.contains(&pinned_mailbox) {
                    if let Some(new_key) = accepted.first() {
                        store.rebind_partner(
                            &key_hex(&pinned_mailbox),
                            &key_hex(new_key),
                            username,
                        )?;
                    }
                }
                store.set_pin(username, &accepted, &found.signing_key, found.epoch)?;
                return Ok(Some(accepted));
            }
            if !same_signing {
                println!("{username}'s signing key changed and the pinned key did not sign it.");
                return Ok(None);
            }
            println!("{username}: keeping the pinned device list");
            Ok(Some(known))
        }
    }
}

fn same_device_set(left: &[[u8; 32]], right: &[[u8; 32]]) -> bool {
    let mut left = left.to_vec();
    let mut right = right.to_vec();
    left.sort();
    right.sort();
    left == right
}

const MAIN_DEVICE_WARNING: &str = "\
This phone holds the account signing secret. Losing every copy of it \
means no new device can be added and the account cannot be rotated. \
The relay cannot replace it. Keep a backup of identity.json and the passphrase.";

async fn load_id(args: &Args) -> Result<signet_common::keys::Identity> {
    let dir = resolve_data_dir(args)?;
    let pass = prompt_passphrase("Passphrase: ")?;
    let mut id =
        signet_common::keys::load(&identity_path(&dir), &pass).context("failed to load identity")?;
    net::reconcile_pending(&relay_of(args), &mut id, &pass).await?;
    Ok(id)
}

async fn devices(args: &Args, username: &str) -> Result<()> {
    let found = net::lookup(&relay_of(args), username)
        .await?
        .with_context(|| format!("{username} is not registered"))?;
    println!("{username} epoch {}", found.epoch);
    println!(
        "  signing {}",
        signet_common::crypto::fingerprint_bytes(&found.signing_key)
    );
    for device in &found.devices {
        println!(
            "  device {} {}",
            signet_common::crypto::fingerprint_bytes(device),
            key_hex(device)
        );
    }
    if let Some((name, local)) = read_local_signing(args) {
        if name == username {
            if local == found.signing_key {
                println!("  this device holds the account signing secret");
            } else {
                println!("  this device's signing key does not match the account");
            }
        }
    }
    Ok(())
}

/// The account directory entry, or an error when the username is absent.
async fn lookup_account(args: &Args, username: &str) -> Result<net::FoundUser> {
    net::lookup(&relay_of(args), username)
        .await?
        .with_context(|| format!("{username} is not registered"))
}

/// This device may change the account only when its signing public key is the one published.
fn ensure_account_signer(id: &signet_common::keys::Identity, found: &net::FoundUser) -> Result<()> {
    if id.signing_public == found.signing_key {
        return Ok(());
    }
    anyhow::bail!(
        "this device's signing key does not match the account. It can send and receive. \
A device that holds the account signing secret can change the account, or seal that secret here with device-grant."
    )
}

/// Public signing key from identity.json. The secret stays wrapped.
fn read_local_signing(args: &Args) -> Option<(String, [u8; 32])> {
    let dir = if let Some(d) = &args.data_dir {
        expand_tilde(d)
    } else if let Some(u) = &args.user {
        Config::load().ok()?.user_dir(u)?
    } else {
        let cfg = Config::load().ok()?;
        let name = cfg.active_user()?.to_string();
        cfg.user_dir(&name)?
    };
    let bytes = std::fs::read(identity_path(&dir)).ok()?;
    let file: keys::KeyFile = serde_json::from_slice(&bytes).ok()?;
    Some((file.username, file.signing_key))
}

async fn device_prove(args: &Args) -> Result<()> {
    println!(
        "This phone will be able to receive mail. It cannot change the account \
unless a device that holds the account signing secret sends it."
    );
    let id = load_id(args).await?;
    net::prove_device(&relay_of(args), &id).await?;
    println!("Proved mailbox key.");
    println!("  fingerprint {}", id.fingerprint());
    println!("  key {}", key_hex(&id.public_key.to_bytes()));
    println!("On a device that holds the account signing secret, run device-add with that key.");
    println!("This phone uses the same username. Chat attaches after that list is published.");
    Ok(())
}

async fn device_add(args: &Args, key: &str) -> Result<()> {
    let id = load_id(args).await?;
    let found = lookup_account(args, &id.username).await?;
    ensure_account_signer(&id, &found)?;
    if !prompt_confirm("Add this mailbox key to the account?")? {
        println!("not added");
        return Ok(());
    }
    let device = parse_key(key)?;
    let mut devices = found.devices;
    if !devices.contains(&device) {
        devices.push(device);
    }
    net::publish_account(
        &relay_of(args),
        &id,
        found.epoch + 1,
        id.signing_public,
        devices,
    )
    .await?;
    println!(
        "Device list published. Other clients must confirm the new fingerprint before they seal to it."
    );
    Ok(())
}

async fn device_grant(args: &Args, key: &str) -> Result<()> {
    let id = load_id(args).await?;
    let found = lookup_account(args, &id.username).await?;
    ensure_account_signer(&id, &found)?;
    println!(
        "The other device will hold the account signing secret. It will be able to add and remove devices. \
Do not wipe this device until that device has stored the secret."
    );
    println!("{MAIN_DEVICE_WARNING}");
    if !prompt_confirm("Seal the account signing secret to that device?")? {
        println!("not sent");
        return Ok(());
    }
    let device = parse_key(key)?;
    net::send_grant(&relay_of(args), &id, device).await?;
    println!("Grant queued. Open Signet Chat on the other phone to receive it.");
    Ok(())
}

async fn device_remove(args: &Args, key: &str) -> Result<()> {
    let id = load_id(args).await?;
    let device = parse_key(key)?;
    let found = lookup_account(args, &id.username).await?;
    ensure_account_signer(&id, &found)?;
    if device == id.public_key.to_bytes() {
        println!(
            "This removes this device from the account. It will stop receiving. \
If this is the only copy of the signing secret, the account cannot be changed."
        );
        println!("{MAIN_DEVICE_WARNING}");
    }
    if !prompt_confirm("Remove this device?")? {
        println!("not removed");
        return Ok(());
    }
    let devices: Vec<[u8; 32]> = found.devices.into_iter().filter(|d| *d != device).collect();
    if devices.is_empty() {
        anyhow::bail!("refusing to publish an empty device list");
    }
    net::publish_account(
        &relay_of(args),
        &id,
        found.epoch + 1,
        id.signing_public,
        devices,
    )
    .await?;
    if device == id.public_key.to_bytes() {
        println!("This phone is no longer on the account. If another phone received the signing secret, that phone is now the one that can change the account.");
    } else {
        println!("Device removed. Its queued mail was dropped.");
    }
    Ok(())
}

fn print_help() {
    println!(
        "Commands:\n  /help            show this help\n  /users           list registered users\n  /lookup <user>   look up a user's key fingerprint\n  /chats           show your conversations\n  /history [user]  show messages (optionally for one user)\n  /quit            exit\n\nSend a message with:  <recipient>: <message>"
    );
}

/// Resolve a hex key to a display name: our own username, a known contact
/// username, or a short key.
fn display_name(store: &Store, my_key: &str, my_name: &str, key_hex: &str) -> String {
    if key_hex == my_key {
        return my_name.to_string();
    }
    store
        .contact_username(key_hex)
        .ok()
        .flatten()
        .unwrap_or_else(|| short_key(key_hex))
}

/// A short, readable form of a hex key for display when no username is known.
fn short_key(hex: &str) -> String {
    format!("{}…{}", &hex[..8], &hex[hex.len() - 8..])
}
