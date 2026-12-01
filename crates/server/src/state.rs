//! Server state: user directory + per-recipient message queues.
//!
//! All state is in-memory and ephemeral. Messages are held until the
//! recipient ACKs them or they expire after a TTL; the server never stores
//! history long-term.
//!
//! The **public key is the identity**. Usernames are unique aliases used
//! only at the UX boundary. Routing, queues, and online tracking are all
//! keyed by public key; usernames are resolved to keys on the way in and
//! back to usernames only for display.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use crypto_box::SecretKey;
use dashmap::DashMap;
use serde::{Deserialize, Serialize};
use signet_common::account::{self, AccountDoc};
use signet_common::enroll;
use tokio::sync::mpsc;

use signet_common::rotate;
use signet_protocol::{Envelope, Message};

/// One registered account.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct Record {
    pub public_key: [u8; 32],
    #[serde(default)]
    pub signing_key: [u8; 32],
    #[serde(default)]
    pub rotation: Option<StoredRotation>,
    /// Account document epoch. Zero means "not yet published"; registration uses 1.
    #[serde(default)]
    pub epoch: u64,
    /// Mailbox key of every device. Empty means just [`Self::public_key`].
    #[serde(default)]
    pub devices: Vec<[u8; 32]>,
    /// Signature over the account document. Empty for a registration root.
    #[serde(default)]
    pub account_signature: Vec<u8>,
}

impl Record {
    pub(crate) fn device_keys(&self) -> Vec<[u8; 32]> {
        if self.devices.is_empty() {
            vec![self.public_key]
        } else {
            self.devices.clone()
        }
    }
}

/// The latest rotation, persisted with the directory.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct StoredRotation {
    pub previous_public_key: [u8; 32],
    pub previous_signing_key: [u8; 32],
    pub signature: Vec<u8>,
}

/// The on-disk form of the user directory.
#[derive(Debug, Default, Serialize, Deserialize)]
struct UserDirectory {
    records: std::collections::BTreeMap<String, Record>,
}

/// Legacy directory: username -> X25519 key, no signing key.
#[derive(Debug, Deserialize)]
struct LegacyDirectory {
    by_username: std::collections::BTreeMap<String, [u8; 32]>,
}

/// The server's in-memory state.
pub struct ServerState {
    /// username -> account.
    records: DashMap<String, Record>,
    /// X25519 public key -> username.
    by_key: DashMap<[u8; 32], String>,
    /// Ed25519 public key -> username.
    by_signing: DashMap<[u8; 32], String>,
    /// public key -> queued undelivered envelopes.
    queues: DashMap<[u8; 32], Vec<QueuedEnvelope>>,
    /// public key -> sender for their live connection (if online).
    online: DashMap<[u8; 32], mpsc::Sender<Message>>,
    /// Mailbox keys that recently proved possession, with the time in ms.
    proofs: DashMap<[u8; 32], u64>,
    /// How long to keep undelivered messages.
    ttl: Duration,
    /// Path to the persisted user directory (users.json).
    users_file: PathBuf,
    /// Path to the persisted undelivered queue (queue.json).
    queue_file: PathBuf,
    /// X25519 key used only to open registration seals.
    challenge_secret: SecretKey,
    /// Invite that must appear in a registration signature. Empty means none.
    invite: String,
    /// Serializes directory and queue mutations with their disk writes.
    persist: Mutex<()>,
}

/// An envelope plus when it was queued, so we can expire it across restarts.
struct QueuedEnvelope {
    envelope: Envelope,
    queued_at_ms: u64,
}

/// One queued envelope as written to `queue.json`.
#[derive(Serialize, Deserialize)]
struct StoredMail {
    /// Queue key. This is the recipient mailbox key `send` was addressed to.
    recipient: [u8; 32],
    id: String,
    from: [u8; 32],
    to: [u8; 32],
    created_at: u64,
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
    queued_at_ms: u64,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

impl ServerState {
    pub fn new(ttl: Duration, data_dir: &Path) -> Result<Self> {
        std::fs::create_dir_all(data_dir)
            .with_context(|| format!("failed to create data dir {}", data_dir.display()))?;
        let users_file = data_dir.join("users.json");
        let queue_file = data_dir.join("queue.json");

        let state = Self {
            records: DashMap::new(),
            by_key: DashMap::new(),
            by_signing: DashMap::new(),
            queues: DashMap::new(),
            online: DashMap::new(),
            proofs: DashMap::new(),
            ttl,
            users_file,
            queue_file,
            challenge_secret: load_challenge_key(data_dir)?,
            invite: String::new(),
            persist: Mutex::new(()),
        };
        state.load_users()?;
        state.load_queue()?;
        Ok(state)
    }

    /// Require this invite inside every registration signature.
    pub fn set_invite(&mut self, invite: String) {
        self.invite = invite;
    }

    /// Open a registration-style seal with the relay challenge key.
    pub fn open_challenge(
        &self,
        mailbox: &[u8; 32],
        box_nonce: &[u8; 24],
        ciphertext: &[u8],
    ) -> Option<[u8; 32]> {
        enroll::open_challenge(mailbox, &self.challenge_secret, box_nonce, ciphertext)
    }

    /// Remember that `public_key` just proved possession of its mailbox secret.
    pub fn note_proof(&self, public_key: [u8; 32]) {
        self.proofs.insert(public_key, now_ms());
    }

    fn proof_fresh(&self, public_key: &[u8; 32]) -> bool {
        const FRESH_MS: u64 = 10 * 60 * 1000;
        self.proofs
            .get(public_key)
            .is_some_and(|at| now_ms().saturating_sub(*at) < FRESH_MS)
    }

    /// Replace the signed device list for the account that owns `signer_mailbox`.
    ///
    /// Returns the mailbox key this connection should stay attached to.
    /// `None` means the publishing device left the account and its queue was dropped.
    pub fn publish(
        &self,
        signer_mailbox: [u8; 32],
        epoch: u64,
        signing_key: [u8; 32],
        mut devices: Vec<[u8; 32]>,
        signature: [u8; 64],
    ) -> Result<Option<[u8; 32]>, String> {
        devices.sort();
        devices.dedup();
        if devices.is_empty() {
            return Err("device list is empty".into());
        }
        let username = self
            .by_key
            .get(&signer_mailbox)
            .map(|u| u.clone())
            .ok_or_else(|| "not registered".to_string())?;
        let _guard = self.persist.lock().unwrap();
        let record = self
            .records
            .get(&username)
            .map(|r| r.clone())
            .ok_or_else(|| "not registered".to_string())?;
        let current_epoch = record.epoch.max(1);
        if epoch != current_epoch + 1 {
            return Err("stale account epoch".into());
        }
        let doc = AccountDoc {
            epoch,
            signing_key,
            devices: devices.clone(),
        };
        if !account::verify(&record.signing_key, &signature, &doc) {
            return Err("bad account signature".into());
        }
        let old_devices = record.device_keys();
        if !old_devices.contains(&signer_mailbox) {
            return Err("this device is not on the account".into());
        }
        for device in &devices {
            if old_devices.contains(device) {
                continue;
            }
            if !self.proof_fresh(device) {
                return Err("new device has not proved its mailbox key".into());
            }
            if let Some(owner) = self.by_key.get(device) {
                if owner.as_str() != username {
                    return Err("mailbox key already registered".into());
                }
            }
        }
        if signing_key != record.signing_key {
            if let Some(owner) = self.by_signing.get(&signing_key) {
                if owner.as_str() != username {
                    return Err("signing key already registered".into());
                }
            }
        }
        let added: Vec<[u8; 32]> = devices
            .iter()
            .copied()
            .filter(|d| !old_devices.contains(d))
            .collect();
        let removed: Vec<[u8; 32]> = old_devices
            .iter()
            .copied()
            .filter(|d| !devices.contains(d))
            .collect();
        // Replacing this phone with exactly one new mailbox key keeps its queue.
        let moved = if !devices.contains(&signer_mailbox) && added.len() == 1 {
            Some(added[0])
        } else {
            None
        };
        if let Some(new_key) = moved {
            if let Some((_, queue)) = self.queues.remove(&signer_mailbox) {
                self.queues.insert(new_key, queue);
            }
            if let Some((_, tx)) = self.online.remove(&signer_mailbox) {
                self.online.insert(new_key, tx);
            }
        }
        for key in &removed {
            if moved != Some(*key) {
                self.queues.remove(key);
                self.online.remove(key);
            }
            self.by_key.remove(key);
        }
        let attached = if devices.contains(&signer_mailbox) {
            Some(signer_mailbox)
        } else {
            moved
        };
        if record.signing_key != signing_key {
            self.by_signing.remove(&record.signing_key);
        }
        let public_key = if devices.contains(&record.public_key) {
            record.public_key
        } else {
            devices[0]
        };
        self.insert_record(
            username,
            Record {
                public_key,
                signing_key,
                rotation: record.rotation,
                epoch,
                devices,
                account_signature: signature.to_vec(),
            },
        );
        if let Err(e) = self.write_users_file() {
            eprintln!("warning: failed to persist users: {e}");
        }
        self.write_queue_file();
        Ok(attached)
    }

    /// Public half of the registration challenge key.
    pub fn challenge_public(&self) -> [u8; 32] {
        self.challenge_secret.public_key().to_bytes()
    }

    /// Whether a `register` request can proceed to a challenge.
    pub fn registration_allowed(
        &self,
        username: &str,
        public_key: [u8; 32],
        signing_key: [u8; 32],
    ) -> bool {
        if signing_key == [0u8; 32] {
            return false;
        }
        if let Some(existing) = self.records.get(username) {
            if existing.public_key != public_key {
                return false;
            }
            if existing.signing_key != [0u8; 32] && existing.signing_key != signing_key {
                return false;
            }
        }
        if let Some(owner) = self.by_key.get(&public_key) {
            if owner.as_str() != username {
                return false;
            }
        }
        if let Some(owner) = self.by_signing.get(&signing_key) {
            if owner.as_str() != username {
                return false;
            }
        }
        true
    }

    /// Check the registration proof, then publish the binding.
    pub fn accept_proof(
        &self,
        username: &str,
        public_key: [u8; 32],
        signing_key: [u8; 32],
        nonce: &[u8; 32],
        box_nonce: &[u8; 24],
        ciphertext: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), String> {
        if !enroll::verify(
            &signing_key,
            signature,
            username,
            &public_key,
            nonce,
            &self.invite,
        ) {
            return Err("registration proof failed".into());
        }
        let opened =
            enroll::open_challenge(&public_key, &self.challenge_secret, box_nonce, ciphertext)
                .ok_or_else(|| "registration proof failed".to_string())?;
        if opened != *nonce {
            return Err("registration proof failed".into());
        }
        if self.register(username, public_key, signing_key) {
            Ok(())
        } else {
            Err("username or key already registered".into())
        }
    }

    /// Load the persisted user directory, if any.
    fn load_users(&self) -> Result<()> {
        if !self.users_file.exists() {
            return Ok(());
        }
        let data = std::fs::read(&self.users_file).context("read users file")?;
        let value: serde_json::Value = serde_json::from_slice(&data).context("parse users file")?;
        if value.get("records").is_some() {
            let dir: UserDirectory = serde_json::from_value(value).context("parse user records")?;
            for (username, record) in dir.records {
                self.insert_record(username, record);
            }
        } else if value.get("by_username").is_some() {
            let legacy: LegacyDirectory =
                serde_json::from_value(value).context("parse legacy users")?;
            for (username, public_key) in legacy.by_username {
                self.insert_record(
                    username,
                    Record {
                        public_key,
                        signing_key: [0u8; 32],
                        rotation: None,
                        epoch: 1,
                        devices: vec![public_key],
                        account_signature: vec![],
                    },
                );
            }
            let _ = self.save_users();
        }
        Ok(())
    }

    fn insert_record(&self, username: String, record: Record) {
        for key in record.device_keys() {
            self.by_key.insert(key, username.clone());
        }
        if record.signing_key != [0u8; 32] {
            self.by_signing.insert(record.signing_key, username.clone());
        }
        self.records.insert(username, record);
    }

    /// Persist the user directory to disk.
    fn save_users(&self) -> Result<()> {
        let _guard = self.persist.lock().unwrap();
        self.write_users_file()
    }

    fn write_users_file(&self) -> Result<()> {
        let mut dir = UserDirectory::default();
        for e in self.records.iter() {
            dir.records.insert(e.key().clone(), e.value().clone());
        }
        let data = serde_json::to_vec_pretty(&dir).context("serialize users")?;
        write_atomic(&self.users_file, &data).context("write users file")
    }

    /// Register a username, its X25519 key, and its Ed25519 key.
    ///
    /// Returns false if either key is already bound to a different username,
    /// or the username is bound to a different X25519 key. Re-registering the
    /// same pair is allowed. A legacy record with an unset signing key may
    /// adopt one.
    pub fn register(&self, username: &str, public_key: [u8; 32], signing_key: [u8; 32]) -> bool {
        let _guard = self.persist.lock().unwrap();
        self.register_locked(username, public_key, signing_key)
    }

    fn register_locked(&self, username: &str, public_key: [u8; 32], signing_key: [u8; 32]) -> bool {
        if !self.registration_allowed(username, public_key, signing_key) {
            return false;
        }
        if let Some(existing) = self.records.get(username) {
            if existing.public_key == public_key && existing.signing_key == signing_key {
                return true;
            }
        }
        self.insert_record(
            username.to_string(),
            Record {
                public_key,
                signing_key,
                rotation: self.records.get(username).and_then(|r| r.rotation.clone()),
                epoch: 1,
                devices: vec![public_key],
                account_signature: vec![],
            },
        );
        if let Err(e) = self.write_users_file() {
            eprintln!("warning: failed to persist users: {e}");
        }
        true
    }

    /// Replace the keys for the connection's current X25519 identity.
    ///
    /// On success the username points at the new keys and any queued
    /// envelopes move with them. The signature must verify under the
    /// currently registered Ed25519 key.
    pub fn rotate(
        &self,
        old_public: [u8; 32],
        new_public: [u8; 32],
        new_signing: [u8; 32],
        signature: [u8; 64],
    ) -> Result<(), String> {
        let username = self
            .by_key
            .get(&old_public)
            .map(|u| u.clone())
            .ok_or_else(|| "not registered".to_string())?;
        let record = self
            .records
            .get(&username)
            .map(|r| r.clone())
            .ok_or_else(|| "not registered".to_string())?;
        if new_public == old_public || new_signing == record.signing_key {
            return Err("new keys must both be new".into());
        }
        if !rotate::verify(
            &record.signing_key,
            &signature,
            &username,
            &old_public,
            &new_public,
            &new_signing,
        ) {
            return Err("bad rotation signature".into());
        }
        if let Some(owner) = self.by_key.get(&new_public) {
            if owner.as_str() != username {
                return Err("public key already registered".into());
            }
        }
        if let Some(owner) = self.by_signing.get(&new_signing) {
            if owner.as_str() != username {
                return Err("signing key already registered".into());
            }
        }
        let _guard = self.persist.lock().unwrap();
        if let Some((_, queue)) = self.queues.remove(&old_public) {
            self.queues.insert(new_public, queue);
        }
        if let Some((_, tx)) = self.online.remove(&old_public) {
            self.online.insert(new_public, tx);
        }
        for key in record.device_keys() {
            if key != old_public && key != new_public {
                self.queues.remove(&key);
                self.online.remove(&key);
                self.by_key.remove(&key);
            }
        }
        self.by_key.remove(&old_public);
        if record.signing_key != [0u8; 32] {
            self.by_signing.remove(&record.signing_key);
        }
        self.insert_record(
            username.clone(),
            Record {
                public_key: new_public,
                signing_key: new_signing,
                rotation: Some(StoredRotation {
                    previous_public_key: old_public,
                    previous_signing_key: record.signing_key,
                    signature: signature.to_vec(),
                }),
                epoch: record.epoch.max(1),
                devices: vec![new_public],
                account_signature: vec![],
            },
        );
        if let Err(e) = self.write_users_file() {
            eprintln!("warning: failed to persist users: {e}");
        }
        self.write_queue_file();
        Ok(())
    }

    /// Look up a username's current keys and latest rotation proof.
    pub fn lookup(&self, username: &str) -> Option<Record> {
        self.records.get(username).map(|r| r.clone())
    }

    /// Resolve a public key to its username, if registered.
    pub fn resolve(&self, key: &[u8; 32]) -> Option<String> {
        self.by_key.get(key).map(|u| u.clone())
    }

    /// List all registered usernames, sorted.
    pub fn list_users(&self) -> Vec<String> {
        let mut names: Vec<String> = self.records.iter().map(|e| e.key().clone()).collect();
        names.sort();
        names
    }

    /// Queue an envelope for a recipient and, if they're online, push it
    /// immediately. Returns false if the recipient key isn't registered.
    ///
    /// The envelope is ALWAYS queued first — the queue is the source of
    /// truth. It is only removed when the recipient ACKs it (after saving
    /// locally). This guarantees no message is lost if the connection drops
    /// between the push and the ACK.
    pub async fn enqueue(&self, to: &[u8; 32], envelope: Envelope) -> bool {
        {
            let _guard = self.persist.lock().unwrap();
            if !self.by_key.contains_key(to) {
                return false;
            }
            // Always queue first.
            self.queues.entry(*to).or_default().push(QueuedEnvelope {
                envelope: envelope.clone(),
                queued_at_ms: now_ms(),
            });
            self.write_queue_file();
        }
        // If online, also push a copy to the live connection. The queued
        // copy stays until the client ACKs, so a mid-delivery drop is safe.
        if let Some(tx) = self.online.get(to) {
            let msg = deliver_message(&envelope);
            let _ = tx.send(msg).await;
        }
        true
    }

    /// Return copies of all queued envelopes for a user WITHOUT removing
    /// them. Used on Sync: the client ACKs each one after saving it locally,
    /// and only then is it removed from the queue.
    pub fn pending_messages(&self, key: &[u8; 32]) -> Vec<Envelope> {
        self.queues
            .get(key)
            .map(|q| q.iter().map(|qe| qe.envelope.clone()).collect())
            .unwrap_or_default()
    }

    /// Acknowledge delivery of a message by id, removing it from the queue.
    pub fn ack(&self, key: &[u8; 32], id: &str) {
        let _guard = self.persist.lock().unwrap();
        let mut removed = false;
        if let Some(mut q) = self.queues.get_mut(key) {
            let before = q.len();
            q.retain(|qe| qe.envelope.id != id);
            removed = q.len() != before;
        }
        if removed {
            self.write_queue_file();
        }
    }

    /// Mark a user as connected, storing their outgoing channel.
    pub fn connect(&self, key: &[u8; 32], tx: mpsc::Sender<Message>) {
        self.online.insert(*key, tx);
    }

    /// Mark a user as disconnected.
    pub fn disconnect(&self, key: &[u8; 32]) {
        self.online.remove(key);
    }

    /// Drop messages that have been queued longer than the TTL.
    pub fn reap_expired(&self) {
        let _guard = self.persist.lock().unwrap();
        let now = now_ms();
        let ttl_ms = self.ttl.as_millis() as u64;
        let mut removed = false;
        for mut q in self.queues.iter_mut() {
            let before = q.len();
            q.retain(|qe| now.saturating_sub(qe.queued_at_ms) < ttl_ms);
            removed |= q.len() != before;
        }
        if removed {
            self.write_queue_file();
        }
    }

    fn load_queue(&self) -> Result<()> {
        if !self.queue_file.exists() {
            return Ok(());
        }
        let data = std::fs::read(&self.queue_file).context("read queue file")?;
        let items: Vec<StoredMail> = serde_json::from_slice(&data).context("parse queue file")?;
        let now = now_ms();
        let ttl_ms = self.ttl.as_millis() as u64;
        for item in items {
            if now.saturating_sub(item.queued_at_ms) >= ttl_ms {
                continue;
            }
            self.queues
                .entry(item.recipient)
                .or_default()
                .push(QueuedEnvelope {
                    envelope: Envelope {
                        id: item.id,
                        from: item.from,
                        to: item.to,
                        created_at: item.created_at,
                        nonce: item.nonce,
                        ciphertext: item.ciphertext,
                    },
                    queued_at_ms: item.queued_at_ms,
                });
        }
        Ok(())
    }

    fn write_queue_file(&self) {
        let mut items = Vec::new();
        for entry in self.queues.iter() {
            for qe in entry.value() {
                items.push(StoredMail {
                    recipient: *entry.key(),
                    id: qe.envelope.id.clone(),
                    from: qe.envelope.from,
                    to: qe.envelope.to,
                    created_at: qe.envelope.created_at,
                    nonce: qe.envelope.nonce,
                    ciphertext: qe.envelope.ciphertext.clone(),
                    queued_at_ms: qe.queued_at_ms,
                });
            }
        }
        match serde_json::to_vec_pretty(&items) {
            Ok(data) => {
                if let Err(e) = write_atomic(&self.queue_file, &data) {
                    eprintln!("warning: failed to persist queue: {e}");
                }
            }
            Err(e) => eprintln!("warning: failed to serialize queue: {e}"),
        }
    }
}

/// Write `data` to `path` by replacing the file. A crash mid-write leaves the
/// previous file in place.
fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

fn load_challenge_key(data_dir: &Path) -> Result<SecretKey> {
    let path = data_dir.join("challenge.key");
    if path.exists() {
        let bytes = std::fs::read(&path).context("read challenge key")?;
        let arr: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("challenge key in {} must be 32 bytes", path.display()))?;
        return Ok(SecretKey::from_bytes(arr));
    }
    let secret = enroll::new_challenge_key();
    std::fs::write(&path, secret.to_bytes()).context("write challenge key")?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    Ok(secret)
}

/// Build the `Deliver` message pushed to a live connection.
fn deliver_message(envelope: &Envelope) -> Message {
    Message::Deliver {
        envelope: envelope.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use signet_protocol::Envelope;

    fn env(id: &str, to: [u8; 32]) -> Envelope {
        Envelope {
            id: id.to_string(),
            from: [9u8; 32],
            to,
            created_at: 0,
            nonce: [0u8; 24],
            ciphertext: vec![],
        }
    }

    #[tokio::test]
    async fn offline_message_stays_queued_until_acked() {
        let state =
            ServerState::new(Duration::from_secs(3600), Path::new("/tmp/echat-test-a")).unwrap();
        let bob_key = [1u8; 32];
        state.register("bob", bob_key, [7u8; 32]);

        // Bob is offline: message should be queued.
        assert!(state.enqueue(&bob_key, env("m1", bob_key)).await);
        assert_eq!(state.pending_messages(&bob_key).len(), 1);

        // Sync delivers a copy but does NOT remove it.
        let delivered = state.pending_messages(&bob_key);
        assert_eq!(delivered.len(), 1);
        // Still queued (not yet ACKed).
        assert_eq!(state.pending_messages(&bob_key).len(), 1);

        // Only the ACK removes it.
        state.ack(&bob_key, "m1");
        assert_eq!(state.pending_messages(&bob_key).len(), 0);
    }

    #[tokio::test]
    async fn online_push_keeps_queued_copy_until_acked() {
        let state =
            ServerState::new(Duration::from_secs(3600), Path::new("/tmp/echat-test-b")).unwrap();
        let bob_key = [1u8; 32];
        state.register("bob", bob_key, [7u8; 32]);

        // Bob is online with a live channel.
        let (tx, mut rx) = mpsc::channel::<Message>(16);
        state.connect(&bob_key, tx);

        // Enqueue while online: pushed AND still queued.
        assert!(state.enqueue(&bob_key, env("m1", bob_key)).await);

        // The push arrived on the live channel.
        let pushed = rx.try_recv().expect("message should be pushed");
        assert!(matches!(pushed, Message::Deliver { .. }));

        // But it is still queued (not yet ACKed) — so a drop is safe.
        assert_eq!(state.pending_messages(&bob_key).len(), 1);

        // Simulate the connection dropping before ACK: disconnect, then
        // reconnect and Sync. The message must still be there.
        state.disconnect(&bob_key);
        assert_eq!(state.pending_messages(&bob_key).len(), 1);

        // After the client ACKs, it is removed.
        state.ack(&bob_key, "m1");
        assert_eq!(state.pending_messages(&bob_key).len(), 0);
    }

    #[test]
    fn username_unique_per_key() {
        let state =
            ServerState::new(Duration::from_secs(3600), Path::new("/tmp/echat-test-c")).unwrap();
        let key = [1u8; 32];
        assert!(state.register("alice", key, [7u8; 32]));
        // Same username, different key → rejected.
        assert!(!state.register("alice", [2u8; 32], [7u8; 32]));
        // Same username, same keys (reconnect) → allowed.
        assert!(state.register("alice", key, [7u8; 32]));
    }

    #[test]
    fn key_unique_per_username() {
        let state =
            ServerState::new(Duration::from_secs(3600), Path::new("/tmp/echat-test-d")).unwrap();
        let key = [1u8; 32];
        assert!(state.register("alice", key, [7u8; 32]));
        // Same key, different username → rejected.
        assert!(!state.register("bob", key, [8u8; 32]));
    }

    #[test]
    fn resolve_key_to_username() {
        let state =
            ServerState::new(Duration::from_secs(3600), Path::new("/tmp/echat-test-e")).unwrap();
        let key = [1u8; 32];
        state.register("alice", key, [7u8; 32]);
        assert_eq!(state.resolve(&key).as_deref(), Some("alice"));
        assert_eq!(state.resolve(&[9u8; 32]), None);
    }

    #[tokio::test]
    async fn rotate_moves_the_queue_and_rejects_a_bad_signature() {
        use ed25519_dalek::SigningKey;
        use signet_common::rotate;

        let dir = std::env::temp_dir().join(format!("echat-test-rot-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = ServerState::new(Duration::from_secs(3600), &dir).unwrap();
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let old_sign = signing.verifying_key().to_bytes();
        let old_public = [1u8; 32];
        state.register("alice", old_public, old_sign);
        assert!(state.enqueue(&old_public, env("m1", old_public)).await);

        let new_public = [2u8; 32];
        let new_sign = [3u8; 32];
        let sig = rotate::sign(
            &signing,
            "alice",
            &old_public,
            &old_sign,
            &new_public,
            &new_sign,
        );
        assert!(state
            .rotate(old_public, new_public, new_sign, [0u8; 64])
            .is_err());
        assert_eq!(state.pending_messages(&old_public).len(), 1);

        state.rotate(old_public, new_public, new_sign, sig).unwrap();
        assert!(state.lookup("alice").unwrap().public_key == new_public);
        assert_eq!(state.pending_messages(&new_public).len(), 1);
        assert_eq!(state.pending_messages(&old_public).len(), 0);
        assert!(state.by_key.get(&old_public).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn queue_is_still_there_after_restart() {
        let dir = std::env::temp_dir().join(format!("echat-test-queue-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let bob = [4u8; 32];
        {
            let state = ServerState::new(Duration::from_secs(3600), &dir).unwrap();
            state.register("bob", bob, [5u8; 32]);
            assert!(state.enqueue(&bob, env("kept", bob)).await);
        }
        let state = ServerState::new(Duration::from_secs(3600), &dir).unwrap();
        let pending = state.pending_messages(&bob);
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].id, "kept");
        state.ack(&bob, "kept");
        let state = ServerState::new(Duration::from_secs(3600), &dir).unwrap();
        assert!(state.pending_messages(&bob).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn registration_requires_both_private_keys() {
        use ed25519_dalek::SigningKey;

        let dir = std::env::temp_dir().join(format!("echat-test-enroll-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = ServerState::new(Duration::from_secs(60), &dir).unwrap();
        let signing = SigningKey::from_bytes(&[8u8; 32]);
        let signing_public = signing.verifying_key().to_bytes();
        let mailbox = enroll::new_challenge_key();
        let public_key = mailbox.public_key().to_bytes();
        let nonce = [3u8; 32];
        let (box_nonce, ciphertext) =
            enroll::seal_challenge(&mailbox, &state.challenge_public(), &nonce).unwrap();
        let signature = enroll::sign(&signing, "alice", &public_key, &signing_public, &nonce, "");
        state
            .accept_proof(
                "alice",
                public_key,
                signing_public,
                &nonce,
                &box_nonce,
                &ciphertext,
                &signature,
            )
            .unwrap();
        assert_eq!(state.lookup("alice").unwrap().public_key, public_key);

        let bad = signature;
        let mut wrong = bad;
        wrong[0] ^= 1;
        assert!(state
            .accept_proof(
                "bob",
                public_key,
                signing_public,
                &nonce,
                &box_nonce,
                &ciphertext,
                &wrong,
            )
            .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn publish_adds_a_proved_device_and_moves_one_queue() {
        use ed25519_dalek::SigningKey;
        use signet_common::account::{self, AccountDoc};

        let dir = std::env::temp_dir().join(format!("signet-test-devices-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let state = ServerState::new(Duration::from_secs(3600), &dir).unwrap();
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        let sign_pub = signing.verifying_key().to_bytes();
        let main = [1u8; 32];
        let extra = [2u8; 32];
        state.register("alice", main, sign_pub);
        assert!(state.enqueue(&main, env("kept", main)).await);

        let doc = AccountDoc {
            epoch: 2,
            signing_key: sign_pub,
            devices: vec![main, extra],
        };
        let sig = account::sign(&signing, &doc);
        assert!(state
            .publish(main, 2, sign_pub, vec![extra, main], sig)
            .unwrap_err()
            .contains("proved"));
        state.note_proof(extra);
        assert_eq!(
            state
                .publish(main, 2, sign_pub, vec![extra, main], sig)
                .unwrap(),
            Some(main)
        );
        assert_eq!(state.resolve(&extra).as_deref(), Some("alice"));

        state.register("bob", [3u8; 32], [4u8; 32]);
        state.note_proof([3u8; 32]);
        let stolen = AccountDoc {
            epoch: 3,
            signing_key: sign_pub,
            devices: vec![main, extra, [3u8; 32]],
        };
        let stolen_sig = account::sign(&signing, &stolen);
        assert!(state
            .publish(main, 3, sign_pub, stolen.devices, stolen_sig)
            .is_err());

        let replacement = [8u8; 32];
        state.note_proof(replacement);
        let moved = AccountDoc {
            epoch: 3,
            signing_key: sign_pub,
            devices: vec![extra, replacement],
        };
        let moved_sig = account::sign(&signing, &moved);
        assert_eq!(
            state
                .publish(main, 3, sign_pub, moved.devices, moved_sig)
                .unwrap(),
            Some(replacement)
        );
        assert_eq!(state.pending_messages(&replacement).len(), 1);
        assert!(state.pending_messages(&main).is_empty());
        assert!(state.resolve(&main).is_none());
        assert_eq!(state.resolve(&extra).as_deref(), Some("alice"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
