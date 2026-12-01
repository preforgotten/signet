//! Local message store backed by SQLite.
//!
//! All conversations are persisted locally so the server doesn't need to
//! remember history. Message bodies are sealed under the storage key before
//! they are written. The mailbox private key and the storage key both live
//! in the identity file, wrapped by the passphrase.
//!
//! The **public key is the identity**: messages are stored by the sender's
//! and recipient's public keys (hex-encoded). Usernames are resolved via a
//! local `contacts` table (key -> username) purely for display.

use std::path::Path;
use std::sync::Mutex;

use anyhow::{Context, Result};
use rusqlite::Connection;
use zeroize::Zeroizing;

use signet_common::crypto;

/// Encode a 32-byte public key as a hex string for storage.
pub fn key_hex(key: &[u8; 32]) -> String {
    key.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn parse_key(hex_key: &str) -> Result<[u8; 32]> {
    if hex_key.len() != 64 {
        anyhow::bail!("bad key in pin store");
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] =
            u8::from_str_radix(&hex_key[i * 2..i * 2 + 2], 16).context("bad key in pin store")?;
    }
    Ok(out)
}

/// A single stored message. `from`/`to` are hex-encoded public keys.
#[derive(Debug, Clone)]
pub struct StoredMessage {
    pub from: String,
    pub to: String,
    pub body: String,
    pub created_at: u64,
    /// true if we sent it, false if we received it.
    pub outgoing: bool,
}

/// A conversation with one other user (identified by their public key),
/// derived from local history.
#[derive(Debug, Clone)]
pub struct Conversation {
    /// The other user's public key (hex).
    pub partner_key: String,
    /// The most recent message body.
    pub last_body: String,
    /// Timestamp of the most recent message.
    pub last_at: u64,
    /// Total number of messages in the conversation.
    pub count: u64,
}

/// Shown when a stored body cannot be opened with this storage key.
const UNREADABLE: &str = "[unable to decrypt]";

fn ensure_pin_epoch(conn: &Connection) -> Result<()> {
    let mut stmt = conn
        .prepare("PRAGMA table_info(pins)")
        .context("inspect pins")?;
    let names = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .context("read pins columns")?;
    let mut has_epoch = false;
    for name in names {
        if name.context("read pins column")? == "epoch" {
            has_epoch = true;
        }
    }
    if !has_epoch {
        conn.execute(
            "ALTER TABLE pins ADD COLUMN epoch INTEGER NOT NULL DEFAULT 0",
            [],
        )
        .context("add pin epoch")?;
    }
    Ok(())
}



/// The local message store.
pub struct Store {
    conn: Mutex<Connection>,
    storage_key: Zeroizing<[u8; 32]>,
}

impl Store {
    /// Open (creating if needed) the SQLite store at `path`.
    ///
    /// `storage_key` seals every body. Existing plaintext rows, from before
    /// local history was sealed, are sealed with it on this open.
    pub fn open(path: &Path, storage_key: &[u8; 32]) -> Result<Self> {
        let conn = Connection::open(path).context("open local store")?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS messages (
                id TEXT PRIMARY KEY,
                from_key TEXT NOT NULL,
                to_key TEXT NOT NULL,
                body TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                outgoing INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS contacts (
                key TEXT PRIMARY KEY,
                username TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pins (
                username TEXT PRIMARY KEY,
                public_key TEXT NOT NULL,
                signing_key TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pin_devices (
                username TEXT NOT NULL,
                public_key TEXT NOT NULL,
                PRIMARY KEY (username, public_key)
            );",
        )
        .context("create tables")?;
        ensure_pin_epoch(&conn)?;
        seal_legacy_bodies(&conn, storage_key)?;
        Ok(Self {
            conn: Mutex::new(conn),
            storage_key: Zeroizing::new(*storage_key),
        })
    }

    /// Save an outgoing message. `from`/`to` are hex-encoded keys.
    pub fn save_outgoing(&self, from: &str, to: &str, body: &str) -> Result<()> {
        let id = uuid::Uuid::new_v4().to_string();
        let now = chrono::Utc::now().timestamp_millis() as u64;
        let stored = seal_body(body, &self.storage_key)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO messages (id, from_key, to_key, body, created_at, outgoing)
             VALUES (?1, ?2, ?3, ?4, ?5, 1)",
            rusqlite::params![id, from, to, stored, now],
        )
        .context("save outgoing message")?;
        Ok(())
    }

    /// Save an incoming message (dedup by id). `from`/`to` are hex keys.
    pub fn save_incoming(
        &self,
        id: &str,
        from: &str,
        to: &str,
        body: &str,
        created_at: u64,
    ) -> Result<bool> {
        let stored = seal_body(body, &self.storage_key)?;
        let conn = self.conn.lock().unwrap();
        let inserted = conn
            .execute(
                "INSERT OR IGNORE INTO messages (id, from_key, to_key, body, created_at, outgoing)
                 VALUES (?1, ?2, ?3, ?4, ?5, 0)",
                rusqlite::params![id, from, to, stored, created_at],
            )
            .context("save incoming message")?;
        Ok(inserted > 0)
    }

    /// Remember the username for a key (for display). Upsert.
    pub fn set_contact(&self, key: &str, username: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO contacts (key, username) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET username = excluded.username",
            rusqlite::params![key, username],
        )
        .context("save contact")?;
        Ok(())
    }

    /// Resolve a key to its known username, if any.
    pub fn contact_username(&self, key: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT username FROM contacts WHERE key = ?1")
            .context("prepare contact query")?;
        let mut rows = stmt.query_map(rusqlite::params![key], |row| row.get::<_, String>(0))?;
        Ok(rows.next().transpose()?)
    }

    /// The mailbox key, signing key, and epoch pinned for a username, if any.
    pub fn pin(&self, username: &str) -> Result<Option<([u8; 32], [u8; 32], u64)>> {
        let conn = self.conn.lock().unwrap();
        self.pin_locked(&conn, username)
    }

    /// Mailbox keys already confirmed for a username.
    pub fn pinned_devices(&self, username: &str) -> Result<Vec<[u8; 32]>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare("SELECT public_key FROM pin_devices WHERE username = ?1")
            .context("prepare device pin query")?;
        let rows = stmt.query_map(rusqlite::params![username], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(parse_key(&row.context("read device pin")?)?);
        }
        if out.is_empty() {
            if let Some((public, _, _)) = self.pin_locked(&conn, username)? {
                out.push(public);
            }
        }
        Ok(out)
    }

    fn pin_locked(
        &self,
        conn: &rusqlite::Connection,
        username: &str,
    ) -> Result<Option<([u8; 32], [u8; 32], u64)>> {
        let mut stmt = conn
            .prepare("SELECT public_key, signing_key, epoch FROM pins WHERE username = ?1")
            .context("prepare pin query")?;
        let mut rows = stmt.query_map(rusqlite::params![username], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, u64>(2)?,
            ))
        })?;
        let Some(row) = rows.next() else {
            return Ok(None);
        };
        let (public_hex, signing_hex, epoch) = row.context("read pin")?;
        Ok(Some((
            parse_key(&public_hex)?,
            parse_key(&signing_hex)?,
            epoch,
        )))
    }

    /// Remember the signing key, the epoch, and every confirmed mailbox key.
    pub fn set_pin(
        &self,
        username: &str,
        devices: &[[u8; 32]],
        signing_key: &[u8; 32],
        epoch: u64,
    ) -> Result<()> {
        let Some(first) = devices.first() else {
            anyhow::bail!("cannot pin an empty device list");
        };
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO pins (username, public_key, signing_key, epoch) VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(username) DO UPDATE SET
                public_key = excluded.public_key,
                signing_key = excluded.signing_key,
                epoch = excluded.epoch",
            rusqlite::params![username, key_hex(first), key_hex(signing_key), epoch],
        )
        .context("save pin")?;
        conn.execute(
            "DELETE FROM pin_devices WHERE username = ?1",
            rusqlite::params![username],
        )
        .context("clear device pins")?;
        for device in devices {
            conn.execute(
                "INSERT INTO pin_devices (username, public_key) VALUES (?1, ?2)",
                rusqlite::params![username, key_hex(device)],
            )
            .context("save device pin")?;
        }
        Ok(())
    }

    /// Point local history at a contact's new mailbox key.
    pub fn rebind_partner(&self, old_hex: &str, new_hex: &str, username: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE messages SET from_key = ?1 WHERE from_key = ?2",
            rusqlite::params![new_hex, old_hex],
        )
        .context("rebind sender key")?;
        conn.execute(
            "UPDATE messages SET to_key = ?1 WHERE to_key = ?2",
            rusqlite::params![new_hex, old_hex],
        )
        .context("rebind recipient key")?;
        conn.execute(
            "DELETE FROM contacts WHERE key = ?1",
            rusqlite::params![old_hex],
        )
        .context("drop old contact")?;
        conn.execute(
            "INSERT INTO contacts (key, username) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET username = excluded.username",
            rusqlite::params![new_hex, username],
        )
        .context("save rebound contact")?;
        Ok(())
    }

    /// List recent messages, newest first.
    pub fn recent(&self, limit: usize) -> Result<Vec<StoredMessage>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, from_key, to_key, body, created_at, outgoing
                 FROM messages ORDER BY created_at DESC LIMIT ?1",
            )
            .context("prepare recent query")?;
        let key = self.storage_key.clone();
        let rows = stmt
            .query_map(rusqlite::params![limit as i64], |row| {
                let stored: String = row.get(3)?;
                Ok(StoredMessage {
                    from: row.get(1)?,
                    to: row.get(2)?,
                    body: open_body(&stored, &key),
                    created_at: row.get(4)?,
                    outgoing: row.get::<_, i64>(5)? != 0,
                })
            })
            .context("query recent messages")?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.context("read recent message")?);
        }
        Ok(out)
    }

    /// List messages in a conversation with `partner_key`, oldest first.
    pub fn history(
        &self,
        me_key: &str,
        partner_key: &str,
        limit: usize,
    ) -> Result<Vec<StoredMessage>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT id, from_key, to_key, body, created_at, outgoing
                 FROM messages
                 WHERE (from_key = ?1 AND to_key = ?2)
                    OR (from_key = ?2 AND to_key = ?1)
                 ORDER BY created_at ASC LIMIT ?3",
            )
            .context("prepare history query")?;
        let key = self.storage_key.clone();
        let rows = stmt
            .query_map(
                rusqlite::params![me_key, partner_key, limit as i64],
                |row| {
                    let stored: String = row.get(3)?;
                    Ok(StoredMessage {
                        from: row.get(1)?,
                        to: row.get(2)?,
                        body: open_body(&stored, &key),
                        created_at: row.get(4)?,
                        outgoing: row.get::<_, i64>(5)? != 0,
                    })
                },
            )
            .context("query history")?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.context("read history message")?);
        }
        Ok(out)
    }

    /// List conversations, each grouped by the other user's key, most recent
    /// first.
    ///
    /// A conversation exists only if we've exchanged at least one message
    /// with that user (sending the first message "creates" it). This is a
    /// purely client-side model derived from local history.
    pub fn conversations(&self) -> Result<Vec<Conversation>> {
        use std::collections::HashMap;

        let conn = self.conn.lock().unwrap();
        let mut stmt = conn
            .prepare(
                "SELECT from_key, to_key, body, created_at, outgoing
                 FROM messages ORDER BY created_at ASC",
            )
            .context("prepare conversations query")?;
        let key = self.storage_key.clone();
        let rows = stmt
            .query_map([], |row| {
                let stored: String = row.get(2)?;
                Ok(StoredMessage {
                    from: row.get(0)?,
                    to: row.get(1)?,
                    body: open_body(&stored, &key),
                    created_at: row.get(3)?,
                    outgoing: row.get::<_, i64>(4)? != 0,
                })
            })
            .context("query messages for conversations")?;

        // Group by the other party's key, tracking the latest message + count.
        let mut by_partner: HashMap<String, Conversation> = HashMap::new();
        for r in rows {
            let m = r.context("read conversation message")?;
            let (partner, body) = if m.outgoing {
                (m.to.clone(), m.body.clone())
            } else {
                (m.from.clone(), m.body.clone())
            };
            let conv = by_partner
                .entry(partner.clone())
                .or_insert_with(|| Conversation {
                    partner_key: String::new(),
                    last_body: String::new(),
                    last_at: 0,
                    count: 0,
                });
            conv.partner_key = partner;
            conv.last_body = body;
            conv.last_at = m.created_at;
            conv.count += 1;
        }

        let mut out: Vec<Conversation> = by_partner.into_values().collect();
        out.sort_by_key(|c| std::cmp::Reverse(c.last_at));
        Ok(out)
    }
}

/// Seal a plaintext body for a `messages.body` column.
fn seal_body(body: &str, key: &[u8; 32]) -> Result<String> {
    crypto::seal_storage(body.as_bytes(), key).context("encrypt message for local store")
}

/// Open a stored body. A failure becomes a visible placeholder so one bad
/// row does not hide the rest of the history.
fn open_body(stored: &str, key: &[u8; 32]) -> String {
    match crypto::open_storage(stored, key) {
        Ok(plain) => String::from_utf8(plain.to_vec()).unwrap_or_else(|_| UNREADABLE.to_string()),
        Err(_) => UNREADABLE.to_string(),
    }
}

/// Seal rows written before local history used the storage key.
fn seal_legacy_bodies(conn: &Connection, key: &[u8; 32]) -> Result<()> {
    let mut stmt = conn
        .prepare("SELECT id, body FROM messages")
        .context("prepare legacy message scan")?;
    let rows = stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .context("scan legacy messages")?;
    let mut pending = Vec::new();
    for row in rows {
        let (id, body) = row.context("read legacy message")?;
        if !crypto::is_storage_body(&body) {
            pending.push((id, body));
        }
    }
    drop(stmt);
    for (id, body) in pending {
        let stored = seal_body(&body, key)?;
        conn.execute(
            "UPDATE messages SET body = ?1 WHERE id = ?2",
            rusqlite::params![stored, id],
        )
        .context("seal legacy message")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_holds_ciphertext_and_legacy_rows_are_sealed() {
        let dir = std::env::temp_dir().join(format!("echat-db-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("signet.db");
        let key = [7u8; 32];

        let store = Store::open(&path, &key).unwrap();
        store.save_outgoing("aa", "bb", "hello secret").unwrap();
        drop(store);

        let conn = Connection::open(&path).unwrap();
        let stored: String = conn
            .query_row("SELECT body FROM messages", [], |row| row.get(0))
            .unwrap();
        assert!(stored.starts_with(crypto::STORAGE_PREFIX));
        assert!(!stored.contains("hello secret"));
        conn.execute(
            "INSERT INTO messages (id, from_key, to_key, body, created_at, outgoing)
             VALUES ('legacy', 'bb', 'aa', 'old plaintext', 1, 0)",
            [],
        )
        .unwrap();
        drop(conn);

        let store = Store::open(&path, &key).unwrap();
        let recent = store.recent(10).unwrap();
        let bodies: Vec<&str> = recent.iter().map(|m| m.body.as_str()).collect();
        assert!(bodies.contains(&"hello secret"));
        assert!(bodies.contains(&"old plaintext"));

        let raw = Connection::open(&path).unwrap();
        let mut stmt = raw.prepare("SELECT body FROM messages").unwrap();
        let rows = stmt.query_map([], |row| row.get::<_, String>(0)).unwrap();
        for row in rows {
            let body = row.unwrap();
            assert!(body.starts_with(crypto::STORAGE_PREFIX));
            assert!(!body.contains("old plaintext"));
        }
        drop(stmt);
        drop(raw);

        let wrong = Store::open(&path, &[9u8; 32]).unwrap();
        let hidden = wrong.recent(10).unwrap();
        assert!(hidden.iter().all(|m| m.body == UNREADABLE));

        std::fs::remove_dir_all(&dir).ok();
    }
}
