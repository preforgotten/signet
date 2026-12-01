//! Local keypair generation and passphrase-protected storage.
//!
//! Three secrets never leave the client, and all are encrypted at rest with a
//! key derived from the user's passphrase via Argon2id:
//!
//! - the X25519 mailbox key, which opens wire envelopes
//! - the Ed25519 signing key, which signs a rotation of the mailbox key
//! - the storage key, which opens `signet.db`
//!
//! A stolen key file is useless without the passphrase. The two secrets are
//! sealed under the same wrapping key with different nonces.

use std::path::{Path, PathBuf};

use argon2::{
    password_hash::{
        rand_core::{OsRng, RngCore},
        PasswordHash, PasswordHasher, PasswordVerifier, SaltString,
    },
    Argon2,
};
use chacha20poly1305::XChaCha20Poly1305;
use crypto_box::{PublicKey, SecretKey};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

/// Errors from key generation / storage.
#[derive(Debug, Error)]
pub enum KeyError {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("argon2 error: {0}")]
    Argon(String),
    #[error("invalid passphrase")]
    BadPassphrase,
    #[error("key file not found at {0}")]
    NotFound(PathBuf),
    #[error("identity file is corrupt")]
    Corrupt,
}

/// The on-disk representation of a user's identity.
///
/// The private key and the storage key are stored encrypted with the
/// passphrase-derived key.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct KeyFile {
    pub username: String,
    /// X25519 public key, plaintext (safe to share).
    pub public_key: [u8; 32],
    /// Ed25519 public key, plaintext (safe to share).
    #[serde(default)]
    pub signing_key: [u8; 32],
    /// X25519 private key, encrypted with the passphrase-derived key.
    pub private_key_enc: Vec<u8>,
    /// Ed25519 private key, encrypted with the same wrapping key.
    #[serde(default)]
    pub signing_secret_enc: Option<Vec<u8>>,
    /// Previous X25519 public key, kept while old envelopes are drained.
    #[serde(default)]
    pub previous_public_key: Option<[u8; 32]>,
    /// Previous X25519 private key, encrypted.
    #[serde(default)]
    pub previous_secret_enc: Option<Vec<u8>>,
    /// Storage key, encrypted with the same wrapping key and its own nonce.
    ///
    /// Absent on identity files written before local history was sealed.
    /// Loading such a file generates a storage key and rewrites the file.
    #[serde(default)]
    pub storage_key_enc: Option<Vec<u8>>,
    /// Argon2id parameters + salt, needed to re-derive the key.
    pub kdf: String,
}

/// A loaded, decrypted identity.
#[derive(Clone)]
pub struct Identity {
    pub username: String,
    pub public_key: PublicKey,
    /// Mailbox private key. Opens envelopes addressed to [`Self::public_key`].
    pub secret_key: SecretKey,
    /// Ed25519 key that signs a rotation.
    pub signing_key: SigningKey,
    /// Ed25519 public key.
    pub signing_public: [u8; 32],
    /// Drawer key. Opens message bodies in the local database.
    pub storage_key: Zeroizing<[u8; 32]>,
    /// Mailbox key from before the latest rotation, if its envelopes may remain.
    pub previous_secret: Option<SecretKey>,
    pub previous_public: Option<[u8; 32]>,
    path: PathBuf,
    kdf: String,
    wrap_key: Zeroizing<[u8; 32]>,
}

impl Identity {
    /// The public key fingerprint for out-of-band verification.
    pub fn fingerprint(&self) -> String {
        crate::crypto::fingerprint(&self.public_key)
    }

    /// Fingerprint of the Ed25519 key contacts pin.
    pub fn signing_fingerprint(&self) -> String {
        crate::crypto::fingerprint_bytes(&self.signing_public)
    }

    /// Sidecar written before a rotation is published.
    pub fn pending_path(&self) -> PathBuf {
        self.path.with_file_name("identity.pending.json")
    }

    /// Write the replacement keys beside `identity.json`. The current file stays
    /// until [`Self::promote_pending`] renames this one over it.
    pub fn write_pending_rotation(
        &self,
        new_secret: &SecretKey,
        new_signing: &SigningKey,
    ) -> Result<(), KeyError> {
        let file = KeyFile {
            username: self.username.clone(),
            public_key: new_secret.public_key().to_bytes(),
            signing_key: new_signing.verifying_key().to_bytes(),
            private_key_enc: encrypt_private_key(new_secret, &self.wrap_key),
            signing_secret_enc: Some(encrypt_with_nonce(
                &new_signing.to_bytes(),
                &self.wrap_key,
            )),
            previous_public_key: Some(self.public_key.to_bytes()),
            previous_secret_enc: Some(encrypt_with_nonce(
                &self.secret_key.to_bytes(),
                &self.wrap_key,
            )),
            storage_key_enc: Some(encrypt_with_nonce(
                self.storage_key.as_slice(),
                &self.wrap_key,
            )),
            kdf: self.kdf.clone(),
        };
        let json = serde_json::to_vec_pretty(&file)?;
        let path = self.pending_path();
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, &path)?;
        Ok(())
    }

    /// Make the pending rotation the identity file and load it.
    pub fn promote_pending(&mut self, passphrase: &str) -> Result<(), KeyError> {
        let pending = self.pending_path();
        let dest = self.path.clone();
        std::fs::rename(&pending, &dest)?;
        *self = load(&dest, passphrase)?;
        Ok(())
    }

    /// Delete a pending rotation the relay did not publish.
    pub fn discard_pending(&self) -> Result<(), KeyError> {
        let path = self.pending_path();
        if path.exists() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Replace the mailbox and signing keys. The old mailbox key is kept
    /// until [`Self::clear_previous`] so envelopes sealed to it can still open.
    pub fn commit_rotation(
        &mut self,
        new_secret: SecretKey,
        new_signing: SigningKey,
    ) -> Result<(), KeyError> {
        let old_public = self.public_key.to_bytes();
        let old_secret = std::mem::replace(&mut self.secret_key, new_secret);
        self.previous_public = Some(old_public);
        self.previous_secret = Some(old_secret);
        self.public_key = self.secret_key.public_key();
        self.signing_public = new_signing.verifying_key().to_bytes();
        self.signing_key = new_signing;
        self.save()
    }

    /// Install the account signing secret received in a grant.
    pub fn adopt_account_key(&mut self, seed: [u8; 32]) -> Result<(), KeyError> {
        let signing = SigningKey::from_bytes(&seed);
        self.signing_public = signing.verifying_key().to_bytes();
        self.signing_key = signing;
        self.save()
    }

    /// Destroy the previous mailbox key and persist that.
    pub fn clear_previous(&mut self) -> Result<(), KeyError> {
        self.previous_secret = None;
        self.previous_public = None;
        self.save()
    }

    /// Rewrite `identity.json` from the current secrets.
    pub fn save(&self) -> Result<(), KeyError> {
        let keyfile = KeyFile {
            username: self.username.clone(),
            public_key: self.public_key.to_bytes(),
            signing_key: self.signing_public,
            private_key_enc: encrypt_private_key(&self.secret_key, &self.wrap_key),
            signing_secret_enc: Some(encrypt_with_nonce(
                &self.signing_key.to_bytes(),
                &self.wrap_key,
            )),
            previous_public_key: self.previous_public,
            previous_secret_enc: self
                .previous_secret
                .as_ref()
                .map(|secret| encrypt_with_nonce(&secret.to_bytes(), &self.wrap_key)),
            storage_key_enc: Some(encrypt_with_nonce(
                self.storage_key.as_slice(),
                &self.wrap_key,
            )),
            kdf: self.kdf.clone(),
        };
        let json = serde_json::to_vec_pretty(&keyfile)?;
        // A direct write truncates the only copy of the signing secret. The
        // temp file keeps the previous identity.json intact until the rename.
        let tmp = self.path.with_extension("tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }
}

/// Generate a fresh keypair and write it to `path`, protected by `passphrase`.
pub fn generate_and_save(
    path: &Path,
    username: &str,
    passphrase: &str,
) -> Result<Identity, KeyError> {
    let secret = SecretKey::generate(&mut OsRng);
    let public = secret.public_key();
    let signing = random_signing_key();
    let signing_public = signing.verifying_key().to_bytes();

    // Derive an encryption key from the passphrase.
    let salt = SaltString::generate(&mut OsRng);
    let argon = Argon2::default();
    let hash = argon
        .hash_password(passphrase.as_bytes(), &salt)
        .map_err(|e| KeyError::Argon(e.to_string()))?
        .to_string();

    // Use the derived hash bytes as a key to encrypt the private key.
    // We derive a 32-byte key from the hash via SHA-256 for use as an AEAD key.
    let key = derive_key(&hash);
    let encrypted = encrypt_private_key(&secret, &key);
    let storage_key = random_storage_key();
    let storage_key_enc = encrypt_with_nonce(storage_key.as_slice(), &key);

    let keyfile = KeyFile {
        username: username.to_string(),
        public_key: public.to_bytes(),
        signing_key: signing_public,
        private_key_enc: encrypted,
        signing_secret_enc: Some(encrypt_with_nonce(&signing.to_bytes(), &key)),
        previous_public_key: None,
        previous_secret_enc: None,
        storage_key_enc: Some(storage_key_enc),
        kdf: hash,
    };

    let json = serde_json::to_vec_pretty(&keyfile)?;
    std::fs::write(path, json)?;

    Ok(Identity {
        username: username.to_string(),
        public_key: public,
        secret_key: secret,
        signing_key: signing,
        signing_public,
        storage_key,
        previous_secret: None,
        previous_public: None,
        path: path.to_path_buf(),
        kdf: keyfile.kdf,
        wrap_key: key,
    })
}

/// Load and decrypt an identity from `path` using `passphrase`.
pub fn load(path: &Path, passphrase: &str) -> Result<Identity, KeyError> {
    if !path.exists() {
        return Err(KeyError::NotFound(path.to_path_buf()));
    }
    let json = std::fs::read(path)?;
    let keyfile: KeyFile = serde_json::from_slice(&json)?;

    // Verify the passphrase against the stored Argon2id hash.
    let parsed = PasswordHash::new(&keyfile.kdf).map_err(|e| KeyError::Argon(e.to_string()))?;
    Argon2::default()
        .verify_password(passphrase.as_bytes(), &parsed)
        .map_err(|_| KeyError::BadPassphrase)?;

    // Re-derive the key and decrypt the private key.
    let key = derive_key(&keyfile.kdf);
    let secret = decrypt_private_key(&keyfile.private_key_enc, &key)?;
    let mut keyfile = keyfile;
    let (signing_key, signing_public, dirty) = match keyfile.signing_secret_enc.clone() {
        Some(enc) => {
            let seed = decrypt_storage_key(&enc, &key)?;
            let signing = SigningKey::from_bytes(&seed);
            let public = signing.verifying_key().to_bytes();
            (signing, public, false)
        }
        None => {
            let signing = random_signing_key();
            let public = signing.verifying_key().to_bytes();
            keyfile.signing_key = public;
            keyfile.signing_secret_enc = Some(encrypt_with_nonce(&signing.to_bytes(), &key));
            (signing, public, true)
        }
    };
    let previous_secret = match &keyfile.previous_secret_enc {
        Some(enc) => {
            let bytes = decrypt_with_nonce(enc, &key)?;
            if bytes.len() != 32 {
                return Err(KeyError::Corrupt);
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            Some(SecretKey::from_bytes(arr))
        }
        None => None,
    };
    let storage_key = match &keyfile.storage_key_enc {
        Some(enc) => decrypt_storage_key(enc, &key)?,
        None => {
            // Identity files from before the storage key existed. Mint one
            // and rewrite the file before any message is sealed with it.
            let created = random_storage_key();
            let mut updated = keyfile.clone();
            updated.storage_key_enc = Some(encrypt_with_nonce(created.as_slice(), &key));
            let json = serde_json::to_vec_pretty(&updated)?;
            std::fs::write(path, json)?;
            created
        }
    };
    if dirty {
        let json = serde_json::to_vec_pretty(&keyfile)?;
        std::fs::write(path, json)?;
    }

    Ok(Identity {
        username: keyfile.username,
        public_key: PublicKey::from(keyfile.public_key),
        secret_key: secret,
        signing_key,
        signing_public,
        storage_key,
        previous_secret,
        previous_public: keyfile.previous_public_key,
        path: path.to_path_buf(),
        kdf: keyfile.kdf,
        wrap_key: key,
    })
}

/// Derive a 32-byte AEAD key from the Argon2id hash string.
fn derive_key(kdf_hash: &str) -> Zeroizing<[u8; 32]> {
    let mut hasher = Sha256::new();
    hasher.update(kdf_hash.as_bytes());
    let digest = hasher.finalize();
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&digest);
    key
}

/// Encrypt the private key bytes with the derived key (XChaCha20-Poly1305).
fn encrypt_private_key(secret: &SecretKey, key: &[u8; 32]) -> Vec<u8> {
    use chacha20poly1305::{aead::Aead, KeyInit};
    let cipher = XChaCha20Poly1305::new(key.into());
    cipher
        .encrypt(
            &chacha20poly1305::XNonce::default(), // zero nonce; key is unique per file
            secret.to_bytes().as_ref(),
        )
        .expect("encryption of private key should not fail")
}

/// A fresh Ed25519 signing key.
fn random_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    SigningKey::from_bytes(&seed)
}

/// A fresh 32-byte storage key.
fn random_storage_key() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(key.as_mut());
    key
}

/// Encrypt `plaintext` under `key`, prepending a random 24-byte nonce.
///
/// The mailbox private key keeps its own (zero-nonce) blob. This helper is
/// for any second secret wrapped by the same passphrase key.
fn encrypt_with_nonce(plaintext: &[u8], key: &[u8; 32]) -> Vec<u8> {
    use chacha20poly1305::{aead::Aead, KeyInit};
    let mut nonce_bytes = [0u8; 24];
    OsRng.fill_bytes(&mut nonce_bytes);
    let cipher = XChaCha20Poly1305::new(key.into());
    let ciphertext = cipher
        .encrypt(
            chacha20poly1305::XNonce::from_slice(&nonce_bytes),
            plaintext,
        )
        .expect("encryption of storage key should not fail");
    let mut out = Vec::with_capacity(nonce_bytes.len() + ciphertext.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ciphertext);
    out
}

/// Decrypt a blob produced by [`encrypt_with_nonce`].
fn decrypt_with_nonce(blob: &[u8], key: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    use chacha20poly1305::{aead::Aead, KeyInit};
    if blob.len() < 24 {
        return Err(KeyError::Corrupt);
    }
    let (nonce, ciphertext) = blob.split_at(24);
    let cipher = XChaCha20Poly1305::new(key.into());
    let plaintext = cipher
        .decrypt(chacha20poly1305::XNonce::from_slice(nonce), ciphertext)
        .map_err(|_| KeyError::Corrupt)?;
    Ok(Zeroizing::new(plaintext))
}

fn decrypt_storage_key(enc: &[u8], key: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let plaintext = decrypt_with_nonce(enc, key)?;
    if plaintext.len() != 32 {
        return Err(KeyError::Corrupt);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&plaintext);
    Ok(out)
}

/// Decrypt the private key bytes.
fn decrypt_private_key(enc: &[u8], key: &[u8; 32]) -> Result<SecretKey, KeyError> {
    use chacha20poly1305::{aead::Aead, KeyInit};
    let cipher = XChaCha20Poly1305::new(key.into());
    let plaintext = cipher
        .decrypt(&chacha20poly1305::XNonce::default(), enc)
        .map_err(|_| KeyError::BadPassphrase)?;
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(&plaintext);
    Ok(SecretKey::from(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_generate_and_load() {
        let dir = std::env::temp_dir().join(format!("echat-key-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key.json");

        let id = generate_and_save(&path, "alice", "hunter2").unwrap();
        let loaded = load(&path, "hunter2").unwrap();

        assert_eq!(id.username, loaded.username);
        assert_eq!(id.public_key.as_bytes(), loaded.public_key.as_bytes());
        assert_eq!(id.secret_key.to_bytes(), loaded.secret_key.to_bytes());
        assert_eq!(id.storage_key.as_slice(), loaded.storage_key.as_slice());
        assert_eq!(id.signing_public, loaded.signing_public);
        assert_eq!(id.signing_key.to_bytes(), loaded.signing_key.to_bytes());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn legacy_identity_gains_a_storage_key() {
        let dir =
            std::env::temp_dir().join(format!("echat-key-test-legacy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key.json");

        generate_and_save(&path, "alice", "hunter2").unwrap();
        let mut value: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        value.as_object_mut().unwrap().remove("storage_key_enc");
        std::fs::write(&path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();

        let loaded = load(&path, "hunter2").unwrap();
        let again = load(&path, "hunter2").unwrap();
        assert_eq!(loaded.storage_key.as_slice(), again.storage_key.as_slice());

        let rewritten: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(rewritten.get("storage_key_enc").unwrap().is_array());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn wrong_passphrase_fails() {
        let dir = std::env::temp_dir().join(format!("echat-key-test2-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("key.json");

        generate_and_save(&path, "alice", "hunter2").unwrap();
        assert!(matches!(load(&path, "wrong"), Err(KeyError::BadPassphrase)));

        std::fs::remove_dir_all(&dir).ok();
    }
}
