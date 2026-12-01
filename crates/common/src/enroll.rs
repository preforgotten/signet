//! Proof that a registrant holds both private keys.
//!
//! The signing key signs a statement that includes a fresh nonce from the
//! relay. The mailbox key seals that same nonce to the relay's challenge
//! key. An invite, when the relay requires one, is inside the statement, so
//! a signature made for a different invite does not verify.

use crypto_box::{PublicKey, SecretKey};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;

use crate::crypto::{self, SealedMessage};

const DOMAIN: &[u8] = b"signet.register.v0";

/// A new X25519 key for opening registration seals.
pub fn new_challenge_key() -> SecretKey {
    SecretKey::generate(&mut OsRng)
}

/// A fresh challenge nonce.
pub fn fresh_nonce() -> [u8; 32] {
    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    nonce
}

/// Bytes covered by a registration signature.
pub fn statement(
    username: &str,
    mailbox: &[u8; 32],
    signing: &[u8; 32],
    nonce: &[u8; 32],
    invite: &str,
) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(DOMAIN.len() + 1 + 32 + 4 + username.len() + 64 + 4 + invite.len());
    out.extend_from_slice(DOMAIN);
    out.push(0);
    out.extend_from_slice(nonce);
    push_str(&mut out, username);
    out.extend_from_slice(mailbox);
    out.extend_from_slice(signing);
    push_str(&mut out, invite);
    out
}

fn push_str(out: &mut Vec<u8>, value: &str) {
    let len = value.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(value.as_bytes());
}

/// Sign a registration challenge.
pub fn sign(
    signing_key: &SigningKey,
    username: &str,
    mailbox: &[u8; 32],
    signing: &[u8; 32],
    nonce: &[u8; 32],
    invite: &str,
) -> [u8; 64] {
    signing_key
        .sign(&statement(username, mailbox, signing, nonce, invite))
        .to_bytes()
}

/// Check a registration signature against the claimed signing key.
pub fn verify(
    signing: &[u8; 32],
    signature: &[u8; 64],
    username: &str,
    mailbox: &[u8; 32],
    nonce: &[u8; 32],
    invite: &str,
) -> bool {
    let Ok(verifying) = VerifyingKey::from_bytes(signing) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    verifying
        .verify(&statement(username, mailbox, signing, nonce, invite), &sig)
        .is_ok()
}

/// Seal the challenge nonce to the relay's challenge key.
pub fn seal_challenge(
    mailbox: &SecretKey,
    challenge_public: &[u8; 32],
    nonce: &[u8; 32],
) -> Result<([u8; 24], Vec<u8>), crypto_box::aead::Error> {
    let sealed = crypto::seal(nonce, &PublicKey::from(*challenge_public), mailbox)?;
    Ok((sealed.nonce, sealed.ciphertext))
}

/// Open a sealed challenge. `Some` only when the plaintext is 32 bytes.
pub fn open_challenge(
    mailbox_public: &[u8; 32],
    challenge_secret: &SecretKey,
    box_nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Option<[u8; 32]> {
    let sealed = SealedMessage {
        sender_pk: *mailbox_public,
        nonce: *box_nonce,
        ciphertext: ciphertext.to_vec(),
    };
    let plain = crypto::open(&sealed, challenge_secret).ok()?;
    if plain.len() != 32 {
        return None;
    }
    let mut nonce = [0u8; 32];
    nonce.copy_from_slice(&plain);
    Some(nonce)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_binds_the_invite_and_the_nonce() {
        let signing = SigningKey::from_bytes(&[4u8; 32]);
        let signing_public = signing.verifying_key().to_bytes();
        let mailbox = [9u8; 32];
        let nonce = [1u8; 32];
        let sig = sign(
            &signing,
            "alice",
            &mailbox,
            &signing_public,
            &nonce,
            "friends",
        );
        assert!(verify(
            &signing_public,
            &sig,
            "alice",
            &mailbox,
            &nonce,
            "friends"
        ));
        assert!(!verify(
            &signing_public,
            &sig,
            "alice",
            &mailbox,
            &nonce,
            ""
        ));
        let mut other = nonce;
        other[0] ^= 1;
        assert!(!verify(
            &signing_public,
            &sig,
            "alice",
            &mailbox,
            &other,
            "friends"
        ));
    }

    #[test]
    fn mailbox_key_opens_the_sealed_nonce() {
        let mailbox = SecretKey::generate(&mut OsRng);
        let challenge = SecretKey::generate(&mut OsRng);
        let nonce = fresh_nonce();
        let (box_nonce, ciphertext) =
            seal_challenge(&mailbox, &challenge.public_key().to_bytes(), &nonce).unwrap();
        let opened = open_challenge(
            &mailbox.public_key().to_bytes(),
            &challenge,
            &box_nonce,
            &ciphertext,
        );
        assert_eq!(opened, Some(nonce));
        assert!(open_challenge(&[0u8; 32], &challenge, &box_nonce, &ciphertext).is_none());
    }
}
