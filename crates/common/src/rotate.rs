//! The signed statement that replaces a mailbox key.
//!
//! X25519 cannot sign. The Ed25519 key published at registration signs the
//! replacement. The statement binds the username and both the old and new
//! key pairs, so a signature cannot be moved onto another account.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

const DOMAIN: &[u8] = b"signet.rotate.v0";

/// Bytes covered by a rotation signature.
pub fn statement(
    username: &str,
    old_public: &[u8; 32],
    old_signing: &[u8; 32],
    new_public: &[u8; 32],
    new_signing: &[u8; 32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + 4 + username.len() + 32 * 4);
    out.extend_from_slice(DOMAIN);
    out.push(0);
    let len = username.len() as u32;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(username.as_bytes());
    out.extend_from_slice(old_public);
    out.extend_from_slice(old_signing);
    out.extend_from_slice(new_public);
    out.extend_from_slice(new_signing);
    out
}

/// Sign a rotation with the current Ed25519 key.
pub fn sign(
    signing_key: &SigningKey,
    username: &str,
    old_public: &[u8; 32],
    old_signing: &[u8; 32],
    new_public: &[u8; 32],
    new_signing: &[u8; 32],
) -> [u8; 64] {
    let msg = statement(
        username,
        old_public,
        old_signing,
        new_public,
        new_signing,
    );
    signing_key.sign(&msg).to_bytes()
}

/// Verify a rotation against the previous Ed25519 key.
pub fn verify(
    old_signing: &[u8; 32],
    signature: &[u8; 64],
    username: &str,
    old_public: &[u8; 32],
    new_public: &[u8; 32],
    new_signing: &[u8; 32],
) -> bool {
    let Ok(verifying) = VerifyingKey::from_bytes(old_signing) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    verifying
        .verify(
            &statement(
                username,
                old_public,
                old_signing,
                new_public,
                new_signing,
            ),
            &sig,
        )
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_reject_a_swap() {
        let mut seed = [7u8; 32];
        seed[0] = 1;
        let signing = SigningKey::from_bytes(&seed);
        let old_sign = signing.verifying_key().to_bytes();
        let old_public = [2u8; 32];
        let new_public = [3u8; 32];
        let new_sign = [4u8; 32];
        let sig = sign(
            &signing,
            "alice",
            &old_public,
            &old_sign,
            &new_public,
            &new_sign,
        );
        assert!(verify(
            &old_sign,
            &sig,
            "alice",
            &old_public,
            &new_public,
            &new_sign,
        ));
        assert!(!verify(
            &old_sign,
            &sig,
            "bob",
            &old_public,
            &new_public,
            &new_sign,
        ));
    }
}
