//! The signed account document: one signing key and the mailbox key of each device.
//!
//! The epoch only increases. A signature is produced by the account signing
//! key that is current before the document is published. When that key
//! changes, the previous key signs the document that names the new one.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

const DOMAIN: &[u8] = b"signet.account.v0";

/// The device list for one username.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountDoc {
    pub epoch: u64,
    pub signing_key: [u8; 32],
    pub devices: Vec<[u8; 32]>,
}

/// Canonical bytes covered by the account signature.
pub fn statement(doc: &AccountDoc) -> Vec<u8> {
    let mut devices = doc.devices.clone();
    devices.sort();
    let mut out = Vec::with_capacity(DOMAIN.len() + 1 + 8 + 32 + 4 + devices.len() * 32);
    out.extend_from_slice(DOMAIN);
    out.push(0);
    out.extend_from_slice(&doc.epoch.to_be_bytes());
    out.extend_from_slice(&doc.signing_key);
    let count = devices.len() as u32;
    out.extend_from_slice(&count.to_be_bytes());
    for device in devices {
        out.extend_from_slice(&device);
    }
    out
}

/// Sign an account document with the current account key.
pub fn sign(signing_key: &SigningKey, doc: &AccountDoc) -> [u8; 64] {
    signing_key.sign(&statement(doc)).to_bytes()
}

/// Verify `signature` under `signer`. `signer` is the key already trusted,
/// which may differ from `doc.signing_key` when the account key is changing.
pub fn verify(signer: &[u8; 32], signature: &[u8; 64], doc: &AccountDoc) -> bool {
    let Ok(verifying) = VerifyingKey::from_bytes(signer) else {
        return false;
    };
    let sig = Signature::from_bytes(signature);
    verifying.verify(&statement(doc), &sig).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_order_does_not_change_the_signature() {
        let signing = SigningKey::from_bytes(&[5u8; 32]);
        let public = signing.verifying_key().to_bytes();
        let mut a = AccountDoc {
            epoch: 2,
            signing_key: public,
            devices: vec![[1u8; 32], [2u8; 32]],
        };
        let sig = sign(&signing, &a);
        a.devices = vec![[2u8; 32], [1u8; 32]];
        assert!(verify(&public, &sig, &a));
        a.epoch = 3;
        assert!(!verify(&public, &sig, &a));
    }
}
