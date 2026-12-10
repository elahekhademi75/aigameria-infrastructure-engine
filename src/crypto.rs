use std::collections::HashMap;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use rand::RngCore;
use zeroize::Zeroizing;

pub const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;

/// Authenticated encryption (AES-256-GCM) with named keys, so keys can be rotated.
/// Blob layout: 12-byte random nonce followed by ciphertext and 16-byte tag.
pub struct Vault {
    active: String,
    keys: HashMap<String, Zeroizing<[u8; KEY_LEN]>>,
}

impl Vault {
    pub fn new(active: &str, keys: Vec<(String, [u8; KEY_LEN])>) -> Result<Self, String> {
        let keys: HashMap<String, Zeroizing<[u8; KEY_LEN]>> = keys
            .into_iter()
            .map(|(id, key)| (id, Zeroizing::new(key)))
            .collect();
        if !keys.contains_key(active) {
            return Err("VAULT_ACTIVE_KEY_ID is not present in VAULT_KEYS".into());
        }
        Ok(Self {
            active: active.to_string(),
            keys,
        })
    }

    pub fn active_key_id(&self) -> &str {
        &self.active
    }

    fn cipher(&self, key_id: &str) -> Result<Aes256Gcm, String> {
        let key = self
            .keys
            .get(key_id)
            .ok_or_else(|| format!("unknown vault key id {key_id}"))?;
        Aes256Gcm::new_from_slice(key.as_slice()).map_err(|_| "invalid vault key".to_string())
    }

    /// Encrypts with the active key. Returns the blob and the id of the key used.
    pub fn seal(&self, plaintext: &[u8], aad: &[u8]) -> Result<(Vec<u8>, String), String> {
        let cipher = self.cipher(&self.active)?;
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .map_err(|_| "encryption failed".to_string())?;
        let mut blob = Vec::with_capacity(NONCE_LEN + ciphertext.len());
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);
        Ok((blob, self.active.clone()))
    }

    pub fn open(
        &self,
        key_id: &str,
        blob: &[u8],
        aad: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, String> {
        if blob.len() <= NONCE_LEN {
            return Err("ciphertext is too short".into());
        }
        let (nonce, ciphertext) = blob.split_at(NONCE_LEN);
        let cipher = self.cipher(key_id)?;
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| "decryption failed".to_string())?;
        Ok(Zeroizing::new(plaintext))
    }
}

/// Binds a ciphertext to its row, so it cannot be moved to another tenant, row or provider.
pub fn credential_aad(org_id: &str, credential_id: &str, provider: &str) -> Vec<u8> {
    format!("{org_id}|{credential_id}|{provider}").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault(active: &str) -> Vault {
        Vault::new(
            active,
            vec![("k1".into(), [1; KEY_LEN]), ("k2".into(), [2; KEY_LEN])],
        )
        .expect("vault")
    }

    #[test]
    fn roundtrip() {
        let v = vault("k2");
        let aad = credential_aad("org", "cred", "openai");
        let (blob, key_id) = v.seal(b"sk-test", &aad).expect("seal");
        assert_eq!(key_id, "k2");
        assert_eq!(
            v.open(&key_id, &blob, &aad).expect("open").as_slice(),
            b"sk-test"
        );
    }

    #[test]
    fn wrong_aad_is_rejected() {
        let v = vault("k1");
        let (blob, key_id) = v
            .seal(b"secret", &credential_aad("org-a", "c1", "openai"))
            .expect("seal");
        assert!(v
            .open(&key_id, &blob, &credential_aad("org-b", "c1", "openai"))
            .is_err());
    }

    #[test]
    fn tampered_blob_is_rejected() {
        let v = vault("k1");
        let aad = credential_aad("org", "c", "openai");
        let (mut blob, key_id) = v.seal(b"secret", &aad).expect("seal");
        let last = blob.len() - 1;
        blob[last] ^= 0x01;
        assert!(v.open(&key_id, &blob, &aad).is_err());
    }

    #[test]
    fn old_key_still_opens_after_rotation() {
        let old = vault("k1");
        let aad = credential_aad("org", "c", "anthropic");
        let (blob, key_id) = old.seal(b"value", &aad).expect("seal");
        let rotated = vault("k2");
        assert_eq!(
            rotated.open(&key_id, &blob, &aad).expect("open").as_slice(),
            b"value"
        );
    }

    #[test]
    fn unknown_key_id_is_rejected() {
        let v = vault("k1");
        let aad = credential_aad("org", "c", "openai");
        let (blob, _) = v.seal(b"value", &aad).expect("seal");
        assert!(v.open("gone", &blob, &aad).is_err());
    }
}
