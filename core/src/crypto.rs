//! AES-128-GCM transport encryption for compat v20 voice UDP packets.
//!
//! Format on the wire inside the outer UDP payload byte array:
//! `[12-byte random IV][ciphertext || 16-byte GCM authentication tag]`.

use aes_gcm::{
    Aes128Gcm, Nonce,
    aead::{Aead, AeadInPlace, KeyInit},
};
use rand::RngCore;

pub const SECRET_LEN: usize = 16;
pub const IV_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

/// Pre-expanded AES-128-GCM session cipher cached per player to avoid
/// recomputing the AES key schedule and GHASH tables on every UDP datagram.
#[derive(Clone)]
pub struct SessionCipher {
    cipher: Aes128Gcm,
}

impl std::fmt::Debug for SessionCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SessionCipher(..)")
    }
}

impl SessionCipher {
    pub fn new(secret: &[u8; SECRET_LEN]) -> Self {
        // Key length is statically guaranteed to be 16 bytes (AES-128).
        let cipher = Aes128Gcm::new_from_slice(secret).expect("16-byte AES-128 key");
        Self { cipher }
    }

    /// Decrypt `iv[12] || ciphertext || tag[16]` using the cached cipher.
    pub fn decrypt(&self, payload: &[u8]) -> Result<Vec<u8>, &'static str> {
        if payload.len() < IV_LEN + TAG_LEN {
            return Err("encrypted payload too short");
        }
        let nonce = Nonce::from_slice(&payload[..IV_LEN]);
        self.cipher
            .decrypt(nonce, &payload[IV_LEN..])
            .map_err(|_| "AES-128-GCM auth failed")
    }

    /// Encrypt `plaintext` in-place directly into `out`, appending:
    /// `iv[12] || ciphertext[plaintext.len()] || tag[16]`.
    pub fn encrypt_append(
        &self,
        plaintext: &[u8],
        rng: &mut impl RngCore,
        out: &mut Vec<u8>,
    ) -> Result<(), &'static str> {
        let mut iv = [0u8; IV_LEN];
        rng.fill_bytes(&mut iv);
        out.extend_from_slice(&iv);
        let ct_start = out.len();
        out.extend_from_slice(plaintext);
        let nonce = Nonce::from_slice(&iv);
        let tag = self
            .cipher
            .encrypt_in_place_detached(nonce, b"", &mut out[ct_start..])
            .map_err(|_| "AES-128-GCM encrypt failed")?;
        out.extend_from_slice(tag.as_slice());
        Ok(())
    }
}

/// Generate a fresh 16-byte (128-bit) AES session secret.
pub fn generate_secret(rng: &mut impl RngCore) -> [u8; SECRET_LEN] {
    let mut key = [0u8; SECRET_LEN];
    rng.fill_bytes(&mut key);
    key
}

/// Encrypt `plaintext` with AES-128-GCM using a fresh 12-byte random IV.
/// Output layout: `iv[12] || ciphertext || tag[16]`.
pub fn encrypt_aes_gcm(
    secret: &[u8; SECRET_LEN],
    plaintext: &[u8],
    rng: &mut impl RngCore,
) -> Result<Vec<u8>, &'static str> {
    let session = SessionCipher::new(secret);
    let mut out = Vec::with_capacity(IV_LEN + plaintext.len() + TAG_LEN);
    session.encrypt_append(plaintext, rng, &mut out)?;
    Ok(out)
}

/// Decrypt `iv[12] || ciphertext || tag[16]` with AES-128-GCM.
pub fn decrypt_aes_gcm(
    secret: &[u8; SECRET_LEN],
    payload: &[u8],
) -> Result<Vec<u8>, &'static str> {
    SessionCipher::new(secret).decrypt(payload)
}
