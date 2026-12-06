//! AES-128-GCM transport encryption for compat v20 voice UDP packets.
//!
//! Format on the wire inside the outer UDP payload byte array:
//! `[12-byte random IV][ciphertext || 16-byte GCM authentication tag]`.

use aes_gcm::{
    Aes128Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use rand::RngCore;

pub const SECRET_LEN: usize = 16;
pub const IV_LEN: usize = 12;
pub const TAG_LEN: usize = 16;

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
    let cipher = Aes128Gcm::new_from_slice(secret).map_err(|_| "invalid AES-128 key")?;
    let mut iv = [0u8; IV_LEN];
    rng.fill_bytes(&mut iv);
    let nonce = Nonce::from_slice(&iv);
    let ciphertext = cipher
        .encrypt(nonce, plaintext)
        .map_err(|_| "AES-128-GCM encrypt failed")?;
    let mut out = Vec::with_capacity(IV_LEN + ciphertext.len());
    out.extend_from_slice(&iv);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

/// Decrypt `iv[12] || ciphertext || tag[16]` with AES-128-GCM.
pub fn decrypt_aes_gcm(
    secret: &[u8; SECRET_LEN],
    payload: &[u8],
) -> Result<Vec<u8>, &'static str> {
    if payload.len() < IV_LEN + TAG_LEN {
        return Err("encrypted payload too short");
    }
    let cipher = Aes128Gcm::new_from_slice(secret).map_err(|_| "invalid AES-128 key")?;
    let nonce = Nonce::from_slice(&payload[..IV_LEN]);
    cipher
        .decrypt(nonce, &payload[IV_LEN..])
        .map_err(|_| "AES-128-GCM auth failed")
}
