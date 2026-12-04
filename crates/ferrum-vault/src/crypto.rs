#![forbid(unsafe_code)]

//! Pure-Rust AEAD encryption (`XChaCha20Poly1305`) with HKDF-SHA256 per-secret
//! key derivation, 192-bit random nonces, AAD bound to `(secret_id, entity_path)`,
//! and automatic memory zeroization of key material.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::VaultError;

pub const XCHACHA_NONCE_LEN: usize = 24;

fn derive_secret_key(master_key: &[u8], secret_id: Uuid, entity_path: &str) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(secret_id.as_bytes()), master_key);
    let mut okm = Zeroizing::new([0u8; 32]);
    let info = format!("ferrum-vault:xchacha20poly1305:v1:{entity_path}");
    hk.expand(info.as_bytes(), &mut okm[..])
        .expect("HKDF-SHA256 32-byte expand never fails");
    okm
}

fn build_aad(secret_id: Uuid, entity_path: &str) -> Vec<u8> {
    format!("ferrum-vault:aad:v1:{secret_id}:{entity_path}").into_bytes()
}

/// Encrypts `plaintext` with a per-secret HKDF-derived `XChaCha20Poly1305` key,
/// a fresh 192-bit random nonce, and AAD bound to `(secret_id, entity_path)`.
pub fn seal_secret(
    master_key: &[u8],
    secret_id: Uuid,
    entity_path: &str,
    plaintext: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), VaultError> {
    if master_key.len() < 32 {
        return Err(VaultError::Crypto(
            "master key must be at least 32 bytes".into(),
        ));
    }
    let key = derive_secret_key(master_key, secret_id, entity_path);
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|e| VaultError::Crypto(e.to_string()))?;

    let mut nonce_bytes = [0u8; XCHACHA_NONCE_LEN];
    OsRng.fill_bytes(&mut nonce_bytes);
    let nonce = XNonce::from_slice(&nonce_bytes);
    let aad = build_aad(secret_id, entity_path);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::Crypto("AEAD encryption failed".into()))?;

    Ok((ciphertext, nonce_bytes.to_vec()))
}

/// Decrypts `ciphertext` verifying the Poly1305 tag and AAD `(secret_id, entity_path)`.
pub fn open_secret(
    master_key: &[u8],
    secret_id: Uuid,
    entity_path: &str,
    ciphertext: &[u8],
    nonce_bytes: &[u8],
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if nonce_bytes.len() != XCHACHA_NONCE_LEN {
        return Err(VaultError::Crypto("invalid 192-bit nonce length".into()));
    }
    let key = derive_secret_key(master_key, secret_id, entity_path);
    let cipher = XChaCha20Poly1305::new_from_slice(&key[..])
        .map_err(|e| VaultError::Crypto(e.to_string()))?;

    let nonce = XNonce::from_slice(nonce_bytes);
    let aad = build_aad(secret_id, entity_path);

    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext,
                aad: &aad,
            },
        )
        .map_err(|_| VaultError::Crypto("AEAD decryption or AAD verification failed".into()))?;

    Ok(Zeroizing::new(plaintext))
}
