//! Device key encapsulation: X-Wing (ML-KEM-768 + X25519, CFRG draft) and DEK wrapping (docs/PROTOCOL.md 4.2).
use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use sha2::{Digest, Sha256};
use x_wing::{
    CIPHERTEXT_SIZE, DECAPSULATION_KEY_SIZE, Decapsulate, DecapsulationKey, Decapsulator,
    ENCAPSULATION_KEY_SIZE, EncapsulationKey, KeyExport,
};
use zeroize::Zeroizing;

use crate::{Error, kdf::hkdf_sha256};

/// KEM algorithm id for X-Wing.
pub const KEM_ID: u8 = 0x01;
/// X-Wing encapsulation (public) key length.
pub const PK_LEN: usize = ENCAPSULATION_KEY_SIZE;
/// X-Wing ciphertext length.
pub const CT_LEN: usize = CIPHERTEXT_SIZE;
/// Wrapped DEK length: 32 bytes plus the Poly1305 tag.
pub const WRAPPED_LEN: usize = 48;

/// Private key material: the 32-byte X-Wing seed. Never logged; zeroized on drop.
pub type Seed = Zeroizing<[u8; DECAPSULATION_KEY_SIZE]>;

/// Draws a new device KEM seed from the operating system.
pub fn generate_seed() -> Result<Seed, Error> {
    let mut s = Zeroizing::new([0u8; DECAPSULATION_KEY_SIZE]);
    getrandom::fill(&mut s[..]).map_err(|_| Error::Param)?;
    Ok(s)
}

/// The public key belonging to a seed.
pub fn public_key(seed: &Seed) -> [u8; PK_LEN] {
    let dk = DecapsulationKey::from(**seed);
    let pk = dk.encapsulation_key().to_bytes();
    let mut out = [0u8; PK_LEN];
    out.copy_from_slice(pk.as_slice());
    out
}

/// `key_id` = first 16 bytes of SHA-256(KEM public key || signature public key).
pub fn key_id(kem_pk: &[u8; PK_LEN], sig_pk: &[u8]) -> [u8; 16] {
    let h = Sha256::new()
        .chain_update(kem_pk)
        .chain_update(sig_pk)
        .finalize();
    let mut id = [0u8; 16];
    id.copy_from_slice(&h[..16]);
    id
}

/// One recipient entry of an envelope (without the kind byte).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recipient {
    /// Identifier of the recipient device key.
    pub key_id: [u8; 16],
    /// X-Wing ciphertext.
    pub kem_ct: [u8; CT_LEN],
    /// The DEK sealed under the per-recipient wrap key.
    pub wrapped: [u8; WRAPPED_LEN],
}

fn wrap_key(ss: &[u8], key_id: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let info = [b"paste/v2/wrap".as_slice(), key_id].concat();
    Ok(Zeroizing::new(hkdf_sha256(ss, &[], &info)?))
}

fn aead(wk: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(&Key::from(*wk))
}

/// Wraps `dek` for the device with public key `pk` using an explicit 64-byte randomness block
/// (32 for ML-KEM, 32 for X25519). Production code uses [`wrap_dek`]; this exists for known-answer tests.
pub fn wrap_dek_with(
    pk: &[u8; PK_LEN],
    key_id: [u8; 16],
    file_nonce: &[u8; 16],
    dek: &[u8; 32],
    randomness: &[u8; 64],
) -> Result<Recipient, Error> {
    let ek = EncapsulationKey::try_from(&pk[..]).map_err(|_| Error::Param)?;
    let (ct, ss) = ek.encapsulate_deterministic(&(*randomness).into());
    finish_wrap(key_id, file_nonce, dek, ct.as_slice(), &ss)
}

/// Wraps `dek` for one recipient with fresh randomness from the operating system.
pub fn wrap_dek(
    pk: &[u8; PK_LEN],
    key_id: [u8; 16],
    file_nonce: &[u8; 16],
    dek: &[u8; 32],
) -> Result<Recipient, Error> {
    let mut r = Zeroizing::new([0u8; 64]);
    getrandom::fill(&mut r[..]).map_err(|_| Error::Param)?;
    wrap_dek_with(pk, key_id, file_nonce, dek, &r)
}

fn finish_wrap(
    key_id: [u8; 16],
    file_nonce: &[u8; 16],
    dek: &[u8; 32],
    ct: &[u8],
    ss: &[u8],
) -> Result<Recipient, Error> {
    let wk = wrap_key(ss, &key_id)?;
    // The wrap key is unique per recipient and per object, so the fixed nonce is safe (PROTOCOL.md 4.2).
    let sealed = aead(&wk)
        .encrypt(
            &Nonce::from([0u8; 12]),
            Payload {
                msg: dek,
                aad: file_nonce,
            },
        )
        .map_err(|_| Error::Param)?;
    let mut r = Recipient {
        key_id,
        kem_ct: [0; CT_LEN],
        wrapped: [0; WRAPPED_LEN],
    };
    r.kem_ct.copy_from_slice(ct);
    r.wrapped.copy_from_slice(&sealed);
    Ok(r)
}

/// Recovers the DEK. X-Wing decapsulation never fails, so a wrong key or a damaged ciphertext shows up
/// as [`Error::Auth`] from the wrap AEAD.
pub fn unwrap_dek(
    seed: &Seed,
    file_nonce: &[u8; 16],
    r: &Recipient,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let dk = DecapsulationKey::from(**seed);
    let ss = dk.decapsulate(&r.kem_ct.into());
    let wk = wrap_key(ss.as_slice(), &r.key_id)?;
    let dek = aead(&wk)
        .decrypt(
            &Nonce::from([0u8; 12]),
            Payload {
                msg: &r.wrapped,
                aad: file_nonce,
            },
        )
        .map_err(|_| Error::Auth)?;
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&dek);
    Ok(out)
}
