//! Link mode (docs/PROTOCOL.md 4.5): the DEK lives in the URL fragment, optionally hardened by a password.
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::{Error, kdf::hkdf_sha256};

/// Upper bounds applied to parameters read from an untrusted header (memory DoS): 1 GiB and 16 passes.
pub const MAX_M_KIB: u32 = 1024 * 1024;
/// See [`MAX_M_KIB`].
pub const MAX_T: u32 = 16;

/// Argon2id parameters stored with the object (m in KiB).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    /// Memory cost in KiB (65536 = 64 MiB minimum, 1 GiB maximum).
    pub m_kib: u32,
    /// Iterations (minimum 3).
    pub t: u32,
    /// Lanes (must be 1).
    pub p: u32,
}

impl Argon2Params {
    /// The default of docs/PROTOCOL.md section 2.
    pub const DEFAULT: Self = Self {
        m_kib: 64 * 1024,
        t: 3,
        p: 1,
    };

    fn valid(&self) -> bool {
        (64 * 1024..=MAX_M_KIB).contains(&self.m_kib)
            && (3..=MAX_T).contains(&self.t)
            && self.p == 1
    }
}

/// Key for the payload stream: `HKDF(DEK, salt = file_nonce, info = "paste/v2/payload")`.
pub fn payload_key(dek: &[u8; 32], file_nonce: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, Error> {
    Ok(Zeroizing::new(hkdf_sha256(
        dek,
        file_nonce,
        b"paste/v2/payload",
    )?))
}

/// Effective DEK of a password-protected link:
/// `HKDF(DEK || Argon2id(password, salt, params), info = "paste/v2/link")`.
pub fn link_dek(
    dek: &[u8; 32],
    password: &[u8],
    salt: &[u8; 16],
    p: Argon2Params,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    if !p.valid() {
        return Err(Error::Param);
    }
    let params = Params::new(p.m_kib, p.t, p.p, Some(32)).map_err(|_| Error::Param)?;
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(dek);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password, salt, &mut ikm[32..])
        .map_err(|_| Error::Param)?;
    Ok(Zeroizing::new(hkdf_sha256(
        &ikm[..],
        &[],
        b"paste/v2/link",
    )?))
}
