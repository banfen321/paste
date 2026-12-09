//! `.paste` archive (docs/PROTOCOL.md section 9): a passphrase-protected container for any bytes (normally a ZIP).
//!
//! Layout: `"PSX1" | m_kib u32 BE | t u32 BE | salt16 | STREAM(key, plaintext)` where
//! `key = HKDF(Argon2id(passphrase, salt, m, t, 1), info = "paste/v2/archive" || header28)`.
//! The header is bound into the key, so changing the parameters or the salt fails authentication.
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::{
    Error,
    kdf::hkdf_sha256,
    link::{Argon2Params, MAX_M_KIB, MAX_T},
    stream,
};

const MAGIC: &[u8; 4] = b"PSX1";
/// Length of the header before the stream.
pub const HEADER_LEN: usize = 4 + 4 + 4 + 16;

fn valid(p: &Argon2Params) -> bool {
    (64 * 1024..=MAX_M_KIB).contains(&p.m_kib) && (3..=MAX_T).contains(&p.t) && p.p == 1
}

fn key(passphrase: &[u8], header: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let m = u32::from_be_bytes(header[4..8].try_into().unwrap());
    let t = u32::from_be_bytes(header[8..12].try_into().unwrap());
    let p = Argon2Params { m_kib: m, t, p: 1 };
    if !valid(&p) || passphrase.is_empty() {
        return Err(Error::Param);
    }
    let params = Params::new(m, t, 1, Some(32)).map_err(|_| Error::Param)?;
    let mut ikm = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, &header[12..28], &mut ikm[..])
        .map_err(|_| Error::Param)?;
    let mut info = b"paste/v2/archive".to_vec();
    info.extend_from_slice(header);
    Ok(Zeroizing::new(hkdf_sha256(&ikm[..], &[], &info)?))
}

/// Seals `plain` with fixed parameters and salt (tests and vectors; production code uses [`seal`]).
pub fn seal_with(
    passphrase: &[u8],
    plain: &[u8],
    params: Argon2Params,
    salt: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    if !valid(&params) {
        return Err(Error::Param);
    }
    let mut out = Vec::with_capacity(HEADER_LEN + plain.len() + 64);
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&params.m_kib.to_be_bytes());
    out.extend_from_slice(&params.t.to_be_bytes());
    out.extend_from_slice(salt);
    let k = key(passphrase, &out)?;
    out.extend(stream::seal(&k, plain)?);
    Ok(out)
}

/// Seals `plain` with the default Argon2id parameters and a random salt.
pub fn seal(passphrase: &[u8], plain: &[u8]) -> Result<Vec<u8>, Error> {
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|_| Error::Param)?;
    seal_with(passphrase, plain, Argon2Params::DEFAULT, &salt)
}

/// Opens an archive. A wrong passphrase, a modified header and a modified or cut stream are all [`Error::Auth`] or
/// [`Error::Truncated`]; parameters outside the allowed range are [`Error::Param`] before any expensive work.
pub fn open(passphrase: &[u8], bytes: &[u8]) -> Result<Vec<u8>, Error> {
    if bytes.len() < HEADER_LEN + stream::TAG || &bytes[..4] != MAGIC {
        return Err(Error::Param);
    }
    let k = key(passphrase, &bytes[..HEADER_LEN])?;
    stream::open(&k, &bytes[HEADER_LEN..])
}
