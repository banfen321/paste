//! HKDF-SHA-256 (algorithm id 0x01 in the KDF class).
use hkdf::Hkdf;
use sha2::Sha256;

use crate::Error;

/// Derives `N` bytes. `N` must be at most 255 * 32.
pub fn hkdf_sha256<const N: usize>(ikm: &[u8], salt: &[u8], info: &[u8]) -> Result<[u8; N], Error> {
    let mut out = [0u8; N];
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, &mut out)
        .map_err(|_| Error::Param)?;
    Ok(out)
}
