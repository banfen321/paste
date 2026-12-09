//! STREAM (docs/PROTOCOL.md 4.4): 64 KiB chunks sealed with ChaCha20-Poly1305.
//! Nonce = 11-byte big-endian chunk counter || flag byte (0x00 normal, 0x01 final).
use chacha20poly1305::{
    ChaCha20Poly1305, Key, Nonce,
    aead::{Aead, KeyInit},
};

use crate::Error;

/// Plaintext bytes per chunk (`chunk_log2 = 16`).
pub const CHUNK: usize = 1 << 16;
/// Poly1305 tag length.
pub const TAG: usize = 16;

/// Largest counter that fits the 11-byte field.
const MAX_COUNTER: u128 = (1u128 << 88) - 1;

fn nonce(index: u128, last: bool) -> Result<Nonce, Error> {
    if index > MAX_COUNTER {
        return Err(Error::Param);
    }
    let mut n = [0u8; 12];
    n[..11].copy_from_slice(&index.to_be_bytes()[5..]);
    n[11] = last as u8;
    Ok(Nonce::from(n))
}

/// Seals one chunk. `last` marks the final chunk.
pub fn seal_chunk(key: &[u8; 32], index: u128, last: bool, plain: &[u8]) -> Result<Vec<u8>, Error> {
    if plain.len() > CHUNK {
        return Err(Error::Param);
    }
    ChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(&nonce(index, last)?, plain)
        .map_err(|_| Error::Param)
}

/// Opens one chunk with the expected position and flag.
pub fn open_chunk(key: &[u8; 32], index: u128, last: bool, ct: &[u8]) -> Result<Vec<u8>, Error> {
    ChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(&nonce(index, last)?, ct)
        .map_err(|_| Error::Auth)
}

/// Seals a whole buffer. An empty input yields one empty final chunk.
pub fn seal(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(plain.len() + (plain.len() / CHUNK + 1) * TAG);
    let n = plain.len().div_ceil(CHUNK).max(1);
    for i in 0..n {
        let part = &plain[(i * CHUNK).min(plain.len())..((i + 1) * CHUNK).min(plain.len())];
        out.extend(seal_chunk(key, i as u128, i + 1 == n, part)?);
    }
    Ok(out)
}

/// Opens a whole buffer. Fails on truncation, trailing bytes, reordering and tampering.
pub fn open(key: &[u8; 32], ct: &[u8]) -> Result<Vec<u8>, Error> {
    const FULL: usize = CHUNK + TAG;
    if ct.len() < TAG {
        return Err(Error::Truncated);
    }
    // A final chunk is the only one allowed to be short; a full-size last chunk has no successor.
    let n = ct.len().div_ceil(FULL);
    let mut out = Vec::with_capacity(ct.len());
    for i in 0..n {
        let part = &ct[i * FULL..((i + 1) * FULL).min(ct.len())];
        let last = i + 1 == n;
        if !last && part.len() != FULL {
            return Err(Error::Truncated);
        }
        match open_chunk(key, i as u128, last, part) {
            Ok(p) => out.extend(p),
            // A stream cut at a chunk boundary still authenticates as "normal": report it as truncation.
            Err(_)
                if last
                    && part.len() == FULL
                    && open_chunk(key, i as u128, false, part).is_ok() =>
            {
                return Err(Error::Truncated);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(out)
}
