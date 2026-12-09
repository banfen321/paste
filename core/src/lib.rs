//! paste-core: the cryptographic core of paste (see docs/PROTOCOL.md).
//!
//! No custom primitives: RustCrypto implementations only. Secrets are zeroized on drop.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod archive;
pub mod device;
pub mod envelope;
pub mod kdf;
pub mod kem;
pub mod link;
pub mod manifest;
pub mod sig;
pub mod stream;

/// Errors. Messages never carry key material or plaintext.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Authentication failed: wrong key, tampering, reordering or a wrong chunk flag.
    Auth,
    /// Input ended without a final chunk, or has trailing data after it.
    Truncated,
    /// A parameter is outside the allowed range.
    Param,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Auth => "authentication failed",
            Error::Truncated => "truncated or malformed stream",
            Error::Param => "invalid parameter",
        })
    }
}

impl std::error::Error for Error {}
