//! Device keys (docs/PROTOCOL.md 3): one X-Wing key pair and one composite signature key pair per device.
//!
//! The secret is the two seeds, `kem_seed(32) || sig_seed(64)`; public keys are derived from it.
use zeroize::Zeroizing;

use crate::{Error, kem, sig};

/// Length of a device secret: X-Wing seed (32) || composite signature seed (64).
pub const SECRET_LEN: usize = 32 + 64;

/// The private keys of one device. Zeroized on drop.
pub struct Device {
    kem: kem::Seed,
    sig: sig::SigSeed,
}

impl Device {
    /// Draws a new device from the operating system's random source.
    pub fn generate() -> Result<Self, Error> {
        Ok(Device {
            kem: kem::generate_seed()?,
            sig: sig::generate_seed()?,
        })
    }

    /// Restores a device from [`Device::secret`].
    pub fn from_secret(b: &[u8]) -> Result<Self, Error> {
        if b.len() != SECRET_LEN {
            return Err(Error::Param);
        }
        let mut k = Zeroizing::new([0u8; 32]);
        k.copy_from_slice(&b[..32]);
        let mut s = Zeroizing::new([0u8; 64]);
        s.copy_from_slice(&b[32..]);
        Ok(Device { kem: k, sig: s })
    }

    /// The secret to store on the device (never send it anywhere).
    pub fn secret(&self) -> Zeroizing<[u8; SECRET_LEN]> {
        let mut out = Zeroizing::new([0u8; SECRET_LEN]);
        out[..32].copy_from_slice(&self.kem[..]);
        out[32..].copy_from_slice(&self.sig[..]);
        out
    }

    /// X-Wing public key.
    pub fn kem_pk(&self) -> [u8; kem::PK_LEN] {
        kem::public_key(&self.kem)
    }

    /// Composite signature public key.
    pub fn sig_pk(&self) -> [u8; sig::PK_LEN] {
        sig::public_key(&self.sig)
    }

    /// `key_id` = first 16 bytes of SHA-256(kem_pk || sig_pk).
    pub fn key_id(&self) -> [u8; 16] {
        kem::key_id(&self.kem_pk(), &self.sig_pk())
    }

    /// The X-Wing seed (to unwrap data keys).
    pub fn kem_seed(&self) -> &kem::Seed {
        &self.kem
    }

    /// The signature seed (to sign manifests and objects).
    pub fn sig_seed(&self) -> &sig::SigSeed {
        &self.sig
    }
}
