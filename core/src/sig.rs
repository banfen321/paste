//! Composite signature (algorithm id 0x03): Ed25519 **and** ML-DSA-65, both must verify (docs/PROTOCOL.md 2, 11).
//!
//! Both algorithms sign the same message `"paste/v2/sig" || 0x03 || context_len(1) || context || message`, so a
//! signature cannot be replayed under another context or algorithm id, and stripping one half fails verification.
use ed25519_dalek::{
    Signature as EdSig, Signer as _, SigningKey as EdKey, Verifier as _, VerifyingKey as EdPub,
};
use ml_dsa::{
    KeyExport, KeyInit, Keypair, MlDsa65, Seed as MlSeed, Signature as MlSig, SigningKey as MlKey,
    VerifyingKey as MlPub,
};
use zeroize::Zeroizing;

use crate::Error;

/// Algorithm id of the composite signature.
pub const SIG_ID: u8 = 0x03;
/// Composite public key: Ed25519 (32) || ML-DSA-65 (1952).
pub const PK_LEN: usize = 32 + 1952;
/// Composite signature: Ed25519 (64) || ML-DSA-65 (3309).
pub const SIG_LEN: usize = 64 + 3309;
/// Private key material: Ed25519 seed (32) || ML-DSA seed (32). Zeroized on drop.
pub type SigSeed = Zeroizing<[u8; 64]>;

/// Draws a new signing seed from the operating system.
pub fn generate_seed() -> Result<SigSeed, Error> {
    let mut s = Zeroizing::new([0u8; 64]);
    getrandom::fill(&mut s[..]).map_err(|_| Error::Param)?;
    Ok(s)
}

fn keys(seed: &SigSeed) -> (EdKey, MlKey<MlDsa65>) {
    let ed = EdKey::from_bytes(seed[..32].try_into().unwrap());
    let ml = MlKey::<MlDsa65>::new(&MlSeed::try_from(&seed[32..]).unwrap());
    (ed, ml)
}

/// The composite public key of a seed.
pub fn public_key(seed: &SigSeed) -> [u8; PK_LEN] {
    let (ed, ml) = keys(seed);
    let mut out = [0u8; PK_LEN];
    out[..32].copy_from_slice(ed.verifying_key().as_bytes());
    out[32..].copy_from_slice(ml.verifying_key().to_bytes().as_slice());
    out
}

fn message(context: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
    let len = u8::try_from(context.len()).map_err(|_| Error::Param)?;
    let mut m = Vec::with_capacity(14 + context.len() + msg.len());
    m.extend_from_slice(b"paste/v2/sig");
    m.extend_from_slice(&[SIG_ID, len]);
    m.extend_from_slice(context);
    m.extend_from_slice(msg);
    Ok(m)
}

/// Signs `msg` under a context string of at most 255 bytes (for example `"manifest"` or `"object"`).
pub fn sign(seed: &SigSeed, context: &[u8], msg: &[u8]) -> Result<[u8; SIG_LEN], Error> {
    let m = message(context, msg)?;
    let (ed, ml) = keys(seed);
    let mut out = [0u8; SIG_LEN];
    out[..64].copy_from_slice(&ed.sign(&m).to_bytes());
    let s: MlSig<MlDsa65> = ml.try_sign(&m).map_err(|_| Error::Param)?;
    out[64..].copy_from_slice(s.encode().as_slice());
    Ok(out)
}

/// Verifies both halves. Any failure, including a malformed key or signature, is [`Error::Auth`].
pub fn verify(
    pk: &[u8; PK_LEN],
    context: &[u8],
    msg: &[u8],
    sig: &[u8; SIG_LEN],
) -> Result<(), Error> {
    let m = message(context, msg)?;
    let ed = EdPub::from_bytes(pk[..32].try_into().unwrap()).map_err(|_| Error::Auth)?;
    let ed_ok = ed
        .verify_strict(&m, &EdSig::from_bytes(sig[..64].try_into().unwrap()))
        .is_ok();
    let ml_ok = (|| {
        let enc = pk[32..].try_into().ok()?;
        let vk = MlPub::<MlDsa65>::new(&enc);
        let s = MlSig::<MlDsa65>::decode(&sig[64..].try_into().ok()?)?;
        vk.verify(&m, &s).ok()
    })()
    .is_some();
    // Evaluate both before deciding so timing does not reveal which half failed.
    if ed_ok & ml_ok {
        Ok(())
    } else {
        Err(Error::Auth)
    }
}
