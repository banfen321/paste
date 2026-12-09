//! Account device manifests, device codes and safety numbers (docs/PROTOCOL.md 3 and 7a).
//!
//! ```text
//! "PSM1" | counter(8) | name_len(1) name | n(1) | entry[n] | signer(16)
//! entry = key_id(16) | created(8) | revoked(8) | label_len(1) label | kem_pk(1216) | sig_pk(1984)
//! ```
use sha2::{Digest, Sha256};

use crate::{Error, device::Device, kem, sig};

const MAGIC: &[u8; 4] = b"PSM1";
const CONTEXT: &[u8] = b"manifest";
/// Longest account name in bytes.
pub const MAX_NAME: usize = 64;
/// Longest device label in bytes.
pub const MAX_LABEL: usize = 60;
/// Most entries (devices, revoked ones included) in one manifest.
pub const MAX_ENTRIES: usize = 32;

/// One device of an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// First 16 bytes of SHA-256(kem_pk || sig_pk).
    pub key_id: [u8; 16],
    /// Unix seconds when the device was added.
    pub created: u64,
    /// 0 while active, otherwise unix seconds of the revocation.
    pub revoked: u64,
    /// User-chosen label, visible to other users.
    pub label: String,
    /// X-Wing public key.
    pub kem_pk: [u8; kem::PK_LEN],
    /// Composite signature public key.
    pub sig_pk: [u8; sig::PK_LEN],
}

impl Entry {
    /// A new active entry for `dev`.
    pub fn for_device(dev: &Device, label: &str, now: u64) -> Self {
        Entry {
            key_id: dev.key_id(),
            created: now,
            revoked: 0,
            label: label.to_owned(),
            kem_pk: dev.kem_pk(),
            sig_pk: dev.sig_pk(),
        }
    }

    /// An active entry from public keys (a pairing request).
    pub fn from_keys(kem_pk: &[u8], sig_pk: &[u8], label: &str, now: u64) -> Result<Self, Error> {
        let kem_pk: [u8; kem::PK_LEN] = kem_pk.try_into().map_err(|_| Error::Param)?;
        let sig_pk: [u8; sig::PK_LEN] = sig_pk.try_into().map_err(|_| Error::Param)?;
        Ok(Entry {
            key_id: kem::key_id(&kem_pk, &sig_pk),
            created: now,
            revoked: 0,
            label: label.to_owned(),
            kem_pk,
            sig_pk,
        })
    }

    /// Active (not revoked).
    pub fn active(&self) -> bool {
        self.revoked == 0
    }
}

/// One version of an account's device list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    /// Version number, 1 for the first.
    pub counter: u64,
    /// Account name.
    pub name: String,
    /// Devices; entry 0 is the root.
    pub entries: Vec<Entry>,
    /// key_id of the signing entry.
    pub signer: [u8; 16],
}

/// How a verified manifest relates to the one before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Link {
    /// First version of the account (no previous one).
    Genesis,
    /// Ordinary next version: same root, signed by a device of the previous version.
    Next,
    /// The root changed (all devices lost, recovery). Contacts must see a hard warning.
    Reset,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.0.len() < n {
            return Err(Error::Truncated);
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn text(&mut self, max: usize) -> Result<String, Error> {
        let n = self.take(1)?[0] as usize;
        if n > max {
            return Err(Error::Param);
        }
        String::from_utf8(self.take(n)?.to_vec()).map_err(|_| Error::Param)
    }
}

impl Manifest {
    /// Serialises the body that is signed. Fails on out-of-range fields.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.name.is_empty()
            || self.name.len() > MAX_NAME
            || self.entries.is_empty()
            || self.entries.len() > MAX_ENTRIES
            || self.entries.iter().any(|e| e.label.len() > MAX_LABEL)
        {
            return Err(Error::Param);
        }
        let mut b =
            Vec::with_capacity(64 + self.entries.len() * (40 + kem::PK_LEN + sig::PK_LEN + 61));
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&self.counter.to_be_bytes());
        b.push(self.name.len() as u8);
        b.extend_from_slice(self.name.as_bytes());
        b.push(self.entries.len() as u8);
        for e in &self.entries {
            b.extend_from_slice(&e.key_id);
            b.extend_from_slice(&e.created.to_be_bytes());
            b.extend_from_slice(&e.revoked.to_be_bytes());
            b.push(e.label.len() as u8);
            b.extend_from_slice(e.label.as_bytes());
            b.extend_from_slice(&e.kem_pk);
            b.extend_from_slice(&e.sig_pk);
        }
        b.extend_from_slice(&self.signer);
        Ok(b)
    }

    /// Parses a body. Rejects trailing bytes, bad lengths and invalid UTF-8; does not check signatures.
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        let mut r = Reader(b);
        if r.take(4)? != MAGIC {
            return Err(Error::Param);
        }
        let counter = r.u64()?;
        let name = r.text(MAX_NAME)?;
        let n = r.take(1)?[0] as usize;
        if name.is_empty() || n == 0 || n > MAX_ENTRIES {
            return Err(Error::Param);
        }
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            let key_id = r.take(16)?.try_into().unwrap();
            let created = r.u64()?;
            let revoked = r.u64()?;
            let label = r.text(MAX_LABEL)?;
            let kem_pk = r.take(kem::PK_LEN)?.try_into().unwrap();
            let sig_pk = r.take(sig::PK_LEN)?.try_into().unwrap();
            entries.push(Entry {
                key_id,
                created,
                revoked,
                label,
                kem_pk,
                sig_pk,
            });
        }
        let signer = r.take(16)?.try_into().unwrap();
        if !r.0.is_empty() {
            return Err(Error::Param);
        }
        Ok(Manifest {
            counter,
            name,
            entries,
            signer,
        })
    }

    /// The entry with `key_id`.
    pub fn entry(&self, key_id: &[u8; 16]) -> Option<&Entry> {
        self.entries.iter().find(|e| &e.key_id == key_id)
    }

    /// Entry 0.
    pub fn root(&self) -> &Entry {
        &self.entries[0]
    }

    /// Sets `signer` to `dev`, serialises and signs. Returns `(body, signature)`.
    pub fn sign(&mut self, dev: &Device) -> Result<(Vec<u8>, [u8; sig::SIG_LEN]), Error> {
        self.signer = dev.key_id();
        let body = self.to_bytes()?;
        let s = sig::sign(dev.sig_seed(), CONTEXT, &body)?;
        Ok((body, s))
    }

    /// First version: the root device alone, signed by itself.
    pub fn genesis(name: &str, root: &Device, label: &str, now: u64) -> Self {
        Manifest {
            counter: 1,
            name: name.to_owned(),
            entries: vec![Entry::for_device(root, label, now)],
            signer: root.key_id(),
        }
    }

    /// Next version with `entry` appended (signer and signature are set by [`Manifest::sign`]).
    pub fn with_added(&self, entry: Entry) -> Result<Self, Error> {
        if self.entry(&entry.key_id).is_some() || self.entries.len() >= MAX_ENTRIES {
            return Err(Error::Param);
        }
        let mut m = self.clone();
        m.counter = self.counter.checked_add(1).ok_or(Error::Param)?;
        m.entries.push(entry);
        Ok(m)
    }

    /// Next version with `key_id` revoked at `now`.
    pub fn with_revoked(&self, key_id: &[u8; 16], now: u64) -> Result<Self, Error> {
        let mut m = self.clone();
        m.counter = self.counter.checked_add(1).ok_or(Error::Param)?;
        let e = m
            .entries
            .iter_mut()
            .find(|e| &e.key_id == key_id && e.revoked == 0)
            .ok_or(Error::Param)?;
        e.revoked = now.max(1);
        Ok(m)
    }

    /// A reset version after `prev`: a new root alone, signed by itself.
    pub fn reset(
        prev_counter: u64,
        name: &str,
        root: &Device,
        label: &str,
        now: u64,
    ) -> Result<Self, Error> {
        let mut m = Manifest::genesis(name, root, label, now);
        m.counter = prev_counter.checked_add(1).ok_or(Error::Param)?;
        Ok(m)
    }
}

/// Verifies one manifest version of account `name` against the previous verified version (`None` for the first one
/// a client sees, which must be version 1). See PROTOCOL.md 7a for the rules.
pub fn check(
    name: &str,
    prev: Option<&Manifest>,
    body: &[u8],
    signature: &[u8],
) -> Result<(Manifest, Link), Error> {
    let m = Manifest::parse(body)?;
    if m.name != name {
        return Err(Error::Param);
    }
    for (i, e) in m.entries.iter().enumerate() {
        if kem::key_id(&e.kem_pk, &e.sig_pk) != e.key_id
            || m.entries[..i].iter().any(|o| o.key_id == e.key_id)
        {
            return Err(Error::Param);
        }
    }
    let signer = m
        .entry(&m.signer)
        .filter(|e| e.active())
        .ok_or(Error::Auth)?;
    let s: &[u8; sig::SIG_LEN] = signature.try_into().map_err(|_| Error::Auth)?;
    sig::verify(&signer.sig_pk, CONTEXT, body, s)?;
    let fresh_root = |m: &Manifest| m.entries.len() == 1 && m.signer == m.entries[0].key_id;
    let link = match prev {
        None => {
            if m.counter != 1 || !fresh_root(&m) {
                return Err(Error::Param);
            }
            Link::Genesis
        }
        Some(p) => {
            if Some(m.counter) != p.counter.checked_add(1) {
                return Err(Error::Param);
            }
            if m.root().key_id != p.root().key_id {
                if !fresh_root(&m) {
                    return Err(Error::Param);
                }
                Link::Reset
            } else {
                for pe in &p.entries {
                    let e = m.entry(&pe.key_id).ok_or(Error::Param)?;
                    let same = e.created == pe.created
                        && e.label == pe.label
                        && e.kem_pk == pe.kem_pk
                        && e.sig_pk == pe.sig_pk;
                    if !same || (pe.revoked != 0 && e.revoked != pe.revoked) {
                        return Err(Error::Param);
                    }
                }
                if !p.entry(&m.signer).is_some_and(Entry::active) {
                    return Err(Error::Auth);
                }
                Link::Next
            }
        }
    };
    Ok((m, link))
}

/// Device code shown on both devices during pairing: the first 8 bytes of `key_id` as 20 digits in groups of 5.
pub fn device_code(key_id: &[u8; 16]) -> String {
    let v = u64::from_be_bytes(key_id[..8].try_into().unwrap());
    group(&format!("{v:020}"))
}

/// Safety number of two accounts from their root entries: SHA-256("paste/v2/safety" || min(A,B) || max(A,B)) with
/// A, B = kem_pk || sig_pk. Returns 30 digits in groups of 5 and the full hash (for a QR code).
pub fn safety_number(a: &Entry, b: &Entry) -> (String, [u8; 32]) {
    let ka = [a.kem_pk.as_slice(), a.sig_pk.as_slice()].concat();
    let kb = [b.kem_pk.as_slice(), b.sig_pk.as_slice()].concat();
    let (lo, hi) = if ka <= kb { (ka, kb) } else { (kb, ka) };
    let h: [u8; 32] = Sha256::new()
        .chain_update(b"paste/v2/safety")
        .chain_update(&lo)
        .chain_update(&hi)
        .finalize()
        .into();
    const M: u128 = 1_000_000_000_000_000_000_000_000_000_000; // 10^30
    let r = h.iter().fold(0u128, |r, &x| (r * 256 + x as u128) % M);
    (group(&format!("{r:030}")), h)
}

fn group(digits: &str) -> String {
    digits
        .as_bytes()
        .chunks(5)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect::<Vec<_>>()
        .join(" ")
}
