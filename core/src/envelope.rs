//! Envelope v2 (docs/PROTOCOL.md 4.1). Whole-buffer API plus a streaming one ([`seal_start`], [`Opener`]) that
//! produces and accepts exactly the same bytes, so large objects never have to sit in memory as a whole.
//!
//! ```text
//! header | header_mac(32) | meta_len(4, BE) | meta stream | payload stream
//! ```
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{
    Error,
    kdf::hkdf_sha256,
    kem::{self, CT_LEN, Recipient, Seed, WRAPPED_LEN},
    link::{Argon2Params, payload_key},
    sig, stream,
};

const MAGIC: &[u8; 4] = b"PST2";
const FMT: u8 = 2;
/// AEAD id of ChaCha20-Poly1305.
pub const AEAD_CHACHA20POLY1305: u8 = 0x01;
const CHUNK_LOG2: u8 = 16;
const FLAG_LINK: u8 = 1;
const FLAG_PASSWORD: u8 = 2;
const FLAG_SIGNED: u8 = 4;
const KNOWN_FLAGS: u8 = FLAG_LINK | FLAG_PASSWORD | FLAG_SIGNED;
const KIND_DEVICE: u8 = 1;
const RECIPIENT_LEN: usize = 1 + 16 + 1 + CT_LEN + WRAPPED_LEN;
/// Hard limits that bound parsing work and memory.
pub const MAX_RECIPIENTS: usize = 256;
/// Maximum sealed metadata plaintext (name, media type, size, created, sender).
pub const MAX_META: usize = 64 * 1024;

/// Header parameters of an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Random per-object value, also the AAD of every key wrap.
    pub file_nonce: [u8; 16],
    /// Link mode: no recipients, the DEK travels in the URL fragment.
    pub link: bool,
    /// Device recipients (empty in link mode).
    pub recipients: Vec<Recipient>,
    /// Argon2id parameters and salt when the link DEK is password-protected.
    pub password: Option<(Argon2Params, [u8; 16])>,
    /// The object carries a composite signature trailer (set by [`seal_signed`]).
    pub signed: bool,
}

impl Header {
    fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.recipients.len() > MAX_RECIPIENTS || self.link != self.recipients.is_empty() {
            return Err(Error::Param);
        }
        if self.password.is_some() && !self.link {
            return Err(Error::Param); // password wrapping is a link-mode feature
        }
        let mut flags = 0;
        if self.link {
            flags |= FLAG_LINK;
        }
        if self.password.is_some() {
            flags |= FLAG_PASSWORD;
        }
        if self.signed {
            flags |= FLAG_SIGNED;
        }
        let mut b = Vec::with_capacity(32 + self.recipients.len() * RECIPIENT_LEN + 28);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&[FMT, flags, AEAD_CHACHA20POLY1305, CHUNK_LOG2]);
        b.extend_from_slice(&self.file_nonce);
        b.extend_from_slice(&(self.recipients.len() as u16).to_be_bytes());
        for r in &self.recipients {
            b.extend_from_slice(&[KIND_DEVICE]);
            b.extend_from_slice(&r.key_id);
            b.extend_from_slice(&[kem::KEM_ID]);
            b.extend_from_slice(&r.kem_ct);
            b.extend_from_slice(&r.wrapped);
        }
        if let Some((p, salt)) = &self.password {
            for v in [p.m_kib, p.t, p.p] {
                b.extend_from_slice(&v.to_be_bytes());
            }
            b.extend_from_slice(salt);
        }
        Ok(b)
    }

    /// Parses a header from the start of `b`. Returns it with the number of bytes it occupies.
    /// Unknown versions, algorithm ids, flags and reserved recipient kinds are rejected.
    pub fn parse(b: &[u8]) -> Result<(Header, usize), Error> {
        let mut r = Reader(b);
        if r.take(4)? != MAGIC {
            return Err(Error::Truncated);
        }
        let fixed = r.take(4)?;
        let (fmt, flags, aead, log2) = (fixed[0], fixed[1], fixed[2], fixed[3]);
        if fmt != FMT
            || aead != AEAD_CHACHA20POLY1305
            || log2 != CHUNK_LOG2
            || flags & !KNOWN_FLAGS != 0
        {
            return Err(Error::Param);
        }
        let file_nonce: [u8; 16] = r.take(16)?.try_into().unwrap();
        let n = u16::from_be_bytes(r.take(2)?.try_into().unwrap()) as usize;
        let link = flags & FLAG_LINK != 0;
        if n > MAX_RECIPIENTS || link != (n == 0) {
            return Err(Error::Param);
        }
        let mut recipients = Vec::with_capacity(n);
        for _ in 0..n {
            let e = r.take(RECIPIENT_LEN)?;
            if e[0] != KIND_DEVICE || e[17] != kem::KEM_ID {
                return Err(Error::Param);
            }
            recipients.push(Recipient {
                key_id: e[1..17].try_into().unwrap(),
                kem_ct: e[18..18 + CT_LEN].try_into().unwrap(),
                wrapped: e[18 + CT_LEN..].try_into().unwrap(),
            });
        }
        let password = if flags & FLAG_PASSWORD != 0 {
            if !link {
                return Err(Error::Param);
            }
            let p = r.take(12)?;
            let u = |i: usize| u32::from_be_bytes(p[i..i + 4].try_into().unwrap());
            Some((
                Argon2Params {
                    m_kib: u(0),
                    t: u(4),
                    p: u(8),
                },
                r.take(16)?.try_into().unwrap(),
            ))
        } else {
            None
        };
        Ok((
            Header {
                file_nonce,
                link,
                recipients,
                password,
                signed: flags & FLAG_SIGNED != 0,
            },
            b.len() - r.0.len(),
        ))
    }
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
}

fn mac(dek: &[u8; 32], header: &[u8]) -> Result<Hmac<Sha256>, Error> {
    let k: Zeroizing<[u8; 32]> = Zeroizing::new(hkdf_sha256(dek, &[], b"paste/v2/header")?);
    let mut m = Hmac::<Sha256>::new_from_slice(&k[..]).map_err(|_| Error::Param)?;
    m.update(header);
    Ok(m)
}

fn meta_key(dek: &[u8; 32], file_nonce: &[u8; 16]) -> Result<Zeroizing<[u8; 32]>, Error> {
    Ok(Zeroizing::new(hkdf_sha256(
        dek,
        file_nonce,
        b"paste/v2/meta",
    )?))
}

/// Everything before the payload stream: header, header MAC, sealed metadata.
fn seal_prefix(dek: &[u8; 32], header: &Header, meta: &[u8]) -> Result<Vec<u8>, Error> {
    if meta.len() > MAX_META {
        return Err(Error::Param);
    }
    let mut out = header.to_bytes()?;
    let tag = mac(dek, &out)?.finalize().into_bytes();
    out.extend_from_slice(&tag);
    let meta_ct = stream::seal(&*meta_key(dek, &header.file_nonce)?, meta)?;
    out.extend_from_slice(&(meta_ct.len() as u32).to_be_bytes());
    out.extend_from_slice(&meta_ct);
    Ok(out)
}

fn seal_body(
    dek: &[u8; 32],
    header: &Header,
    meta: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut out = seal_prefix(dek, header, meta)?;
    out.extend(stream::seal(
        &*payload_key(dek, &header.file_nonce)?,
        payload,
    )?);
    Ok(out)
}

/// Seals an unsigned object. `dek` is the effective data key (for password links: the output of `link_dek`).
pub fn seal(
    dek: &[u8; 32],
    header: &Header,
    meta: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, Error> {
    if header.signed {
        return Err(Error::Param); // use seal_signed
    }
    seal_body(dek, header, meta, payload)
}

/// Seals a signed object: the composite signature covers SHA-256 of everything before the trailer.
/// Trailer: `sig || sig_id(1) || sig_len(2, BE)`.
pub fn seal_signed(
    dek: &[u8; 32],
    header: &Header,
    meta: &[u8],
    payload: &[u8],
    signer: &sig::SigSeed,
) -> Result<Vec<u8>, Error> {
    let mut h = header.clone();
    h.signed = true;
    let mut out = seal_body(dek, &h, meta, payload)?;
    let s = sig::sign(signer, SIG_CONTEXT, &Sha256::digest(&out))?;
    out.extend_from_slice(&s);
    out.push(sig::SIG_ID);
    out.extend_from_slice(&(sig::SIG_LEN as u16).to_be_bytes());
    Ok(out)
}

const SIG_CONTEXT: &[u8] = b"object";

fn open_body(dek: &[u8; 32], bytes: &[u8]) -> Result<(Header, Vec<u8>, Vec<u8>), Error> {
    let (h, n) = Header::parse(bytes)?;
    let mut r = Reader(&bytes[n..]);
    let tag = r.take(32)?;
    mac(dek, &bytes[..n])?
        .verify_slice(tag)
        .map_err(|_| Error::Auth)?;
    let meta_len = u32::from_be_bytes(r.take(4)?.try_into().unwrap()) as usize;
    if meta_len > MAX_META + stream::TAG {
        return Err(Error::Param);
    }
    let meta = stream::open(&*meta_key(dek, &h.file_nonce)?, r.take(meta_len)?)?;
    let payload = stream::open(&*payload_key(dek, &h.file_nonce)?, r.0)?;
    Ok((h, meta, payload))
}

/// Verifies the header MAC (before anything is decrypted), then opens metadata and payload.
/// Refuses signed objects: use [`open_signed`], so a signature check cannot be skipped by accident.
pub fn open(dek: &[u8; 32], bytes: &[u8]) -> Result<(Header, Vec<u8>, Vec<u8>), Error> {
    if Header::parse(bytes)?.0.signed {
        return Err(Error::Param);
    }
    open_body(dek, bytes)
}

/// Opens a signed object: header MAC, then the composite signature of `sender`, and only then decryption.
pub fn open_signed(
    dek: &[u8; 32],
    bytes: &[u8],
    sender: &[u8; sig::PK_LEN],
) -> Result<(Header, Vec<u8>, Vec<u8>), Error> {
    if !Header::parse(bytes)?.0.signed {
        return Err(Error::Param);
    }
    let trailer = 3 + sig::SIG_LEN;
    if bytes.len() < trailer {
        return Err(Error::Truncated);
    }
    let (body, t) = bytes.split_at(bytes.len() - trailer);
    let (s, meta) = t.split_at(sig::SIG_LEN);
    if meta[0] != sig::SIG_ID || u16::from_be_bytes([meta[1], meta[2]]) as usize != sig::SIG_LEN {
        return Err(Error::Param);
    }
    let (_, n) = Header::parse(body)?;
    mac(dek, &body[..n])?
        .verify_slice(&body[n..n + 32.min(body.len() - n)])
        .map_err(|_| Error::Auth)?;
    sig::verify(
        sender,
        SIG_CONTEXT,
        &Sha256::digest(body),
        s.try_into().unwrap(),
    )?;
    open_body(dek, body)
}

/// Opens an object addressed to a device: finds the recipient entry for `key_id`, unwraps the DEK, then [`open`].
pub fn open_for_device(
    seed: &Seed,
    key_id: &[u8; 16],
    bytes: &[u8],
) -> Result<(Header, Vec<u8>, Vec<u8>), Error> {
    let (h, _) = Header::parse(bytes)?;
    let r = h
        .recipients
        .iter()
        .find(|r| &r.key_id == key_id)
        .ok_or(Error::Auth)?;
    let dek = kem::unwrap_dek(seed, &h.file_nonce, r)?;
    open(&dek, bytes)
}

/// Seals a signed object for device recipients `(kem_pk, key_id)`: random data key and file nonce, one key wrap per
/// recipient, composite signature of `signer` (PROTOCOL.md 7a).
pub fn seal_to_devices(
    recipients: &[([u8; kem::PK_LEN], [u8; 16])],
    meta: &[u8],
    payload: &[u8],
    signer: &sig::SigSeed,
) -> Result<Vec<u8>, Error> {
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENTS {
        return Err(Error::Param);
    }
    let mut dek = Zeroizing::new([0u8; 32]);
    let mut file_nonce = [0u8; 16];
    getrandom::fill(&mut dek[..]).map_err(|_| Error::Param)?;
    getrandom::fill(&mut file_nonce).map_err(|_| Error::Param)?;
    let recipients = recipients
        .iter()
        .map(|(pk, kid)| kem::wrap_dek(pk, *kid, &file_nonce, &dek))
        .collect::<Result<Vec<_>, _>>()?;
    let header = Header {
        file_nonce,
        link: false,
        recipients,
        password: None,
        signed: true,
    };
    seal_signed(&dek, &header, meta, payload, signer)
}

/// Opens a signed object addressed to a device: unwraps the data key for `key_id`, then [`open_signed`] with the
/// sender's composite public key.
pub fn open_signed_for_device(
    seed: &Seed,
    key_id: &[u8; 16],
    bytes: &[u8],
    sender: &[u8; sig::PK_LEN],
) -> Result<(Header, Vec<u8>, Vec<u8>), Error> {
    let (h, _) = Header::parse(bytes)?;
    let r = h
        .recipients
        .iter()
        .find(|r| &r.key_id == key_id)
        .ok_or(Error::Auth)?;
    let dek = kem::unwrap_dek(seed, &h.file_nonce, r)?;
    open_signed(&dek, bytes, sender)
}

/// Creates a link object: a random DEK that belongs in the URL fragment, optionally hardened with `password`
/// (Argon2id, default parameters, random salt). Returns the envelope and the fragment key.
pub fn seal_link(
    meta: &[u8],
    payload: &[u8],
    password: Option<&[u8]>,
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), Error> {
    let (header, eff, dek) = new_link(password)?;
    Ok((seal(&eff, &header, meta, payload)?, dek))
}

/// A 256-bit key wiped on drop.
type Key = Zeroizing<[u8; 32]>;

/// A fresh link header, its effective data key and the fragment key (random DEK, optional Argon2id password).
fn new_link(password: Option<&[u8]>) -> Result<(Header, Key, Key), Error> {
    let mut dek = Zeroizing::new([0u8; 32]);
    let mut file_nonce = [0u8; 16];
    getrandom::fill(&mut dek[..]).map_err(|_| Error::Param)?;
    getrandom::fill(&mut file_nonce).map_err(|_| Error::Param)?;
    let mut header = Header {
        file_nonce,
        link: true,
        recipients: vec![],
        password: None,
        signed: false,
    };
    let eff = match password {
        None => dek.clone(),
        Some(pw) => {
            let mut salt = [0u8; 16];
            getrandom::fill(&mut salt).map_err(|_| Error::Param)?;
            let params = Argon2Params::DEFAULT;
            header.password = Some((params, salt));
            crate::link::link_dek(&dek, pw, &salt, params)?
        }
    };
    Ok((header, eff, dek))
}

/// Opens a link object with the fragment key and, if the header asks for one, the password.
/// A missing or unexpected password is [`Error::Param`]; a wrong one is [`Error::Auth`].
pub fn open_link(
    fragment_key: &[u8; 32],
    password: Option<&[u8]>,
    bytes: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let (h, _) = Header::parse(bytes)?;
    if !h.link {
        return Err(Error::Param);
    }
    let eff = match (h.password, password) {
        (None, None) => Zeroizing::new(*fragment_key),
        (Some((params, salt)), Some(pw)) => crate::link::link_dek(fragment_key, pw, &salt, params)?,
        _ => return Err(Error::Param),
    };
    let (_, meta, payload) = open(&eff, bytes)?;
    Ok((meta, payload))
}

/// Streaming sealer of the payload. Feed plaintext in pieces of any size with [`PayloadSealer::push`] and end with
/// [`PayloadSealer::finish`]; the concatenated output equals the payload stream of [`seal`].
pub struct PayloadSealer {
    key: Zeroizing<[u8; 32]>,
    index: u128,
    buf: Vec<u8>,
}

impl PayloadSealer {
    /// Seals every complete chunk that is known not to be the last one. A full chunk is held back until more
    /// input arrives, because the final chunk carries its own nonce flag.
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        let mut off = 0;
        while self.buf.len() - off > stream::CHUNK {
            out.extend(stream::seal_chunk(
                &self.key,
                self.index,
                false,
                &self.buf[off..off + stream::CHUNK],
            )?);
            self.index += 1;
            off += stream::CHUNK;
        }
        self.buf.drain(..off);
        Ok(out)
    }

    /// Seals the final chunk (possibly empty, possibly a full chunk).
    pub fn finish(self) -> Result<Vec<u8>, Error> {
        stream::seal_chunk(&self.key, self.index, true, &self.buf)
    }
}

/// Starts an unsigned object: returns the prefix (header, MAC, sealed metadata) and the payload sealer.
pub fn seal_start(
    dek: &[u8; 32],
    header: &Header,
    meta: &[u8],
) -> Result<(Vec<u8>, PayloadSealer), Error> {
    if header.signed {
        return Err(Error::Param); // a signature covers the whole object: use seal_signed
    }
    let prefix = seal_prefix(dek, header, meta)?;
    let key = payload_key(dek, &header.file_nonce)?;
    Ok((
        prefix,
        PayloadSealer {
            key,
            index: 0,
            buf: Vec::new(),
        },
    ))
}

/// Streaming [`seal_link`]: returns the prefix, the payload sealer and the fragment key.
pub fn seal_link_start(
    meta: &[u8],
    password: Option<&[u8]>,
) -> Result<(Vec<u8>, PayloadSealer, Key), Error> {
    let (header, eff, dek) = new_link(password)?;
    let (prefix, sealer) = seal_start(&eff, &header, meta)?;
    Ok((prefix, sealer, dek))
}

/// Upper bound of the bytes buffered before the header and metadata are complete.
const MAX_PREFIX: usize =
    64 * 1024 + MAX_RECIPIENTS * RECIPIENT_LEN + 32 + 4 + MAX_META + stream::TAG;

enum Phase {
    Prefix,
    Payload {
        key: Zeroizing<[u8; 32]>,
        index: u128,
    },
}

/// Streaming open of an unsigned link object (what the public link page runs). Feed the bytes as they arrive;
/// [`Opener::feed`] returns the plaintext that is already authenticated. The header MAC is checked before anything
/// is decrypted, a missing or unexpected password is [`Error::Param`], a wrong one or any modification [`Error::Auth`],
/// a cut object [`Error::Truncated`] at [`Opener::finish`].
pub struct Opener {
    fragment_key: Zeroizing<[u8; 32]>,
    password: Option<Zeroizing<Vec<u8>>>,
    buf: Vec<u8>,
    phase: Phase,
    meta: Option<Vec<u8>>,
}

impl Opener {
    /// `fragment_key` is the key from the URL; `password` only for objects that ask for one.
    pub fn new_link(fragment_key: &[u8; 32], password: Option<&[u8]>) -> Self {
        Opener {
            fragment_key: Zeroizing::new(*fragment_key),
            password: password.map(|p| Zeroizing::new(p.to_vec())),
            buf: Vec::new(),
            phase: Phase::Prefix,
            meta: None,
        }
    }

    /// Decrypted metadata, once the prefix has been read.
    pub fn meta(&self) -> Option<&[u8]> {
        self.meta.as_deref()
    }

    /// Takes the next bytes of the object; returns the payload plaintext that is complete and authenticated.
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.buf.extend_from_slice(data);
        if let Phase::Prefix = self.phase
            && !self.try_prefix()?
        {
            if self.buf.len() > MAX_PREFIX {
                return Err(Error::Param);
            }
            return Ok(Vec::new());
        }
        let Phase::Payload { key, index } = &mut self.phase else {
            return Ok(Vec::new());
        };
        const FULL: usize = stream::CHUNK + stream::TAG;
        let mut out = Vec::new();
        let mut off = 0;
        while self.buf.len() - off > FULL {
            out.extend(stream::open_chunk(
                key,
                *index,
                false,
                &self.buf[off..off + FULL],
            )?);
            *index += 1;
            off += FULL;
        }
        self.buf.drain(..off);
        Ok(out)
    }

    /// Opens the final chunk. Fails if the object ended early.
    pub fn finish(mut self) -> Result<Vec<u8>, Error> {
        let Phase::Payload { key, index } = &mut self.phase else {
            return Err(Error::Truncated);
        };
        if self.buf.len() < stream::TAG || self.buf.len() > stream::CHUNK + stream::TAG {
            return Err(Error::Truncated);
        }
        stream::open_chunk(key, *index, true, &self.buf)
    }

    // Parses header + MAC + metadata once all of it is buffered; false = need more bytes.
    fn try_prefix(&mut self) -> Result<bool, Error> {
        let (h, n) = match Header::parse(&self.buf) {
            Ok(x) => x,
            Err(Error::Truncated) if self.buf.len() < 8 || &self.buf[..4] == MAGIC => {
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        if !h.link || h.signed {
            return Err(Error::Param);
        }
        if self.buf.len() < n + 32 + 4 {
            return Ok(false);
        }
        let eff = match (&h.password, &self.password) {
            (None, None) => self.fragment_key.clone(),
            (Some((params, salt)), Some(pw)) => {
                crate::link::link_dek(&self.fragment_key, pw, salt, *params)?
            }
            _ => return Err(Error::Param),
        };
        mac(&eff, &self.buf[..n])?
            .verify_slice(&self.buf[n..n + 32])
            .map_err(|_| Error::Auth)?;
        let meta_len = u32::from_be_bytes(self.buf[n + 32..n + 36].try_into().unwrap()) as usize;
        if meta_len > MAX_META + stream::TAG {
            return Err(Error::Param);
        }
        let end = n + 36 + meta_len;
        if self.buf.len() < end {
            return Ok(false);
        }
        self.meta = Some(stream::open(
            &*meta_key(&eff, &h.file_nonce)?,
            &self.buf[n + 36..end],
        )?);
        self.phase = Phase::Payload {
            key: payload_key(&eff, &h.file_nonce)?,
            index: 0,
        };
        self.buf.drain(..end);
        Ok(true)
    }
}

/// Whether a link object asks for a password: `None` until enough of the header has arrived.
pub fn link_needs_password(head: &[u8]) -> Option<bool> {
    Header::parse(head).ok().map(|(h, _)| h.password.is_some())
}
