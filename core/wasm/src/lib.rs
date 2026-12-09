//! Browser bindings. Thin on purpose: all logic and all tests live in paste-core.
//! Errors cross the boundary as generic messages only (no key material, no plaintext).
use paste_core::envelope;
use wasm_bindgen::prelude::*;

fn js<E: core::fmt::Display>(e: E) -> JsError {
    JsError::new(&e.to_string())
}

/// Result of [`link_encrypt`]: the object to upload and the key for the URL fragment.
#[wasm_bindgen]
pub struct LinkSealed {
    envelope: Vec<u8>,
    key: Vec<u8>,
}

#[wasm_bindgen]
impl LinkSealed {
    /// The sealed object (upload this).
    #[wasm_bindgen(getter)]
    pub fn envelope(&self) -> Vec<u8> {
        self.envelope.clone()
    }
    /// The 32-byte key that belongs in `#k=` and must never reach the server.
    #[wasm_bindgen(getter)]
    pub fn key(&self) -> Vec<u8> {
        self.key.clone()
    }
}

/// Result of [`link_decrypt`].
#[wasm_bindgen]
pub struct LinkOpened {
    meta: Vec<u8>,
    payload: Vec<u8>,
}

#[wasm_bindgen]
impl LinkOpened {
    /// Decrypted metadata.
    #[wasm_bindgen(getter)]
    pub fn meta(&self) -> Vec<u8> {
        self.meta.clone()
    }
    /// Decrypted payload.
    #[wasm_bindgen(getter)]
    pub fn payload(&self) -> Vec<u8> {
        self.payload.clone()
    }
}

/// Encrypts `payload` for a link, optionally protected by `password`.
#[wasm_bindgen]
pub fn link_encrypt(
    meta: &[u8],
    payload: &[u8],
    password: Option<String>,
) -> Result<LinkSealed, JsError> {
    let (envelope, key) =
        envelope::seal_link(meta, payload, password.as_deref().map(str::as_bytes)).map_err(js)?;
    Ok(LinkSealed {
        envelope,
        key: key.to_vec(),
    })
}

/// Decrypts a link object with the fragment key and, when the object requires one, the password.
#[wasm_bindgen]
pub fn link_decrypt(
    key: &[u8],
    password: Option<String>,
    envelope: &[u8],
) -> Result<LinkOpened, JsError> {
    let key: [u8; 32] = key
        .try_into()
        .map_err(|_| JsError::new("invalid parameter"))?;
    let (meta, payload) =
        envelope::open_link(&key, password.as_deref().map(str::as_bytes), envelope).map_err(js)?;
    Ok(LinkOpened { meta, payload })
}

/// Library version, for the client's capability check.
#[wasm_bindgen]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Seals bytes (normally a ZIP built in the browser) into a `.paste` archive with a passphrase.
#[wasm_bindgen]
pub fn archive_seal(passphrase: &str, plain: &[u8]) -> Result<Vec<u8>, JsError> {
    paste_core::archive::seal(passphrase.as_bytes(), plain).map_err(js)
}

/// Opens a `.paste` archive.
#[wasm_bindgen]
pub fn archive_open(passphrase: &str, bytes: &[u8]) -> Result<Vec<u8>, JsError> {
    paste_core::archive::open(passphrase.as_bytes(), bytes).map_err(js)
}

/// Streaming link encryption: the page reads the file in slices, so a large file never sits in memory whole.
/// Upload `prefix`, then every `push` output in order, then `finish`; `key` goes into `#k=`.
#[wasm_bindgen]
pub struct LinkStreamSealer {
    prefix: Vec<u8>,
    key: Vec<u8>,
    sealer: Option<envelope::PayloadSealer>,
}

#[wasm_bindgen]
impl LinkStreamSealer {
    /// Starts a link object with its metadata, optionally protected by `password`.
    #[wasm_bindgen(constructor)]
    pub fn new(meta: &[u8], password: Option<String>) -> Result<LinkStreamSealer, JsError> {
        let (prefix, sealer, key) =
            envelope::seal_link_start(meta, password.as_deref().map(str::as_bytes)).map_err(js)?;
        Ok(LinkStreamSealer {
            prefix,
            key: key.to_vec(),
            sealer: Some(sealer),
        })
    }
    /// Header, header MAC and sealed metadata: the first bytes of the object.
    #[wasm_bindgen(getter)]
    pub fn prefix(&self) -> Vec<u8> {
        self.prefix.clone()
    }
    /// The 32-byte key that belongs in `#k=` and must never reach the server.
    #[wasm_bindgen(getter)]
    pub fn key(&self) -> Vec<u8> {
        self.key.clone()
    }
    /// Encrypts the next slice of the file; returns the ciphertext that is ready (may be empty).
    pub fn push(&mut self, data: &[u8]) -> Result<Vec<u8>, JsError> {
        self.sealer
            .as_mut()
            .ok_or_else(|| JsError::new("finished"))?
            .push(data)
            .map_err(js)
    }
    /// The final chunk. The sealer cannot be used afterwards.
    pub fn finish(&mut self) -> Result<Vec<u8>, JsError> {
        self.sealer
            .take()
            .ok_or_else(|| JsError::new("finished"))?
            .finish()
            .map_err(js)
    }
}

/// Streaming link decryption: feed the downloaded bytes as they arrive.
#[wasm_bindgen]
pub struct LinkStreamOpener {
    opener: Option<envelope::Opener>,
}

#[wasm_bindgen]
impl LinkStreamOpener {
    /// `key` from the URL fragment; `password` only for objects that ask for one.
    #[wasm_bindgen(constructor)]
    pub fn new(key: &[u8], password: Option<String>) -> Result<LinkStreamOpener, JsError> {
        let key: [u8; 32] = key
            .try_into()
            .map_err(|_| JsError::new("invalid parameter"))?;
        Ok(LinkStreamOpener {
            opener: Some(envelope::Opener::new_link(
                &key,
                password.as_deref().map(str::as_bytes),
            )),
        })
    }
    /// Decrypted metadata once the start of the object has arrived (undefined before).
    pub fn meta(&self) -> Option<Vec<u8>> {
        self.opener.as_ref()?.meta().map(<[u8]>::to_vec)
    }
    /// Takes the next downloaded bytes; returns authenticated plaintext that is ready (may be empty).
    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<u8>, JsError> {
        self.opener
            .as_mut()
            .ok_or_else(|| JsError::new("finished"))?
            .feed(data)
            .map_err(js)
    }
    /// Checks and returns the last piece. Fails if the download was cut short.
    pub fn finish(&mut self) -> Result<Vec<u8>, JsError> {
        self.opener
            .take()
            .ok_or_else(|| JsError::new("finished"))?
            .finish()
            .map_err(js)
    }
}

/// 1 if the link object needs a password, 0 if not, -1 if more of its start is needed to tell.
#[wasm_bindgen]
pub fn link_needs_password(head: &[u8]) -> i32 {
    match envelope::link_needs_password(head) {
        Some(true) => 1,
        Some(false) => 0,
        None => -1,
    }
}

// ---- devices, manifests and user-to-user objects (docs/PROTOCOL.md 7a) ----

use paste_core::{
    device::Device,
    kem,
    manifest::{self, Entry, Link, Manifest},
    sig,
};

fn device(secret: &[u8]) -> Result<Device, JsError> {
    Device::from_secret(secret).map_err(js)
}

fn secs(v: f64) -> u64 {
    if v.is_finite() && v > 0.0 {
        v as u64
    } else {
        0
    }
}

/// A new device secret (96 bytes). Store it on this device only.
#[wasm_bindgen]
pub fn device_new() -> Result<Vec<u8>, JsError> {
    Ok(Device::generate().map_err(js)?.secret().to_vec())
}

/// Public keys of a device.
#[wasm_bindgen]
pub struct DevicePublic {
    kem_pk: Vec<u8>,
    sig_pk: Vec<u8>,
    key_id: Vec<u8>,
}

#[wasm_bindgen]
impl DevicePublic {
    /// X-Wing public key (1216 bytes).
    #[wasm_bindgen(getter)]
    pub fn kem_pk(&self) -> Vec<u8> {
        self.kem_pk.clone()
    }
    /// Composite signature public key (1984 bytes).
    #[wasm_bindgen(getter)]
    pub fn sig_pk(&self) -> Vec<u8> {
        self.sig_pk.clone()
    }
    /// 16-byte key id.
    #[wasm_bindgen(getter)]
    pub fn key_id(&self) -> Vec<u8> {
        self.key_id.clone()
    }
}

/// Public keys of the device with `secret`.
#[wasm_bindgen]
pub fn device_public(secret: &[u8]) -> Result<DevicePublic, JsError> {
    let d = device(secret)?;
    Ok(DevicePublic {
        kem_pk: d.kem_pk().to_vec(),
        sig_pk: d.sig_pk().to_vec(),
        key_id: d.key_id().to_vec(),
    })
}

/// A manifest body with its signature, ready to publish.
#[wasm_bindgen]
pub struct SignedManifest {
    body: Vec<u8>,
    sig: Vec<u8>,
}

#[wasm_bindgen]
impl SignedManifest {
    /// Manifest body.
    #[wasm_bindgen(getter)]
    pub fn body(&self) -> Vec<u8> {
        self.body.clone()
    }
    /// Composite signature of the body.
    #[wasm_bindgen(getter)]
    pub fn sig(&self) -> Vec<u8> {
        self.sig.clone()
    }
}

fn signed(mut m: Manifest, d: &Device) -> Result<SignedManifest, JsError> {
    let (body, s) = m.sign(d).map_err(js)?;
    Ok(SignedManifest {
        body,
        sig: s.to_vec(),
    })
}

/// First manifest of an account: this device as the root.
#[wasm_bindgen]
pub fn manifest_genesis(
    secret: &[u8],
    name: &str,
    label: &str,
    now: f64,
) -> Result<SignedManifest, JsError> {
    let d = device(secret)?;
    signed(Manifest::genesis(name, &d, label, secs(now)), &d)
}

/// Reset after losing all devices: this device becomes the new root (needs a recovery code on the server).
#[wasm_bindgen]
pub fn manifest_reset(
    secret: &[u8],
    prev_counter: f64,
    name: &str,
    label: &str,
    now: f64,
) -> Result<SignedManifest, JsError> {
    let d = device(secret)?;
    signed(
        Manifest::reset(secs(prev_counter), name, &d, label, secs(now)).map_err(js)?,
        &d,
    )
}

/// Next version of a verified manifest with a paired device added, signed by this device.
#[wasm_bindgen]
pub fn manifest_add(
    secret: &[u8],
    prev_body: &[u8],
    kem_pk: &[u8],
    sig_pk: &[u8],
    label: &str,
    now: f64,
) -> Result<SignedManifest, JsError> {
    let d = device(secret)?;
    let prev = Manifest::parse(prev_body).map_err(js)?;
    let e = Entry::from_keys(kem_pk, sig_pk, label, secs(now)).map_err(js)?;
    signed(prev.with_added(e).map_err(js)?, &d)
}

/// Next version of a verified manifest with `key_id` revoked, signed by this device.
#[wasm_bindgen]
pub fn manifest_revoke(
    secret: &[u8],
    prev_body: &[u8],
    key_id: &[u8],
    now: f64,
) -> Result<SignedManifest, JsError> {
    let d = device(secret)?;
    let prev = Manifest::parse(prev_body).map_err(js)?;
    let kid: [u8; 16] = key_id
        .try_into()
        .map_err(|_| JsError::new("invalid parameter"))?;
    signed(prev.with_revoked(&kid, secs(now)).map_err(js)?, &d)
}

/// A verified manifest version.
#[wasm_bindgen]
pub struct ManifestView {
    m: Manifest,
    link: Link,
}

fn at(m: &Manifest, i: usize) -> Result<&Entry, JsError> {
    m.entries
        .get(i)
        .ok_or_else(|| JsError::new("invalid parameter"))
}

#[wasm_bindgen]
impl ManifestView {
    /// Version number.
    #[wasm_bindgen(getter)]
    pub fn counter(&self) -> f64 {
        self.m.counter as f64
    }
    /// "genesis", "next" or "reset" (root changed: show a hard warning).
    #[wasm_bindgen(getter)]
    pub fn link(&self) -> String {
        match self.link {
            Link::Genesis => "genesis",
            Link::Next => "next",
            Link::Reset => "reset",
        }
        .into()
    }
    /// The signed body (keep it as the trusted previous version).
    #[wasm_bindgen(getter)]
    pub fn body(&self) -> Result<Vec<u8>, JsError> {
        self.m.to_bytes().map_err(js)
    }
    /// Number of entries (revoked ones included).
    #[wasm_bindgen(getter)]
    pub fn len(&self) -> usize {
        self.m.entries.len()
    }
    /// True when there are no entries (never for a verified manifest).
    pub fn is_empty(&self) -> bool {
        self.m.entries.is_empty()
    }
    /// key_id of entry `i`.
    pub fn key_id(&self, i: usize) -> Result<Vec<u8>, JsError> {
        Ok(at(&self.m, i)?.key_id.to_vec())
    }
    /// Label of entry `i`.
    pub fn label(&self, i: usize) -> Result<String, JsError> {
        Ok(at(&self.m, i)?.label.clone())
    }
    /// Creation time of entry `i` (unix seconds).
    pub fn created(&self, i: usize) -> Result<f64, JsError> {
        Ok(at(&self.m, i)?.created as f64)
    }
    /// Revocation time of entry `i` (0 = active).
    pub fn revoked(&self, i: usize) -> Result<f64, JsError> {
        Ok(at(&self.m, i)?.revoked as f64)
    }
    /// X-Wing public key of entry `i`.
    pub fn kem_pk(&self, i: usize) -> Result<Vec<u8>, JsError> {
        Ok(at(&self.m, i)?.kem_pk.to_vec())
    }
    /// Signature public key of entry `i`.
    pub fn sig_pk(&self, i: usize) -> Result<Vec<u8>, JsError> {
        Ok(at(&self.m, i)?.sig_pk.to_vec())
    }
}

/// Verifies one version of account `name`'s manifest after `prev_body` (a version already verified by this client,
/// or undefined for version 1). Throws on any violation.
#[wasm_bindgen]
pub fn manifest_check(
    name: &str,
    prev_body: Option<Vec<u8>>,
    body: &[u8],
    sig: &[u8],
) -> Result<ManifestView, JsError> {
    let prev = prev_body
        .map(|b| Manifest::parse(&b))
        .transpose()
        .map_err(js)?;
    let (m, link) = manifest::check(name, prev.as_ref(), body, sig).map_err(js)?;
    Ok(ManifestView { m, link })
}

/// Reads a manifest body this client verified earlier (stored locally). Does not verify anything.
#[wasm_bindgen]
pub fn manifest_open(body: &[u8]) -> Result<ManifestView, JsError> {
    Ok(ManifestView {
        m: Manifest::parse(body).map_err(js)?,
        link: Link::Next,
    })
}

/// Safety number (30 digits in groups of 5) between two accounts, from their verified manifests.
#[wasm_bindgen]
pub fn safety_number(body_a: &[u8], body_b: &[u8]) -> Result<String, JsError> {
    let a = Manifest::parse(body_a).map_err(js)?;
    let b = Manifest::parse(body_b).map_err(js)?;
    Ok(manifest::safety_number(a.root(), b.root()).0)
}

/// Device code shown during pairing (20 digits in groups of 5).
#[wasm_bindgen]
pub fn device_code(key_id: &[u8]) -> Result<String, JsError> {
    let kid: [u8; 16] = key_id
        .try_into()
        .map_err(|_| JsError::new("invalid parameter"))?;
    Ok(manifest::device_code(&kid))
}

const REC: usize = kem::PK_LEN + 16;

/// Seals a signed object to devices. `recipients` is the concatenation of `kem_pk(1216) || key_id(16)` records.
#[wasm_bindgen]
pub fn seal_to(
    secret: &[u8],
    recipients: &[u8],
    meta: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>, JsError> {
    if recipients.is_empty() || !recipients.len().is_multiple_of(REC) {
        return Err(JsError::new("invalid parameter"));
    }
    let to: Vec<([u8; kem::PK_LEN], [u8; 16])> = recipients
        .chunks(REC)
        .map(|c| {
            (
                c[..kem::PK_LEN].try_into().unwrap(),
                c[kem::PK_LEN..].try_into().unwrap(),
            )
        })
        .collect();
    let d = device(secret)?;
    envelope::seal_to_devices(&to, meta, payload, d.sig_seed()).map_err(js)
}

/// Opens a signed object addressed to this device; `sender_sig_pk` comes from the sender's verified manifest.
#[wasm_bindgen]
pub fn open_from(secret: &[u8], sender_sig_pk: &[u8], bytes: &[u8]) -> Result<LinkOpened, JsError> {
    let d = device(secret)?;
    let spk: [u8; sig::PK_LEN] = sender_sig_pk
        .try_into()
        .map_err(|_| JsError::new("invalid parameter"))?;
    let (_, meta, payload) =
        envelope::open_signed_for_device(d.kem_seed(), &d.key_id(), bytes, &spk).map_err(js)?;
    Ok(LinkOpened { meta, payload })
}
