//! Prints docs/vectors/core-v1.json. Inputs are fixed, so output is reproducible:
//!   cargo run --example gen_vectors > ../docs/vectors/core-v1.json
use paste_core::{device::Device, envelope, kdf::hkdf_sha256, kem, link::*, manifest, sig, stream};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 + 7) as u8).collect()
}

fn main() {
    let key = [7u8; 32];
    let streams: Vec<Value> = [0usize, 1, 65535, 65536, 65537, 131072, 140000]
        .iter()
        .map(|&n| {
            let pt = pattern(n);
            let ct = stream::seal(&key, &pt).unwrap();
            let mut v = json!({"key": hex(&key), "plaintext_len": n, "plaintext_pattern": "(i*31+7) mod 256",
                               "ciphertext_len": ct.len(), "ciphertext_sha256": hex(&Sha256::digest(&ct))});
            if n <= 1 {
                v["ciphertext"] = json!(hex(&ct)); // big vectors carry only the hash to keep the file small
            }
            v
        })
        .collect();
    let dek = [1u8; 32];
    let nonce = [2u8; 16];
    let salt = [9u8; 16];
    let hk: [u8; 42] = hkdf_sha256(b"input key material", b"salt", b"paste/v2/test").unwrap();
    let seed = Zeroizing::new([0x42u8; 32]);
    let pk = kem::public_key(&seed);
    let kid = kem::key_id(&pk, b"example-signature-public-key");
    let wrapped = kem::wrap_dek_with(&pk, kid, &nonce, &[0x5au8; 32], &[0x11u8; 64]).unwrap();
    let env_dek = [0x77u8; 32];
    let rec = kem::wrap_dek_with(&pk, kid, &nonce, &env_dek, &[0x22u8; 64]).unwrap();
    let dev_hdr = envelope::Header {
        file_nonce: nonce,
        link: false,
        recipients: vec![rec],
        password: None,
        signed: false,
    };
    let link_hdr = envelope::Header {
        file_nonce: nonce,
        link: true,
        recipients: vec![],
        password: None,
        signed: false,
    };
    let meta = br#"{"name":"a.txt","type":"text/plain"}"#;
    let body = pattern(100);
    let dev_env = envelope::seal(&env_dek, &dev_hdr, meta, &body).unwrap();
    let link_env = envelope::seal(&env_dek, &link_hdr, meta, &body).unwrap();
    let sseed = Zeroizing::new([0x33u8; 64]);
    let spk = sig::public_key(&sseed);
    let smsg = b"paste signature test message";
    let ssig = sig::sign(&sseed, b"manifest", smsg).unwrap();
    let signed_env = envelope::seal_signed(&env_dek, &link_hdr, meta, &body, &sseed).unwrap();
    let arch_pt = pattern(70_000);
    let arch = paste_core::archive::seal_with(
        b"XXXXX-YYYYY-ZZZZZ-77777",
        &arch_pt,
        Argon2Params::DEFAULT,
        &[0x44u8; 16],
    )
    .unwrap();
    let d1 = Device::from_secret(&[0x51u8; 96]).unwrap();
    let d2 = Device::from_secret(&[0x52u8; 96]).unwrap();
    let mut m1 = manifest::Manifest::genesis("alice", &d1, "laptop", 1_700_000_000);
    let (mb1, ms1) = m1.sign(&d1).unwrap();
    let mut m2 = m1
        .with_added(manifest::Entry::for_device(&d2, "phone", 1_700_000_100))
        .unwrap();
    let (mb2, ms2) = m2.sign(&d1).unwrap();
    let doc = json!({
        "manifest": {"name": "alice", "spec": "docs/PROTOCOL.md 7a",
                     "chain": [{"body": hex(&mb1), "sig": hex(&ms1)}, {"body": hex(&mb2), "sig": hex(&ms2)}],
                     "device_code_1": manifest::device_code(&d1.key_id()),
                     "safety_number_1_2": manifest::safety_number(m1.root(), m2.entries.last().unwrap()).0},
        "archive": {"passphrase": "XXXXX-YYYYY-ZZZZZ-77777", "plaintext_len": arch_pt.len(),
                    "plaintext_pattern": "(i*31+7) mod 256", "archive": hex(&arch)},
        "spec": "docs/PROTOCOL.md sections 4.4 and 4.5",
        "hkdf_sha256": {"ikm": hex(b"input key material"), "salt": hex(b"salt"),
                        "info": hex(b"paste/v2/test"), "okm": hex(&hk)},
        "stream": streams,
        "wrap_dek": {"seed": hex(&*seed), "pk": hex(&pk), "key_id": hex(&kid), "file_nonce": hex(&nonce),
                     "dek": hex(&[0x5au8; 32]), "randomness": hex(&[0x11u8; 64]),
                     "kem_ct": hex(&wrapped.kem_ct), "wrapped": hex(&wrapped.wrapped)},
        "envelope": {"meta": String::from_utf8(meta.to_vec()).unwrap(), "payload_len": body.len(),
                     "payload_pattern": "(i*31+7) mod 256", "dek": hex(&env_dek), "seed": hex(&*seed),
                     "key_id": hex(&kid),
                     "device": hex(&dev_env), "link": hex(&link_env)},
        "composite_signature": {"seed": hex(&*sseed), "pk": hex(&spk), "context": "manifest",
                                "message": hex(smsg), "signature": hex(&ssig), "signed_envelope": hex(&signed_env)},
        "payload_key": {"dek": hex(&dek), "file_nonce": hex(&nonce),
                        "key": hex(&*payload_key(&dek, &nonce).unwrap())},
        "link_dek": {"dek": hex(&dek), "password": "correct horse battery", "salt": hex(&salt),
                     "m_kib": 65536, "t": 3, "p": 1,
                     "key": hex(&*link_dek(&dek, b"correct horse battery", &salt, Argon2Params::DEFAULT).unwrap())},
    });
    println!("{}", serde_json::to_string_pretty(&doc).unwrap());
}
