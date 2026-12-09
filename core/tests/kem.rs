use paste_core::{Error, kem::*};
use serde::Deserialize;

#[derive(Deserialize)]
struct Kat {
    seed: String,
    eseed: String,
    pk: String,
    ct: String,
}

fn kats() -> Vec<Kat> {
    serde_json::from_str(include_str!("../../docs/vectors/xwing-draft06-kat.json")).unwrap()
}

fn seed_of(hexs: &str) -> Seed {
    let mut s = generate_seed().unwrap();
    s.copy_from_slice(&hex::decode(hexs).unwrap());
    s
}

#[test]
fn official_xwing_kats_match_public_key_and_ciphertext() {
    let ks = kats();
    assert!(ks.len() >= 3);
    for k in ks {
        let seed = seed_of(&k.seed);
        let pk = public_key(&seed);
        assert_eq!(hex::encode(pk), k.pk);
        let eseed: [u8; 64] = hex::decode(&k.eseed).unwrap().try_into().unwrap();
        let r = wrap_dek_with(&pk, [0; 16], &[0; 16], &[5; 32], &eseed).unwrap();
        assert_eq!(hex::encode(r.kem_ct), k.ct);
        assert_eq!(*unwrap_dek(&seed, &[0; 16], &r).unwrap(), [5; 32]);
    }
}

#[test]
fn wrap_round_trip_and_per_object_binding() {
    let seed = generate_seed().unwrap();
    let pk = public_key(&seed);
    let id = key_id(&pk, b"sig-pk");
    let (nonce, dek) = ([3u8; 16], [9u8; 32]);
    let r = wrap_dek(&pk, id, &nonce, &dek).unwrap();
    assert_eq!(*unwrap_dek(&seed, &nonce, &r).unwrap(), dek);
    // another object's file_nonce must not open it (AAD binding)
    assert_eq!(
        unwrap_dek(&seed, &[4; 16], &r).map(|_| ()),
        Err(Error::Auth)
    );
    // another recipient key must not open it (implicit rejection shows up as an AEAD failure)
    let other = generate_seed().unwrap();
    assert_eq!(unwrap_dek(&other, &nonce, &r).map(|_| ()), Err(Error::Auth));
    // key_id is bound into the wrap key
    let mut moved = r.clone();
    moved.key_id[0] ^= 1;
    assert_eq!(
        unwrap_dek(&seed, &nonce, &moved).map(|_| ()),
        Err(Error::Auth)
    );
    // tampering anywhere in the ciphertext or the wrapped key fails
    for i in (0..CT_LEN).step_by(97) {
        let mut t = r.clone();
        t.kem_ct[i] ^= 1;
        assert!(unwrap_dek(&seed, &nonce, &t).is_err(), "ct byte {i}");
    }
    for i in 0..WRAPPED_LEN {
        let mut t = r.clone();
        t.wrapped[i] ^= 1;
        assert!(unwrap_dek(&seed, &nonce, &t).is_err(), "wrapped byte {i}");
    }
}

#[test]
fn two_wraps_of_the_same_dek_differ() {
    let seed = generate_seed().unwrap();
    let pk = public_key(&seed);
    let a = wrap_dek(&pk, [1; 16], &[2; 16], &[3; 32]).unwrap();
    let b = wrap_dek(&pk, [1; 16], &[2; 16], &[3; 32]).unwrap();
    assert_ne!(a.kem_ct, b.kem_ct);
    assert_ne!(a.wrapped, b.wrapped);
}

#[test]
fn key_id_covers_both_public_keys() {
    let pk = public_key(&generate_seed().unwrap());
    assert_ne!(key_id(&pk, b"a"), key_id(&pk, b"b"));
    let pk2 = public_key(&generate_seed().unwrap());
    assert_ne!(key_id(&pk, b"a"), key_id(&pk2, b"a"));
}

#[test]
fn malformed_public_key_is_rejected() {
    // 1216 zero bytes are not a valid ML-KEM-768 encapsulation key encoding.
    let r = wrap_dek(&[0xff; PK_LEN], [0; 16], &[0; 16], &[0; 32]);
    assert_eq!(r.map(|_| ()), Err(Error::Param));
}
