use paste_core::{Error, sig::*};

fn pair() -> (SigSeed, [u8; PK_LEN]) {
    let s = generate_seed().unwrap();
    let pk = public_key(&s);
    (s, pk)
}

#[test]
fn sign_verify_and_sizes() {
    let (s, pk) = pair();
    let sig = sign(&s, b"object", b"hello").unwrap();
    assert_eq!(sig.len(), 3373);
    assert_eq!(pk.len(), 1984);
    assert_eq!(verify(&pk, b"object", b"hello", &sig), Ok(()));
    let empty = sign(&s, b"", b"").unwrap();
    assert_eq!(verify(&pk, b"", b"", &empty), Ok(()));
}

#[test]
fn message_context_and_key_are_bound() {
    let (s, pk) = pair();
    let sig = sign(&s, b"object", b"hello").unwrap();
    assert_eq!(verify(&pk, b"object", b"hellp", &sig), Err(Error::Auth));
    assert_eq!(verify(&pk, b"manifest", b"hello", &sig), Err(Error::Auth));
    assert_eq!(verify(&pk, b"objec", b"thello", &sig), Err(Error::Auth)); // context/message boundary
    let (_, other) = pair();
    assert_eq!(verify(&other, b"object", b"hello", &sig), Err(Error::Auth));
}

#[test]
fn both_halves_are_required() {
    let (s, pk) = pair();
    let sig = sign(&s, b"c", b"m").unwrap();
    let other = sign(&generate_seed().unwrap(), b"c", b"m").unwrap();
    // valid Ed25519 half + foreign ML-DSA half
    let mut a = sig;
    a[64..].copy_from_slice(&other[64..]);
    assert_eq!(verify(&pk, b"c", b"m", &a), Err(Error::Auth));
    // foreign Ed25519 half + valid ML-DSA half
    let mut b = sig;
    b[..64].copy_from_slice(&other[..64]);
    assert_eq!(verify(&pk, b"c", b"m", &b), Err(Error::Auth));
    // zeroed halves
    let mut c = sig;
    c[..64].fill(0);
    assert_eq!(verify(&pk, b"c", b"m", &c), Err(Error::Auth));
    let mut d = sig;
    d[64..].fill(0);
    assert_eq!(verify(&pk, b"c", b"m", &d), Err(Error::Auth));
}

#[test]
fn bit_flips_in_signature_and_key_are_rejected() {
    let (s, pk) = pair();
    let sig = sign(&s, b"c", b"m").unwrap();
    for i in (0..SIG_LEN).step_by(53).chain([0, 63, 64, SIG_LEN - 1]) {
        let mut t = sig;
        t[i] ^= 1;
        assert_eq!(
            verify(&pk, b"c", b"m", &t),
            Err(Error::Auth),
            "sig byte {i}"
        );
    }
    for i in (0..PK_LEN).step_by(61).chain([0, 31, 32, PK_LEN - 1]) {
        let mut t = pk;
        t[i] ^= 1;
        assert_eq!(
            verify(&t, b"c", b"m", &sig),
            Err(Error::Auth),
            "pk byte {i}"
        );
    }
}

#[test]
fn context_is_limited_to_255_bytes() {
    let (s, pk) = pair();
    assert_eq!(sign(&s, &[0; 256], b"m").map(|_| ()), Err(Error::Param));
    let sig = sign(&s, &[1; 255], b"m").unwrap();
    assert_eq!(verify(&pk, &[1; 255], b"m", &sig), Ok(()));
    assert_eq!(verify(&pk, &[1; 256], b"m", &sig), Err(Error::Param));
}

#[test]
fn public_key_is_deterministic_per_seed() {
    let (s, pk) = pair();
    assert_eq!(public_key(&s), pk);
    assert_ne!(pk, pair().1);
}
