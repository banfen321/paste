use paste_core::{Error, kdf::hkdf_sha256, link::*};

#[test]
fn payload_key_depends_on_dek_and_file_nonce() {
    let a = payload_key(&[1; 32], &[2; 16]).unwrap();
    assert_eq!(*a, *payload_key(&[1; 32], &[2; 16]).unwrap());
    assert_ne!(*a, *payload_key(&[3; 32], &[2; 16]).unwrap());
    assert_ne!(*a, *payload_key(&[1; 32], &[4; 16]).unwrap());
}

#[test]
fn link_dek_binds_password_salt_and_dek() {
    // Cheapest accepted parameters keep the test fast.
    let p = Argon2Params::DEFAULT;
    let base = link_dek(&[1; 32], b"correct horse", &[9; 16], p).unwrap();
    assert_ne!(*base, [1; 32]);
    assert_eq!(
        *base,
        *link_dek(&[1; 32], b"correct horse", &[9; 16], p).unwrap()
    );
    assert_ne!(
        *base,
        *link_dek(&[1; 32], b"correct horsf", &[9; 16], p).unwrap()
    );
    assert_ne!(
        *base,
        *link_dek(&[1; 32], b"correct horse", &[8; 16], p).unwrap()
    );
    assert_ne!(
        *base,
        *link_dek(&[2; 32], b"correct horse", &[9; 16], p).unwrap()
    );
}

#[test]
fn weak_argon2_parameters_are_refused() {
    for p in [
        Argon2Params {
            m_kib: 1024,
            ..Argon2Params::DEFAULT
        },
        Argon2Params {
            t: 2,
            ..Argon2Params::DEFAULT
        },
        Argon2Params {
            p: 2,
            ..Argon2Params::DEFAULT
        },
    ] {
        assert_eq!(
            link_dek(&[1; 32], b"x", &[0; 16], p).map(|_| ()),
            Err(Error::Param)
        );
    }
}

#[test]
fn hkdf_rejects_oversized_output() {
    assert!(hkdf_sha256::<8161>(b"k", b"s", b"i").is_err());
    assert!(hkdf_sha256::<8160>(b"k", b"s", b"i").is_ok());
}
