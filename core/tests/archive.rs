use paste_core::{Error, archive, link::Argon2Params};

const P: Argon2Params = Argon2Params::DEFAULT;

#[test]
fn round_trip_incl_empty_and_multi_chunk() {
    for n in [0usize, 1, 65536, 200_000] {
        let pt: Vec<u8> = (0..n).map(|i| (i * 7) as u8).collect();
        let a = archive::seal(b"correct passphrase", &pt).unwrap();
        assert_eq!(&a[..4], b"PSX1");
        assert_eq!(archive::open(b"correct passphrase", &a).unwrap(), pt);
    }
}

#[test]
fn wrong_passphrase_and_any_header_change_fail() {
    let a = archive::seal_with(b"pw-pw-pw", b"data", P, &[5; 16]).unwrap();
    assert_eq!(archive::open(b"pw-pw-px", &a), Err(Error::Auth));
    for i in [8usize, 11, 12, 20, 27] {
        // t, salt: header bytes are part of the key
        let mut b = a.clone();
        b[i] ^= 1;
        let r = archive::open(b"pw-pw-pw", &b);
        assert!(r.is_err(), "header byte {i} changed without error");
    }
    let mut b = a.clone();
    *b.last_mut().unwrap() ^= 1;
    assert_eq!(archive::open(b"pw-pw-pw", &b), Err(Error::Auth));
}

#[test]
fn truncation_and_garbage_are_refused() {
    let big = vec![9u8; 150_000];
    let a = archive::seal_with(b"pw", &big, P, &[1; 16]).unwrap();
    let cut = archive::HEADER_LEN + 65536 + 16; // exactly one full chunk
    assert_eq!(archive::open(b"pw", &a[..cut]), Err(Error::Truncated));
    assert!(archive::open(b"pw", &a[..10]).is_err());
    assert!(archive::open(b"pw", b"XXXX0123456789012345678901234567890123").is_err());
    assert!(archive::open(b"", &a).is_err());
}

#[test]
fn hostile_parameters_are_refused_before_hashing() {
    let mut a = archive::seal_with(b"pw", b"x", P, &[1; 16]).unwrap();
    a[4..8].copy_from_slice(&u32::MAX.to_be_bytes()); // 4 TiB memory request
    assert_eq!(archive::open(b"pw", &a), Err(Error::Param));
    let mut b = archive::seal_with(b"pw", b"x", P, &[1; 16]).unwrap();
    b[8..12].copy_from_slice(&1u32.to_be_bytes()); // too few passes
    assert_eq!(archive::open(b"pw", &b), Err(Error::Param));
    let weak = Argon2Params { m_kib: 1024, ..P };
    assert_eq!(
        archive::seal_with(b"pw", b"x", weak, &[0; 16]),
        Err(Error::Param)
    );
}

#[test]
fn salt_is_random_per_archive() {
    let a = archive::seal(b"pw", b"x").unwrap();
    let b = archive::seal(b"pw", b"x").unwrap();
    assert_ne!(a[12..28], b[12..28]);
}
