use paste_core::{
    Error,
    envelope::*,
    kem::{self, Recipient},
    link::{Argon2Params, link_dek},
};

const NONCE: [u8; 16] = [3; 16];

fn device() -> (kem::Seed, [u8; 16], [u8; kem::PK_LEN]) {
    let seed = kem::generate_seed().unwrap();
    let pk = kem::public_key(&seed);
    (seed, kem::key_id(&pk, b"sig"), pk)
}

fn for_devices(dek: &[u8; 32], devs: &[&([u8; 16], [u8; kem::PK_LEN])]) -> Header {
    Header {
        file_nonce: NONCE,
        link: false,
        recipients: devs
            .iter()
            .map(|(id, pk)| kem::wrap_dek(pk, *id, &NONCE, dek).unwrap())
            .collect(),
        password: None,
        signed: false,
    }
}

fn link_header() -> Header {
    Header {
        file_nonce: NONCE,
        link: true,
        recipients: vec![],
        password: None,
        signed: false,
    }
}

#[test]
fn two_devices_each_open_the_same_object() {
    let (s1, id1, pk1) = device();
    let (s2, id2, pk2) = device();
    let dek = [9u8; 32];
    let h = for_devices(&dek, &[&(id1, pk1), &(id2, pk2)]);
    let payload: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
    let env = seal(&dek, &h, b"{\"name\":\"a.txt\"}", &payload).unwrap();
    for (s, id) in [(&s1, id1), (&s2, id2)] {
        let (h2, meta, p) = open_for_device(s, &id, &env).unwrap();
        assert_eq!(h2, h);
        assert_eq!(meta, b"{\"name\":\"a.txt\"}");
        assert_eq!(p, payload);
    }
}

#[test]
fn stranger_and_unlisted_device_are_refused() {
    let (_, id1, pk1) = device();
    let (stranger, id3, _) = device();
    let env = seal(&[1; 32], &for_devices(&[1; 32], &[&(id1, pk1)]), b"m", b"p").unwrap();
    assert_eq!(
        open_for_device(&stranger, &id3, &env).map(|_| ()),
        Err(Error::Auth)
    ); // not a recipient
    assert_eq!(
        open_for_device(&stranger, &id1, &env).map(|_| ()),
        Err(Error::Auth)
    ); // claims another id
}

#[test]
fn link_mode_with_and_without_password() {
    let env = seal(&[5; 32], &link_header(), b"meta", b"payload").unwrap();
    let (h, m, p) = open(&[5; 32], &env).unwrap();
    assert!(h.link && h.recipients.is_empty());
    assert_eq!(
        (m.as_slice(), p.as_slice()),
        (&b"meta"[..], &b"payload"[..])
    );
    assert_eq!(open(&[6; 32], &env).map(|_| ()), Err(Error::Auth));

    let (params, salt) = (Argon2Params::DEFAULT, [8u8; 16]);
    let eff = link_dek(&[5; 32], b"pass phrase here", &salt, params).unwrap();
    let mut h = link_header();
    h.password = Some((params, salt));
    let env = seal(&eff, &h, b"", b"secret").unwrap();
    let (h2, _, p) = open(&eff, &env).unwrap();
    assert_eq!(h2.password, Some((params, salt)));
    assert_eq!(p, b"secret");
    // the fragment key alone (without the password) must not open it
    assert_eq!(open(&[5; 32], &env).map(|_| ()), Err(Error::Auth));
    let wrong = link_dek(&[5; 32], b"pass phrase herf", &salt, params).unwrap();
    assert_eq!(open(&wrong, &env).map(|_| ()), Err(Error::Auth));
}

#[test]
fn any_bit_flip_in_header_or_mac_is_rejected() {
    let (_, id, pk) = device();
    let dek = [1u8; 32];
    let env = seal(&dek, &for_devices(&dek, &[&(id, pk)]), b"m", b"p").unwrap();
    let (_, hlen) = Header::parse(&env).unwrap();
    for i in 0..hlen + 32 {
        let mut t = env.clone();
        t[i] ^= 0x01;
        assert!(open(&dek, &t).is_err(), "flip at byte {i} accepted");
    }
}

#[test]
fn flags_cannot_be_downgraded() {
    // clearing the link flag on a link object, or setting the password flag, breaks parsing or the MAC
    let env = seal(&[1; 32], &link_header(), b"m", b"p").unwrap();
    for flags in [0u8, 2, 3] {
        let mut t = env.clone();
        t[5] = flags;
        assert!(open(&[1; 32], &t).is_err(), "flags {flags}");
    }
}

#[test]
fn truncation_and_trailing_data_fail() {
    let env = seal(&[1; 32], &link_header(), b"meta", &vec![7u8; 70_000]).unwrap();
    for cut in [0, 3, 8, 30, 50, env.len() / 2, env.len() - 1] {
        assert!(open(&[1; 32], &env[..cut]).is_err(), "cut {cut}");
    }
    let mut longer = env.clone();
    longer.extend_from_slice(&[0; 5]);
    assert!(open(&[1; 32], &longer).is_err());
    // dropping the last payload chunk exactly is detected (final flag)
    assert!(open(&[1; 32], &env[..env.len() - (70_000 - 65_536 + 16)]).is_err());
}

#[test]
fn tampered_body_is_rejected() {
    let env = seal(&[1; 32], &link_header(), b"meta", b"payload").unwrap();
    let (_, hlen) = Header::parse(&env).unwrap();
    for i in hlen + 32..env.len() {
        let mut t = env.clone();
        t[i] ^= 0x80;
        assert!(open(&[1; 32], &t).is_err(), "body byte {i}");
    }
}

#[test]
fn header_parser_rejects_unknown_and_inconsistent_values() {
    let good = seal(&[1; 32], &link_header(), b"m", b"p").unwrap();
    let with = |idx: usize, v: u8| {
        let mut t = good.clone();
        t[idx] = v;
        Header::parse(&t).map(|_| ())
    };
    assert_eq!(with(0, b'X'), Err(Error::Truncated)); // bad magic
    assert_eq!(with(4, 1), Err(Error::Param)); // fmt
    assert_eq!(with(5, 0x80), Err(Error::Param)); // unknown flag
    assert_eq!(with(6, 2), Err(Error::Param)); // unknown AEAD id
    assert_eq!(with(7, 17), Err(Error::Param)); // chunk size
    assert_eq!(with(25, 1), Err(Error::Param)); // link mode with a recipient count of 1... but no data: refused
}

#[test]
fn seal_rejects_invalid_headers_and_limits() {
    let r = Recipient {
        key_id: [0; 16],
        kem_ct: [0; kem::CT_LEN],
        wrapped: [0; kem::WRAPPED_LEN],
    };
    let mut h = link_header();
    h.recipients = vec![r.clone()]; // link with recipients
    assert_eq!(seal(&[1; 32], &h, b"", b"").map(|_| ()), Err(Error::Param));
    let h = Header {
        link: false,
        recipients: vec![],
        ..link_header()
    }; // device object with no recipients
    assert_eq!(seal(&[1; 32], &h, b"", b"").map(|_| ()), Err(Error::Param));
    let mut h = Header {
        link: false,
        recipients: vec![r.clone()],
        ..link_header()
    };
    h.password = Some((Argon2Params::DEFAULT, [0; 16])); // password on a device object
    assert_eq!(seal(&[1; 32], &h, b"", b"").map(|_| ()), Err(Error::Param));
    let many = Header {
        link: false,
        recipients: vec![r; MAX_RECIPIENTS + 1],
        ..link_header()
    };
    assert_eq!(
        seal(&[1; 32], &many, b"", b"").map(|_| ()),
        Err(Error::Param)
    );
    assert_eq!(
        seal(&[1; 32], &link_header(), &vec![0; MAX_META + 1], b"").map(|_| ()),
        Err(Error::Param)
    );
    assert!(seal(&[1; 32], &link_header(), &vec![0; MAX_META], b"").is_ok());
}

#[test]
fn empty_metadata_and_payload_round_trip() {
    let env = seal(&[1; 32], &link_header(), b"", b"").unwrap();
    let (_, m, p) = open(&[1; 32], &env).unwrap();
    assert!(m.is_empty() && p.is_empty());
}

#[test]
fn seal_link_open_link_round_trips() {
    let (env, key) = seal_link(b"{\"n\":1}", b"hello", None).unwrap();
    assert_eq!(
        open_link(&key, None, &env).unwrap(),
        (b"{\"n\":1}".to_vec(), b"hello".to_vec())
    );
    assert_eq!(open_link(&[0; 32], None, &env), Err(Error::Auth));
    assert_eq!(open_link(&key, Some(b"x"), &env), Err(Error::Param)); // password given but none expected
    let (env2, key2) = seal_link(b"", b"x", None).unwrap();
    assert_ne!(env, env2);
    assert_ne!(*key, *key2); // fresh DEK per object
}

#[test]
fn seal_link_with_password() {
    let (env, key) = seal_link(b"m", b"secret", Some(b"correct horse battery")).unwrap();
    let (_, payload) = open_link(&key, Some(b"correct horse battery"), &env).unwrap();
    assert_eq!(payload, b"secret");
    assert_eq!(open_link(&key, Some(b"wrong"), &env), Err(Error::Auth));
    assert_eq!(open_link(&key, None, &env), Err(Error::Param));
}

#[test]
fn open_link_refuses_device_objects() {
    let (_, id, pk) = device();
    let env = seal(&[1; 32], &for_devices(&[1; 32], &[&(id, pk)]), b"m", b"p").unwrap();
    assert_eq!(open_link(&[1; 32], None, &env), Err(Error::Param));
}

#[test]
fn hostile_argon2_parameters_in_a_header_are_refused_before_hashing() {
    use paste_core::link::{MAX_M_KIB, MAX_T};
    let salt = [0u8; 16];
    for p in [
        Argon2Params {
            m_kib: MAX_M_KIB + 1,
            ..Argon2Params::DEFAULT
        },
        Argon2Params {
            m_kib: u32::MAX,
            ..Argon2Params::DEFAULT
        },
        Argon2Params {
            t: MAX_T + 1,
            ..Argon2Params::DEFAULT
        },
    ] {
        assert_eq!(
            link_dek(&[1; 32], b"x", &salt, p).map(|_| ()),
            Err(Error::Param)
        );
    }
}
