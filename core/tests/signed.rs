use paste_core::{Error, envelope::*, sig};

fn hdr() -> Header {
    Header {
        file_nonce: [4; 16],
        link: true,
        recipients: vec![],
        password: None,
        signed: false,
    }
}

fn signer() -> (sig::SigSeed, [u8; sig::PK_LEN]) {
    let s = sig::generate_seed().unwrap();
    let pk = sig::public_key(&s);
    (s, pk)
}

#[test]
fn signed_round_trip_and_flag() {
    let (s, pk) = signer();
    let env = seal_signed(&[1; 32], &hdr(), b"meta", b"payload", &s).unwrap();
    let (h, m, p) = open_signed(&[1; 32], &env, &pk).unwrap();
    assert!(h.signed);
    assert_eq!(
        (m.as_slice(), p.as_slice()),
        (&b"meta"[..], &b"payload"[..])
    );
    // trailer: sig || id 0x03 || length 3373
    assert_eq!(&env[env.len() - 3..], &[0x03, 0x0d, 0x2d]);
}

#[test]
fn plain_open_cannot_skip_the_signature_check() {
    let (s, pk) = signer();
    let env = seal_signed(&[1; 32], &hdr(), b"m", b"p", &s).unwrap();
    assert_eq!(open(&[1; 32], &env).map(|_| ()), Err(Error::Param));
    let plain = seal(&[1; 32], &hdr(), b"m", b"p").unwrap();
    assert_eq!(
        open_signed(&[1; 32], &plain, &pk).map(|_| ()),
        Err(Error::Param)
    );
    let mut asked = hdr();
    asked.signed = true;
    assert_eq!(
        seal(&[1; 32], &asked, b"m", b"p").map(|_| ()),
        Err(Error::Param)
    );
}

#[test]
fn wrong_sender_and_wrong_key_are_refused() {
    let (s, _) = signer();
    let (_, other_pk) = signer();
    let env = seal_signed(&[1; 32], &hdr(), b"m", b"p", &s).unwrap();
    assert_eq!(
        open_signed(&[1; 32], &env, &other_pk).map(|_| ()),
        Err(Error::Auth)
    );
    let (_, pk) = (0, sig::public_key(&s));
    assert_eq!(
        open_signed(&[2; 32], &env, &pk).map(|_| ()),
        Err(Error::Auth)
    );
}

#[test]
fn corruption_anywhere_is_rejected() {
    let (s, pk) = signer();
    let env = seal_signed(&[1; 32], &hdr(), b"meta", &[7; 3000], &s).unwrap();
    for i in (0..env.len())
        .step_by(13)
        .chain([0, 5, env.len() - 1, env.len() - 2, env.len() - 3])
    {
        let mut t = env.clone();
        t[i] ^= 1;
        assert!(open_signed(&[1; 32], &t, &pk).is_err(), "byte {i} accepted");
    }
}

#[test]
fn stripped_or_cut_trailer_fails() {
    let (s, pk) = signer();
    let env = seal_signed(&[1; 32], &hdr(), b"m", b"p", &s).unwrap();
    for cut in [1, 3, 100, 3373, 3376] {
        assert!(
            open_signed(&[1; 32], &env[..env.len() - cut], &pk).is_err(),
            "cut {cut}"
        );
    }
    assert!(open_signed(&[1; 32], &[], &pk).is_err());
    let mut longer = env.clone();
    longer.insert(env.len() - 3, 0); // data between signature and trailer
    assert!(open_signed(&[1; 32], &longer, &pk).is_err());
}

#[test]
fn signature_does_not_transfer_to_another_object() {
    let (s, pk) = signer();
    let a = seal_signed(&[1; 32], &hdr(), b"m", b"AAAA", &s).unwrap();
    let b = seal_signed(&[1; 32], &hdr(), b"m", b"BBBB", &s).unwrap();
    // payload from b under a's signature
    let split = a.len() - 3 - sig::SIG_LEN;
    let mut mix = b[..b.len() - 3 - sig::SIG_LEN].to_vec();
    mix.extend_from_slice(&a[split..]);
    assert!(open_signed(&[1; 32], &mix, &pk).is_err());
}
