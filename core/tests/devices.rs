use paste_core::{
    Error,
    device::{Device, SECRET_LEN},
    envelope::{open_signed_for_device, seal_to_devices},
    manifest::*,
};

fn dev() -> Device {
    Device::generate().unwrap()
}

fn signed(m: &mut Manifest, d: &Device) -> (Vec<u8>, Vec<u8>) {
    let (b, s) = m.sign(d).unwrap();
    (b, s.to_vec())
}

#[test]
fn device_secret_round_trip() {
    let d = dev();
    let r = Device::from_secret(&d.secret()[..]).unwrap();
    assert_eq!(
        (r.kem_pk(), r.sig_pk(), r.key_id()),
        (d.kem_pk(), d.sig_pk(), d.key_id())
    );
    assert!(Device::from_secret(&[0u8; SECRET_LEN - 1]).is_err());
    assert_ne!(dev().key_id(), d.key_id());
}

#[test]
fn chain_genesis_add_revoke() {
    let (a, b) = (dev(), dev());
    let mut g = Manifest::genesis("alice", &a, "laptop", 100);
    let (gb, gs) = signed(&mut g, &a);
    let (m1, l) = check("alice", None, &gb, &gs).unwrap();
    assert_eq!(l, Link::Genesis);
    assert_eq!(m1, g);
    assert_eq!(Manifest::parse(&gb).unwrap().to_bytes().unwrap(), gb);

    let mut m2 = m1
        .with_added(Entry::from_keys(&b.kem_pk(), &b.sig_pk(), "phone", 200).unwrap())
        .unwrap();
    let (b2, s2) = signed(&mut m2, &a);
    let (v2, l) = check("alice", Some(&m1), &b2, &s2).unwrap();
    assert_eq!((l, v2.counter, v2.entries.len()), (Link::Next, 2, 2));

    // the new device can sign the next version, revoking the root's sibling is fine
    let mut m3 = v2.with_revoked(&a.key_id(), 300).unwrap();
    let (b3, s3) = signed(&mut m3, &b);
    let (v3, _) = check("alice", Some(&v2), &b3, &s3).unwrap();
    assert!(!v3.entry(&a.key_id()).unwrap().active());
    // a revoked device can no longer sign
    let mut m4 = v3.with_added(Entry::for_device(&dev(), "x", 400)).unwrap();
    let (b4, s4) = signed(&mut m4, &a);
    assert_eq!(
        check("alice", Some(&v3), &b4, &s4).map(|_| ()),
        Err(Error::Auth)
    );
    // revoking twice is refused by the builder
    assert!(v3.with_revoked(&a.key_id(), 500).is_err());
}

#[test]
fn chain_refusals() {
    let (a, b, x) = (dev(), dev(), dev());
    let mut g = Manifest::genesis("alice", &a, "laptop", 100);
    let (gb, gs) = signed(&mut g, &a);
    let (m1, _) = check("alice", None, &gb, &gs).unwrap();
    let add = |m: &Manifest| m.with_added(Entry::for_device(&b, "phone", 200)).unwrap();

    // wrong account name, broken signature, signature of another key
    assert!(check("bob", None, &gb, &gs).is_err());
    let mut bad = gs.clone();
    bad[10] ^= 1;
    assert_eq!(
        check("alice", None, &gb, &bad).map(|_| ()),
        Err(Error::Auth)
    );
    assert_eq!(
        check("alice", None, &gb, &gs[1..]).map(|_| ()),
        Err(Error::Auth)
    );
    // first version must be counter 1 with the root alone
    let mut c2 = g.clone();
    c2.counter = 2;
    let (cb, cs) = signed(&mut c2, &a);
    assert!(check("alice", None, &cb, &cs).is_err());
    let mut two = add(&m1);
    two.counter = 1;
    let (tb, ts) = signed(&mut two, &a);
    assert!(check("alice", None, &tb, &ts).is_err());

    // an outsider cannot sign the next version (claiming to be a device it is not in the body)
    let mut m2 = add(&m1);
    let (b2, _) = signed(&mut m2, &a);
    let forged = paste_core::sig::sign(x.sig_seed(), b"manifest", &b2).unwrap();
    assert_eq!(
        check("alice", Some(&m1), &b2, &forged).map(|_| ()),
        Err(Error::Auth)
    );
    // a device added by this very version cannot authorise itself
    let mut self_add = add(&m1);
    let (sb, ss) = signed(&mut self_add, &b);
    assert_eq!(
        check("alice", Some(&m1), &sb, &ss).map(|_| ()),
        Err(Error::Auth)
    );
    // counter must advance by exactly one
    let mut skip = add(&m1);
    skip.counter = 3;
    let (kb, ks) = signed(&mut skip, &a);
    assert!(check("alice", Some(&m1), &kb, &ks).is_err());
    // entries cannot disappear or change, revocations cannot be undone
    let (v2, _) = {
        let mut m = add(&m1);
        let (b, s) = signed(&mut m, &a);
        check("alice", Some(&m1), &b, &s).unwrap()
    };
    let mut gone = v2.clone();
    gone.counter = 3;
    gone.entries.remove(1);
    let (gb2, gs2) = signed(&mut gone, &a);
    assert!(check("alice", Some(&v2), &gb2, &gs2).is_err());
    let mut relabel = v2.with_added(Entry::for_device(&x, "x", 1)).unwrap();
    relabel.entries[1].label = "evil".into();
    let (rb, rs) = signed(&mut relabel, &a);
    assert!(check("alice", Some(&v2), &rb, &rs).is_err());
    let revoked = {
        let mut m = v2.with_revoked(&b.key_id(), 300).unwrap();
        let (b, s) = signed(&mut m, &a);
        check("alice", Some(&v2), &b, &s).unwrap().0
    };
    let mut undo = revoked.with_added(Entry::for_device(&x, "x", 1)).unwrap();
    undo.entries[1].revoked = 0;
    let (ub, us) = signed(&mut undo, &a);
    assert!(check("alice", Some(&revoked), &ub, &us).is_err());
    // key_id must match the keys, and be unique
    let mut kid = add(&m1);
    kid.entries[1].key_id[0] ^= 1;
    let (kb2, ks2) = signed(&mut kid, &a);
    assert!(check("alice", Some(&m1), &kb2, &ks2).is_err());
    let mut dup = m1.clone();
    dup.counter = 2;
    dup.entries.push(dup.entries[0].clone());
    let (db, ds) = signed(&mut dup, &a);
    assert!(check("alice", Some(&m1), &db, &ds).is_err());
    assert!(m1.with_added(m1.entries[0].clone()).is_err());
}

#[test]
fn reset_changes_root_and_safety_number() {
    let (a, n, bob) = (dev(), dev(), dev());
    let mut g = Manifest::genesis("alice", &a, "laptop", 100);
    let (gb, gs) = signed(&mut g, &a);
    let (m1, _) = check("alice", None, &gb, &gs).unwrap();
    let mut r = Manifest::reset(m1.counter, "alice", &n, "new", 200).unwrap();
    let (rb, rs) = signed(&mut r, &n);
    let (m2, l) = check("alice", Some(&m1), &rb, &rs).unwrap();
    assert_eq!((l, m2.counter), (Link::Reset, 2));
    // a reset must be the new root alone, signed by itself
    let mut r2 = Manifest::reset(m1.counter, "alice", &n, "new", 200).unwrap();
    r2.entries.push(Entry::for_device(&dev(), "x", 1));
    let (r2b, r2s) = signed(&mut r2, &n);
    assert!(check("alice", Some(&m1), &r2b, &r2s).is_err());

    let bm = Manifest::genesis("bob", &bob, "pc", 1);
    let (s1, h1) = safety_number(m1.root(), bm.root());
    let (s1r, h1r) = safety_number(bm.root(), m1.root());
    assert_eq!((&s1, h1), (&s1r, h1r), "symmetric");
    assert_eq!(s1.len(), 30 + 5);
    assert!(
        s1.split(' ')
            .all(|g| g.len() == 5 && g.bytes().all(|c| c.is_ascii_digit()))
    );
    assert_ne!(safety_number(m2.root(), bm.root()).0, s1);
}

#[test]
fn device_code_format() {
    assert_eq!(device_code(&[0; 16]), "00000 00000 00000 00000");
    let mut k = [0u8; 16];
    k[..8].copy_from_slice(&u64::MAX.to_be_bytes());
    assert_eq!(device_code(&k), "18446 74407 37095 51615");
}

#[test]
fn parse_rejects_malformed() {
    let a = dev();
    let mut g = Manifest::genesis("alice", &a, "laptop", 100);
    let (b, _) = g.sign(&a).unwrap();
    for cut in [0, 3, 4, 12, 20, b.len() - 1] {
        assert!(Manifest::parse(&b[..cut]).is_err(), "cut {cut}");
    }
    let mut trailing = b.clone();
    trailing.push(0);
    assert!(Manifest::parse(&trailing).is_err());
    let mut magic = b.clone();
    magic[0] = b'X';
    assert!(Manifest::parse(&magic).is_err());
    let mut zero = b.clone();
    zero[12] = 0; // name length 0
    assert!(Manifest::parse(&zero).is_err());
    let mut long = g.clone();
    long.entries[0].label = "x".repeat(MAX_LABEL + 1);
    assert!(long.to_bytes().is_err());
    long.entries[0].label = "\u{e9}".repeat(MAX_LABEL / 2);
    assert!(long.to_bytes().is_ok());
    let mut bad_utf8 = b.clone();
    bad_utf8[13] = 0xff;
    assert!(Manifest::parse(&bad_utf8).is_err());
}

#[test]
fn objects_between_devices() {
    let (alice, bob1, bob2, eve) = (dev(), dev(), dev(), dev());
    let to = [
        (bob1.kem_pk(), bob1.key_id()),
        (bob2.kem_pk(), bob2.key_id()),
    ];
    let env = seal_to_devices(&to, b"{\"v\":1}", b"hello", alice.sig_seed()).unwrap();
    for d in [&bob1, &bob2] {
        let (h, m, p) =
            open_signed_for_device(d.kem_seed(), &d.key_id(), &env, &alice.sig_pk()).unwrap();
        assert!(h.signed && !h.link);
        assert_eq!(
            (m.as_slice(), p.as_slice()),
            (&b"{\"v\":1}"[..], &b"hello"[..])
        );
    }
    // not a recipient; wrong claimed sender; tampered payload
    assert_eq!(
        open_signed_for_device(eve.kem_seed(), &eve.key_id(), &env, &alice.sig_pk()).map(|_| ()),
        Err(Error::Auth)
    );
    assert_eq!(
        open_signed_for_device(bob1.kem_seed(), &bob1.key_id(), &env, &eve.sig_pk()).map(|_| ()),
        Err(Error::Auth)
    );
    let mut t = env.clone();
    let i = t.len() - 3400;
    t[i] ^= 1;
    assert!(open_signed_for_device(bob1.kem_seed(), &bob1.key_id(), &t, &alice.sig_pk()).is_err());
    // a key_id that names bob1 but bob2's seed cannot unwrap
    assert!(
        open_signed_for_device(bob2.kem_seed(), &bob1.key_id(), &env, &alice.sig_pk()).is_err()
    );
    assert!(seal_to_devices(&[], b"", b"", alice.sig_seed()).is_err());
}
