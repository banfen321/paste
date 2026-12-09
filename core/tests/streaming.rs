//! Streaming seal/open: the same bytes as the whole-buffer API, any split of the input, and every failure mode.
use paste_core::{
    Error,
    envelope::{self, Header, Opener},
    stream::CHUNK,
};

const SIZES: &[usize] = &[0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 7];

fn header() -> Header {
    Header {
        file_nonce: [4; 16],
        link: true,
        recipients: vec![],
        password: None,
        signed: false,
    }
}

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 % 251) as u8).collect()
}

// Feeds `input` to `f` in pieces whose sizes cycle through `steps`.
fn pieces<'a>(input: &'a [u8], steps: &[usize]) -> Vec<&'a [u8]> {
    let (mut out, mut off, mut i) = (vec![], 0, 0);
    while off < input.len() {
        let n = steps[i % steps.len()].max(1).min(input.len() - off);
        out.push(&input[off..off + n]);
        off += n;
        i += 1;
    }
    out
}

fn stream_seal(
    dek: &[u8; 32],
    h: &Header,
    meta: &[u8],
    payload: &[u8],
    steps: &[usize],
) -> Vec<u8> {
    let (mut out, mut s) = envelope::seal_start(dek, h, meta).unwrap();
    for p in pieces(payload, steps) {
        out.extend(s.push(p).unwrap());
    }
    out.extend(s.finish().unwrap());
    out
}

fn stream_open(
    key: &[u8; 32],
    pw: Option<&[u8]>,
    env: &[u8],
    steps: &[usize],
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut o = Opener::new_link(key, pw);
    let mut plain = Vec::new();
    for p in pieces(env, steps) {
        plain.extend(o.feed(p)?);
    }
    let meta = o.meta().map(<[u8]>::to_vec);
    plain.extend(o.finish()?);
    Ok((meta.ok_or(Error::Truncated)?, plain))
}

#[test]
fn streaming_seal_is_byte_identical_to_seal() {
    let dek = [9u8; 32];
    for &n in SIZES {
        let p = data(n);
        let whole = envelope::seal(&dek, &header(), b"meta", &p).unwrap();
        for steps in [
            &[1usize][..],
            &[7, 1000],
            &[CHUNK],
            &[CHUNK + 1, 3],
            &[usize::MAX],
        ] {
            if n > 3 * CHUNK && steps == [1] {
                continue; // byte-at-a-time on the largest size only slows the suite down
            }
            assert_eq!(
                stream_seal(&dek, &header(), b"meta", &p, steps),
                whole,
                "size {n}, steps {steps:?}"
            );
        }
    }
}

#[test]
fn opener_reads_what_seal_link_wrote_in_any_split() {
    for &n in SIZES {
        let p = data(n);
        let (env, key) = envelope::seal_link(b"{\"name\":\"a\"}", &p, None).unwrap();
        for steps in [&[1usize][..], &[3, 70_000], &[CHUNK + 16], &[usize::MAX]] {
            if n > 2 * CHUNK && steps == [1] {
                continue;
            }
            let (meta, plain) = stream_open(&key, None, &env, steps).unwrap();
            assert_eq!(meta, b"{\"name\":\"a\"}");
            assert_eq!(plain, p, "size {n}, steps {steps:?}");
        }
    }
}

#[test]
fn seal_link_start_round_trips_through_open_link() {
    let p = data(2 * CHUNK + 5);
    let (mut env, mut s, key) = envelope::seal_link_start(b"m", None).unwrap();
    for part in pieces(&p, &[50_000]) {
        env.extend(s.push(part).unwrap());
    }
    env.extend(s.finish().unwrap());
    let (meta, plain) = envelope::open_link(&key, None, &env).unwrap();
    assert_eq!((meta.as_slice(), plain), (&b"m"[..], p));
}

#[test]
fn truncation_trailing_bytes_and_tampering_fail() {
    let p = data(2 * CHUNK + 100);
    let (env, key) = envelope::seal_link(b"m", &p, None).unwrap();
    // cut at a chunk boundary: no final chunk
    let prefix_len = env.len() - (2 * (CHUNK + 16) + 100 + 16);
    for cut in [10, prefix_len, prefix_len + CHUNK + 16, env.len() - 1] {
        assert!(
            stream_open(&key, None, &env[..cut], &[4096]).is_err(),
            "cut at {cut}"
        );
    }
    let mut longer = env.clone();
    longer.extend([0u8; 5]);
    assert!(stream_open(&key, None, &longer, &[4096]).is_err());
    for pos in [5, prefix_len - 3, prefix_len + 10, env.len() - 1] {
        let mut bad = env.clone();
        bad[pos] ^= 1;
        assert!(
            stream_open(&key, None, &bad, &[4096]).is_err(),
            "flip at {pos}"
        );
    }
    assert_eq!(
        stream_open(&[0u8; 32], None, &env, &[4096]).unwrap_err(),
        Error::Auth
    );
}

#[test]
fn nothing_is_released_before_the_header_mac_checks() {
    let (env, _) = envelope::seal_link(b"m", &data(3 * CHUNK), None).unwrap();
    let mut o = Opener::new_link(&[1u8; 32], None);
    assert_eq!(o.feed(&env).unwrap_err(), Error::Auth);
    assert!(o.meta().is_none());
}

#[test]
fn passwords() {
    let p = data(CHUNK + 3);
    let (env, key) = envelope::seal_link(b"m", &p, Some(b"correct horse battery")).unwrap();
    assert_eq!(envelope::link_needs_password(&env), Some(true));
    assert_eq!(envelope::link_needs_password(&env[..10]), None);
    assert_eq!(
        stream_open(&key, None, &env, &[usize::MAX]).unwrap_err(),
        Error::Param
    );
    assert_eq!(
        stream_open(&key, Some(b"wrong"), &env, &[usize::MAX]).unwrap_err(),
        Error::Auth
    );
    assert_eq!(
        stream_open(&key, Some(b"correct horse battery"), &env, &[9000])
            .unwrap()
            .1,
        p
    );

    let (plain_env, key2) = envelope::seal_link(b"m", &p, None).unwrap();
    assert_eq!(envelope::link_needs_password(&plain_env), Some(false));
    assert_eq!(
        stream_open(&key2, Some(b"unexpected"), &plain_env, &[usize::MAX]).unwrap_err(),
        Error::Param
    );
}

#[test]
fn garbage_and_oversized_prefixes_are_refused() {
    let mut o = Opener::new_link(&[1u8; 32], None);
    assert!(o.feed(b"NOTANENVELOPE").is_err());
    // a valid magic that never completes its header must not buffer without bound
    let mut o = Opener::new_link(&[1u8; 32], None);
    let mut junk = b"PST2".to_vec();
    junk.extend([0xffu8; 4]);
    let r = o.feed(&junk).and_then(|_| o.feed(&vec![0u8; 2 << 20]));
    assert!(r.is_err());
    // a fresh opener that got nothing cannot finish
    assert_eq!(
        Opener::new_link(&[1u8; 32], None).finish().unwrap_err(),
        Error::Truncated
    );
}

#[test]
fn signed_headers_are_refused_by_seal_start() {
    let mut h = header();
    h.signed = true;
    assert!(envelope::seal_start(&[1; 32], &h, b"m").is_err());
}
