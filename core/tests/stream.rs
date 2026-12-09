use paste_core::{Error, stream::*};

const K: [u8; 32] = [7; 32];

fn data(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i * 31 + 7) as u8).collect()
}

#[test]
fn round_trip_around_chunk_boundaries() {
    for n in [
        0,
        1,
        15,
        16,
        CHUNK - 1,
        CHUNK,
        CHUNK + 1,
        2 * CHUNK,
        2 * CHUNK + 5,
    ] {
        let ct = seal(&K, &data(n)).unwrap();
        assert_eq!(open(&K, &ct).unwrap(), data(n), "n={n}");
        let chunks = n.div_ceil(CHUNK).max(1);
        assert_eq!(ct.len(), n + chunks * TAG, "n={n}");
    }
}

#[test]
fn wrong_key_and_bitflip_fail() {
    let ct = seal(&K, b"hello").unwrap();
    assert_eq!(open(&[8; 32], &ct), Err(Error::Auth));
    for i in 0..ct.len() {
        let mut t = ct.clone();
        t[i] ^= 1;
        assert!(open(&K, &t).is_err(), "flip at {i}");
    }
}

#[test]
fn truncation_at_chunk_boundary_is_detected() {
    let ct = seal(&K, &data(3 * CHUNK + 10)).unwrap();
    let cut = &ct[..2 * (CHUNK + TAG)]; // drops the last two chunks
    assert_eq!(open(&K, cut), Err(Error::Truncated));
    let cut = &ct[..3 * (CHUNK + TAG)]; // drops only the short final chunk
    assert_eq!(open(&K, cut), Err(Error::Truncated));
    assert_eq!(open(&K, &ct[..ct.len() - 1]), Err(Error::Auth));
    assert_eq!(open(&K, &[]), Err(Error::Truncated));
}

#[test]
fn reordered_dropped_and_appended_chunks_fail() {
    let ct = seal(&K, &data(3 * CHUNK)).unwrap();
    let f = CHUNK + TAG;
    let mut swapped = ct.clone();
    swapped[..f].copy_from_slice(&ct[f..2 * f]);
    swapped[f..2 * f].copy_from_slice(&ct[..f]);
    assert!(open(&K, &swapped).is_err());
    let dropped = [&ct[..f], &ct[2 * f..]].concat();
    assert!(open(&K, &dropped).is_err());
    let extended = [&ct[..], &ct[..f]].concat();
    assert!(open(&K, &extended).is_err());
}

#[test]
fn empty_stream_is_one_final_chunk() {
    let ct = seal(&K, &[]).unwrap();
    assert_eq!(ct.len(), TAG);
    assert_eq!(open(&K, &ct).unwrap(), Vec::<u8>::new());
    // a "normal" empty chunk is not a valid stream
    let normal = seal_chunk(&K, 0, false, &[]).unwrap();
    assert!(open(&K, &normal).is_err());
}

#[test]
fn chunk_api_limits() {
    assert_eq!(
        seal_chunk(&K, 0, true, &vec![0; CHUNK + 1]),
        Err(Error::Param)
    );
    assert_eq!(seal_chunk(&K, 1u128 << 88, true, b""), Err(Error::Param));
    assert!(seal_chunk(&K, (1u128 << 88) - 1, true, b"x").is_ok());
}
