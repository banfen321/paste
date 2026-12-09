//! Deterministic robustness: untrusted input must produce an error, never a panic or an oversized allocation.
use paste_core::{envelope::*, stream};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn valid() -> Vec<u8> {
    let h = Header {
        file_nonce: [1; 16],
        link: true,
        recipients: vec![],
        password: None,
        signed: false,
    };
    seal(&[2; 32], &h, b"meta", &[9; 1000]).unwrap()
}

#[test]
fn random_bytes_never_panic() {
    let mut r = Rng(0x9e3779b97f4a7c15);
    for _ in 0..3000 {
        let n = (r.next() % 400) as usize;
        let b: Vec<u8> = (0..n).map(|_| r.next() as u8).collect();
        let _ = Header::parse(&b);
        let _ = open(&[2; 32], &b);
        let _ = stream::open(&[2; 32], &b);
    }
}

#[test]
fn mutated_valid_envelopes_never_panic_and_never_open() {
    let base = valid();
    let mut r = Rng(42);
    for _ in 0..4000 {
        let mut b = base.clone();
        for _ in 0..1 + r.next() % 4 {
            let i = (r.next() as usize) % b.len();
            b[i] = r.next() as u8;
        }
        if b != base {
            assert!(open(&[2; 32], &b).is_err());
        }
    }
}

#[test]
fn hostile_length_fields_are_bounded() {
    let mut b = valid();
    let (_, n) = Header::parse(&b).unwrap();
    // meta_len = u32::MAX must be refused before any allocation
    b[n + 32..n + 36].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(open(&[2; 32], &b).is_err());
    // recipient count 65535 on a short buffer
    let mut c = valid();
    c[24..26].copy_from_slice(&u16::MAX.to_be_bytes());
    assert!(Header::parse(&c).is_err());
}
