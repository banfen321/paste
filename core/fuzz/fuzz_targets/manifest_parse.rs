#![no_main]
// Manifest parsing and checking: any bytes -> Ok or Err, never a panic; a parsed body re-serialises to the same bytes.
use libfuzzer_sys::fuzz_target;
use paste_core::manifest::{Manifest, check};

fuzz_target!(|data: &[u8]| {
    if let Ok(m) = Manifest::parse(data) {
        assert_eq!(m.to_bytes().unwrap(), data);
    }
    let _ = check("alice", None, data, &[0u8; 3373]);
});
