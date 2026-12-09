#![no_main]
use libfuzzer_sys::fuzz_target;
use paste_core::stream;

fuzz_target!(|data: &[u8]| {
    if let Ok(plain) = stream::open(&[5u8; 32], data) {
        assert!(plain.len() <= data.len());
    }
});
