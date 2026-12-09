#![no_main]
// Full envelope open with a fixed key: forged or mangled envelopes must fail cleanly.
use libfuzzer_sys::fuzz_target;
use paste_core::envelope;

fuzz_target!(|data: &[u8]| {
    if let Ok((_, meta, payload)) = envelope::open(&[7u8; 32], data) {
        assert!(meta.len() + payload.len() <= data.len());
    }
});
