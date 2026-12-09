#![no_main]
// .paste archives come from disk / downloads. Parameters outside the allowed range must be refused before Argon2id.
use libfuzzer_sys::fuzz_target;
use paste_core::archive;

fuzz_target!(|data: &[u8]| {
    if let Ok(plain) = archive::open(b"fuzz passphrase", data) {
        assert!(plain.len() <= data.len());
    }
});
