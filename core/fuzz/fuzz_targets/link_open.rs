#![no_main]
// What the public link page runs on bytes served by the server (attacker-controlled if the server is).
// Without a password only, so the fuzzer does not spend its time in Argon2id.
use libfuzzer_sys::fuzz_target;
use paste_core::envelope;

fuzz_target!(|data: &[u8]| {
    if let Ok((meta, payload)) = envelope::open_link(&[3u8; 32], None, data) {
        assert!(meta.len() + payload.len() <= data.len());
    }
});
