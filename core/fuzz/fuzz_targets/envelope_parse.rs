#![no_main]
// Header parsing: any bytes -> Ok or Err, never a panic, and the reported header length stays inside the input.
use libfuzzer_sys::fuzz_target;
use paste_core::envelope::Header;

fuzz_target!(|data: &[u8]| {
    if let Ok((_, n)) = Header::parse(data) {
        assert!(n <= data.len());
    }
});
