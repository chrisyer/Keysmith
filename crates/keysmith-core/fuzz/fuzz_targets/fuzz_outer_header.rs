#![no_main]

use std::io::Cursor;

use keysmith_core::local_vault::format::{inspect_header_bytes, inspect_header_reader};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = inspect_header_bytes(data);
    let _ = inspect_header_reader(Cursor::new(data));
});
