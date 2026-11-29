#![no_main]

use keysmith_core::local_vault::crypto::{parse_key_file_bytes, LocalKdfParams};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(params) = LocalKdfParams::decode_dict(data) {
        let _ = params.validate();
        let _ = params.to_kdf_info();
        if params.within_limits() {
            let _ = params.encode_dict();
        }
    }
    let _ = parse_key_file_bytes(data);
});
