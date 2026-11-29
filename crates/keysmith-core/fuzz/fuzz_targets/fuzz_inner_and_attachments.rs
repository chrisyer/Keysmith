#![no_main]

use std::io::Cursor;

use keysmith_core::local_vault::format::{
    decode_ksl1_bytes, read_verified_working_body_only, CompressionAlgorithm, ContainerFamily,
    LocalVaultAuth,
};
use keysmith_core::local_vault::schema::LocalVaultDocument;
use keysmith_core_fuzz::{
    fuzz_transformed_key, fuzz_vault_id_hex, wrap_authenticated_container,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let km = fuzz_transformed_key();
    let _ = decode_ksl1_bytes(data, LocalVaultAuth::TransformedKey(&km));
    let _ = read_verified_working_body_only(Cursor::new(data), LocalVaultAuth::TransformedKey(&km));

    if let Some((wrap_km, container)) =
        wrap_authenticated_container(ContainerFamily::Ksl1, CompressionAlgorithm::None, data)
    {
        let _ = decode_ksl1_bytes(&container, LocalVaultAuth::TransformedKey(&wrap_km));
        let _ = read_verified_working_body_only(
            Cursor::new(&container),
            LocalVaultAuth::TransformedKey(&wrap_km),
        );
    }

    // Also exercise BodyJSON parser directly on raw bytes
    let vid_hex = fuzz_vault_id_hex();
    let _ = LocalVaultDocument::from_json_bytes(data, Some(&vid_hex));
});
