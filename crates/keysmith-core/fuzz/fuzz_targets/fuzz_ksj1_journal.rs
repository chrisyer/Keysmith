#![no_main]

use keysmith_core::local_vault::format::{
    decode_ksj1_bytes, CompressionAlgorithm, ContainerFamily, LocalVaultAuth,
};
use keysmith_core::local_vault::schema::LocalJournalDocument;
use keysmith_core_fuzz::{
    fuzz_transformed_key, fuzz_vault_id_hex, wrap_authenticated_container, FUZZ_VAULT_ID,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let km = fuzz_transformed_key();
    let vid_hex = fuzz_vault_id_hex();

    let _ = decode_ksj1_bytes(data, LocalVaultAuth::TransformedKey(&km), &FUZZ_VAULT_ID);
    let _ = LocalJournalDocument::from_json_bytes(data, Some(&vid_hex));
    let _ = LocalJournalDocument::from_json_bytes(data, None);

    if let Some((wrap_km, container)) =
        wrap_authenticated_container(ContainerFamily::Ksj1, CompressionAlgorithm::None, data)
    {
        let _ = decode_ksj1_bytes(
            &container,
            LocalVaultAuth::TransformedKey(&wrap_km),
            &FUZZ_VAULT_ID,
        );
    }
});
