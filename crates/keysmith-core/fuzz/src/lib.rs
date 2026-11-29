use hmac::{Hmac, Mac};
use keysmith_core::local_vault::crypto::{
    derive_local_working_keys, encrypt_aes256_cbc_pkcs7, LocalKdfParams, LocalTransformedKey,
    ARGON2ID_UUID, ARGON2_VERSION_19,
};
use keysmith_core::local_vault::format::{
    vault_id_to_hex, BLOCK_MAC_DOMAIN, BLOCK_SIZE_BYTES, CIPHER_AES256_CBC_UUID,
    CompressionAlgorithm, ContainerFamily, FORMAT_MAJOR_V1, FORMAT_MINOR_V1_0, KSVL_MAGIC,
};
use sha2::{Digest, Sha256};

type HmacSha256 = Hmac<Sha256>;

pub const FUZZ_VAULT_ID: [u8; 16] = [
    0x7f, 0x3c, 0x2d, 0x8a, 0x4e, 0x11, 0x4b, 0x90, 0x8c, 0x5f, 0x22, 0xa1, 0xb4, 0xc8, 0xd9, 0xe0,
];

pub fn fuzz_transformed_key() -> LocalTransformedKey {
    LocalTransformedKey::from_bytes(&[0x42u8; 32]).expect("32-byte key")
}

pub fn fuzz_vault_id_hex() -> String {
    vault_id_to_hex(&FUZZ_VAULT_ID)
}

fn write_tlv(out: &mut Vec<u8>, tag: u8, val: &[u8]) {
    out.push(tag);
    out.extend_from_slice(&(val.len() as u32).to_le_bytes());
    out.extend_from_slice(val);
}

fn compute_hmac(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

fn compute_block_mac(key: &[u8; 32], block_index: u64, chunk: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
    mac.update(BLOCK_MAC_DOMAIN);
    mac.update(&block_index.to_le_bytes());
    mac.update(&(chunk.len() as u32).to_le_bytes());
    mac.update(chunk);
    mac.finalize().into_bytes().into()
}

/// Wraps arbitrary `inner_payload` bytes into a validly signed & encrypted `KSL1` or `KSJ1`
/// container using deterministic test keys so fuzzers reach `InnerHeader`, `AttachmentSection`,
/// and `BodyJSON` parsing directly without getting stopped at `HeaderHMAC`.
pub fn wrap_authenticated_container(
    family: ContainerFamily,
    compression: CompressionAlgorithm,
    inner_payload: &[u8],
) -> Option<(LocalTransformedKey, Vec<u8>)> {
    let km = fuzz_transformed_key();
    let master_seed = [0x22u8; 32];
    let encryption_iv = [0x33u8; 16];
    let kdf = LocalKdfParams {
        algorithm_uuid: ARGON2ID_UUID,
        salt: vec![0x11u8; 32],
        iterations: 1,
        memory_mib: 16,
        parallelism: 1,
        version: ARGON2_VERSION_19,
    };
    let kdf_bytes = kdf.encode_dict().ok()?;
    let working_keys = derive_local_working_keys(&km, &master_seed).ok()?;
    let ciphertext =
        encrypt_aes256_cbc_pkcs7(inner_payload, working_keys.k_enc(), &encryption_iv).ok()?;

    let mut header_bytes = Vec::with_capacity(256);
    header_bytes.extend_from_slice(&KSVL_MAGIC);
    header_bytes.extend_from_slice(&family.magic_bytes());
    header_bytes.extend_from_slice(&FORMAT_MAJOR_V1.to_le_bytes());
    header_bytes.extend_from_slice(&FORMAT_MINOR_V1_0.to_le_bytes());
    write_tlv(&mut header_bytes, 0x01, &CIPHER_AES256_CBC_UUID);
    write_tlv(&mut header_bytes, 0x02, &compression.as_u32().to_le_bytes());
    write_tlv(&mut header_bytes, 0x03, &master_seed);
    write_tlv(&mut header_bytes, 0x04, &encryption_iv);
    write_tlv(&mut header_bytes, 0x05, &kdf_bytes);
    write_tlv(&mut header_bytes, 0x06, &0u32.to_le_bytes());
    write_tlv(&mut header_bytes, 0x07, &FUZZ_VAULT_ID);
    write_tlv(&mut header_bytes, 0x00, &[]);

    let header_sha256: [u8; 32] = Sha256::digest(&header_bytes).into();
    let header_hmac = compute_hmac(working_keys.k_header(), &header_bytes);

    let mut out = Vec::with_capacity(header_bytes.len() + 64 + ciphertext.len() + 64);
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&header_sha256);
    out.extend_from_slice(&header_hmac);

    let mut block_index = 0u64;
    for chunk in ciphertext.chunks(BLOCK_SIZE_BYTES) {
        let block_mac = compute_block_mac(working_keys.k_block(), block_index, chunk);
        out.extend_from_slice(&block_mac);
        out.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
        out.extend_from_slice(chunk);
        block_index += 1;
    }

    let term_mac = compute_block_mac(working_keys.k_block(), block_index, &[]);
    out.extend_from_slice(&term_mac);
    out.extend_from_slice(&0u32.to_le_bytes());

    Some((km, out))
}
