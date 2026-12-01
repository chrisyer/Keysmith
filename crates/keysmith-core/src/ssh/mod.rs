use ed25519_dalek::{Signer, SigningKey};
use rand::rngs::OsRng;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};
use ssh_key::{
    private::{Ed25519Keypair, KeypairData},
    HashAlg, LineEnding, PrivateKey,
};

use crate::domain::SshKeyPair;
use crate::error::CoreError;

pub const SSH_AGENT_RSA_SHA2_256: u32 = 0x02;
pub const SSH_AGENT_RSA_SHA2_512: u32 = 0x04;

#[derive(Debug, Clone)]
pub struct SshSignatureOutput {
    pub algorithm: String,
    pub signature_blob: Vec<u8>,
    pub raw_signature: Vec<u8>,
}

fn encode_ssh_signature_blob(algorithm: &str, raw_sig: &[u8]) -> Vec<u8> {
    let alg_bytes = algorithm.as_bytes();
    let mut out = Vec::with_capacity(8 + alg_bytes.len() + raw_sig.len());
    out.extend_from_slice(&(alg_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(alg_bytes);
    out.extend_from_slice(&(raw_sig.len() as u32).to_be_bytes());
    out.extend_from_slice(raw_sig);
    out
}

/// Generate a fresh Ed25519 SSH keypair in OpenSSH format with SHA-256 fingerprint.
pub fn ssh_generate_ed25519(comment: Option<&str>) -> Result<SshKeyPair, CoreError> {
    let signing = SigningKey::generate(&mut OsRng);
    let keypair = Ed25519Keypair::from(&signing);
    let comment_str = comment
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or("keysmith@macos");

    let priv_key = PrivateKey::new(KeypairData::Ed25519(keypair), comment_str)
        .map_err(|e| CoreError::Crypto(format!("构造 OpenSSH 私钥失败: {e}")))?;

    let private_key_openssh = priv_key
        .to_openssh(LineEnding::LF)
        .map_err(|e| CoreError::Crypto(format!("导出 OpenSSH 私钥失败: {e}")))?
        .to_string();

    let public_key = priv_key
        .public_key()
        .to_openssh()
        .map_err(|e| CoreError::Crypto(format!("导出 OpenSSH 公钥失败: {e}")))?;

    let fingerprint_sha256 = priv_key.fingerprint(HashAlg::Sha256).to_string();

    Ok(SshKeyPair {
        public_key,
        private_key_openssh,
        fingerprint_sha256,
    })
}

/// Sign arbitrary challenge bytes using an OpenSSH private key (Ed25519, RSA, or ECDSA).
pub fn ssh_sign_openssh(
    private_key_openssh: &str,
    data: &[u8],
    flags: u32,
) -> Result<SshSignatureOutput, CoreError> {
    let priv_key = PrivateKey::from_openssh(private_key_openssh.trim())
        .map_err(|e| CoreError::Crypto(format!("解析 OpenSSH 私钥失败: {e}")))?;

    match priv_key.key_data() {
        KeypairData::Ed25519(kp) => {
            let signing = SigningKey::try_from(kp)
                .map_err(|e| CoreError::Crypto(format!("转换 Ed25519 签名密钥失败: {e}")))?;
            let raw_signature = signing.sign(data).to_bytes().to_vec();
            let algorithm = "ssh-ed25519".to_string();
            let signature_blob = encode_ssh_signature_blob(&algorithm, &raw_signature);
            Ok(SshSignatureOutput {
                algorithm,
                signature_blob,
                raw_signature,
            })
        }
        KeypairData::Rsa(kp) => {
            // Build rsa::RsaPrivateKey directly from p and q because ssh-key 0.6.7's TryFrom<&RsaKeypair> passes p twice.
            let mpint_to_biguint =
                |m: &ssh_key::Mpint, label: &str| -> Result<rsa::BigUint, CoreError> {
                    m.as_positive_bytes()
                        .map(rsa::BigUint::from_bytes_be)
                        .ok_or_else(|| CoreError::Crypto(format!("RSA 密钥 {label} 分量无效")))
                };
            let rsa_priv = rsa::RsaPrivateKey::from_components(
                mpint_to_biguint(&kp.public.n, "n")?,
                mpint_to_biguint(&kp.public.e, "e")?,
                mpint_to_biguint(&kp.private.d, "d")?,
                vec![
                    mpint_to_biguint(&kp.private.p, "p")?,
                    mpint_to_biguint(&kp.private.q, "q")?,
                ],
            )
            .map_err(|e| CoreError::Crypto(format!("构造 RSA 签名密钥失败: {e}")))?;
            let (algorithm, raw_signature) = if (flags & SSH_AGENT_RSA_SHA2_512) != 0 {
                let digest = Sha512::digest(data);
                let sig = rsa_priv
                    .sign(rsa::Pkcs1v15Sign::new::<Sha512>(), &digest)
                    .map_err(|e| CoreError::Crypto(format!("RSA-SHA512 签名失败: {e}")))?;
                ("rsa-sha2-512".to_string(), sig)
            } else if (flags & SSH_AGENT_RSA_SHA2_256) != 0 {
                let digest = Sha256::digest(data);
                let sig = rsa_priv
                    .sign(rsa::Pkcs1v15Sign::new::<Sha256>(), &digest)
                    .map_err(|e| CoreError::Crypto(format!("RSA-SHA256 签名失败: {e}")))?;
                ("rsa-sha2-256".to_string(), sig)
            } else {
                let digest = Sha1::digest(data);
                let sha1_scheme = rsa::Pkcs1v15Sign {
                    hash_len: Some(20),
                    prefix: Box::from([
                        0x30u8, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05,
                        0x00, 0x04, 0x14,
                    ]),
                };
                let sig = rsa_priv
                    .sign(sha1_scheme, &digest)
                    .map_err(|e| CoreError::Crypto(format!("RSA-SHA1 签名失败: {e}")))?;
                ("ssh-rsa".to_string(), sig)
            };
            let signature_blob = encode_ssh_signature_blob(&algorithm, &raw_signature);
            Ok(SshSignatureOutput {
                algorithm,
                signature_blob,
                raw_signature,
            })
        }
        KeypairData::Ecdsa(_) => {
            let sig: ssh_key::Signature = priv_key
                .try_sign(data)
                .map_err(|e| CoreError::Crypto(format!("ECDSA 签名失败: {e}")))?;
            let algorithm = sig.algorithm().as_str().to_string();
            let raw_signature = sig.as_bytes().to_vec();
            let signature_blob = encode_ssh_signature_blob(&algorithm, &raw_signature);
            Ok(SshSignatureOutput {
                algorithm,
                signature_blob,
                raw_signature,
            })
        }
        _ => Err(CoreError::Crypto(
            "不支持该 SSH 私钥算法（支持 Ed25519 / RSA / ECDSA）".to_string(),
        )),
    }
}

/// Sign arbitrary challenge bytes using an OpenSSH Ed25519 private key (returns 64-byte raw signature).
pub fn ssh_sign_ed25519(private_key_openssh: &str, data: &[u8]) -> Result<Vec<u8>, CoreError> {
    let out = ssh_sign_openssh(private_key_openssh, data, 0)?;
    if out.algorithm != "ssh-ed25519" {
        return Err(CoreError::Crypto("仅支持 Ed25519 SSH 私钥签名".to_string()));
    }
    Ok(out.raw_signature)
}

/// Compute SHA-256 fingerprint from an OpenSSH public key string (`ssh-ed25519 AAAA...`).
pub fn ssh_fingerprint_from_public(public_key_openssh: &str) -> Option<String> {
    let pk = ssh_key::PublicKey::from_openssh(public_key_openssh.trim()).ok()?;
    Some(pk.fingerprint(HashAlg::Sha256).to_string())
}

/// Derive OpenSSH public key string and SHA-256 fingerprint from an unencrypted OpenSSH private key.
pub fn ssh_public_from_private(private_key_openssh: &str) -> Option<(String, String)> {
    let pk = PrivateKey::from_openssh(private_key_openssh.trim()).ok()?;
    let pub_key = pk.public_key();
    let pub_str = pub_key.to_openssh().ok()?;
    let fp = pub_key.fingerprint(HashAlg::Sha256).to_string();
    Some((pub_str, fp))
}
