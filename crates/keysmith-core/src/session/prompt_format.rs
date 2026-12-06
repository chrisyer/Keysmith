use base64::{engine::general_purpose::STANDARD as B64, Engine as _};

use crate::error::CoreError;

pub fn localized_biometric_reason(lang: &str, kind: &str) -> &'static str {
    let norm = lang.trim();
    if kind == "ssh" {
        return match norm {
            "zh-CN" | "zh" => "验证身份以批准 SSH 密钥签名请求",
            "zh-TW" | "zh-HK" => "驗證身分以核准 SSH 金鑰簽章請求",
            "ja" => "SSH 鍵による署名リクエストを承認するため認証してください",
            "ko" => "SSH 키 서명 요청을 승인하려면 인증하세요",
            "de" => "Authentifizieren Sie sich, um die SSH-Signaturanfrage zu bestätigen",
            "fr" => "Authentifiez-vous pour approuver la signature SSH",
            "es" => "Autentíquese para aprobar la solicitud de firma SSH",
            _ => "Authenticate to approve SSH key signature request",
        };
    }
    if kind == "reprompt" {
        return match norm {
            "zh-CN" | "zh" => "验证身份以访问受主密码重验证保护的条目",
            "zh-TW" | "zh-HK" => "驗證身分以存取受主密碼重驗證保護的項目",
            "ja" => "マスターパスワード再確認項目へアクセスするため認証してください",
            "ko" => "마스터 비밀번호 재확인 보호 항목에 접근하려면 인증하세요",
            "de" => "Authentifizieren Sie sich für diesen geschützten Eintrag",
            "fr" => "Authentifiez-vous pour accéder à cet élément protégé",
            "es" => "Autentíquese para acceder a este elemento protegido",
            _ => "Authenticate to access this protected Keysmith item",
        };
    }
    match norm {
        "zh-CN" | "zh" => "解锁 Keysmith 保险库",
        "zh-TW" | "zh-HK" => "解鎖 Keysmith 保險庫",
        "ja" => "Keysmith 保管庫のロックを解除",
        "ko" => "Keysmith 금고 잠금 해제",
        "de" => "Keysmith-Tresor entsperren",
        "fr" => "Déverrouiller le coffre Keysmith",
        "es" => "Desbloquear el almacén de Keysmith",
        _ => "Unlock Keysmith Vault",
    }
}

fn sanitize_prompt_segment(raw: &str, max_chars: usize) -> String {
    let normalized = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>();
    let collapsed = normalized.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (idx, ch) in collapsed.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

pub fn format_ssh_approval_reason(
    lang: &str,
    key_title: &str,
    fingerprint: &str,
    client_process: Option<&str>,
) -> String {
    let norm = lang.trim();
    let (header, key_lbl, fp_lbl, proc_lbl) = match norm {
        "zh-CN" | "zh" => ("批准 SSH 密钥签名请求", "密钥：", "指纹：", "来源："),
        "zh-TW" | "zh-HK" => ("核准 SSH 金鑰簽章請求", "金鑰：", "指紋：", "來源："),
        "ja" => ("SSH 鍵署名リクエストを承認", "鍵: ", "指紋: ", "プロセス: "),
        "ko" => ("SSH 키 서명 요청 승인", "키: ", "지문: ", "프로세스: "),
        "de" => ("SSH-Signaturanfrage bestätigen", "Schlüssel: ", "Fingerabdruck: ", "Prozess: "),
        "fr" => ("approuver la demande de signature SSH", "Clé : ", "Empreinte : ", "Processus : "),
        "es" => ("aprobar la solicitud de firma SSH", "Clave: ", "Huella: ", "Proceso: "),
        _ => ("approve SSH signing request", "Key: ", "Fingerprint: ", "Process: "),
    };

    let clean_title = sanitize_prompt_segment(key_title, 48);
    let clean_fp = sanitize_prompt_segment(fingerprint, 64);
    let clean_proc = client_process
        .map(|p| sanitize_prompt_segment(p, 56))
        .filter(|p| !p.is_empty());

    let mut lines = vec![header.to_string()];
    if !clean_title.is_empty() {
        lines.push(format!("{key_lbl}{clean_title}"));
    }
    if !clean_fp.is_empty() {
        lines.push(format!("{fp_lbl}{clean_fp}"));
    }
    if let Some(proc) = clean_proc {
        lines.push(format!("{proc_lbl}{proc}"));
    }
    lines.join("\n")
}

pub fn format_ssh_unlock_reason(lang: &str, client_process: Option<&str>) -> String {
    let norm = lang.trim();
    let (header, proc_lbl) = match norm {
        "zh-CN" | "zh" => ("解锁 Keysmith 保险库以响应 SSH 请求", "来源："),
        "zh-TW" | "zh-HK" => ("解鎖 Keysmith 保險庫以回應 SSH 請求", "來源："),
        "ja" => ("SSH リクエストのため Keysmith 保管庫をロック解除", "プロセス: "),
        "ko" => ("SSH 요청 처리를 위해 Keysmith 금고 잠금 해제", "프로세스: "),
        "de" => ("Keysmith-Tresor für SSH-Anfrage entsperren", "Prozess: "),
        "fr" => ("déverrouiller le coffre Keysmith pour la requête SSH", "Processus : "),
        "es" => ("desbloquear el almacén de Keysmith para la solicitud SSH", "Proceso: "),
        _ => ("unlock Keysmith Vault for SSH request", "Process: "),
    };
    let clean_proc = client_process
        .map(|p| sanitize_prompt_segment(p, 56))
        .filter(|p| !p.is_empty());
    match clean_proc {
        Some(proc) => format!("{header}\n{proc_lbl}{proc}"),
        None => header.to_string(),
    }
}

const MAX_IMPORT_KEY_FILE_BYTES: u64 = 10 * 1024 * 1024;
const MAX_IMPORT_KDBX_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, Default)]
pub struct VaultExportOptions {
    pub vault_ids: Option<Vec<String>>,
    pub verify_key_file_path: Option<String>,
    pub verify_key_file_bytes_base64: Option<String>,
    pub export_key_file_path: Option<String>,
    pub export_key_file_bytes_base64: Option<String>,
}

pub(super) fn resolve_raw_key_file_bytes(
    key_file_path: Option<&str>,
    key_file_bytes_base64: Option<&str>,
    label: &str,
) -> Result<Option<Vec<u8>>, CoreError> {
    if let Some(b64) = key_file_bytes_base64
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let clean = b64
            .split_once("base64,")
            .map(|(_, rest)| rest)
            .unwrap_or(b64);
        let decoded = B64
            .decode(clean)
            .map_err(|e| CoreError::Validation(format!("{label} Base64 解码失败: {e}")))?;
        if decoded.len() as u64 > MAX_IMPORT_KEY_FILE_BYTES {
            return Err(CoreError::Validation(format!(
                "{label}超过 10 MiB 大小限制"
            )));
        }
        return Ok(Some(decoded));
    }

    if let Some(path_str) = key_file_path.map(str::trim).filter(|s| !s.is_empty()) {
        let path = std::path::Path::new(path_str);
        let meta = std::fs::metadata(path)
            .map_err(|e| CoreError::Validation(format!("无法读取{label} ({}): {e}", path.display())))?;
        if meta.len() > MAX_IMPORT_KEY_FILE_BYTES {
            return Err(CoreError::Validation(format!(
                "{label}超过 10 MiB 大小限制"
            )));
        }
        let bytes = std::fs::read(path)
            .map_err(|e| CoreError::Validation(format!("读取{label}失败 ({}): {e}", path.display())))?;
        return Ok(Some(bytes));
    }

    Ok(None)
}

pub(super) fn resolve_import_inputs(
    format: &str,
    data: &str,
    is_base64: bool,
    import_key_file_path: Option<&str>,
    import_key_file_bytes_base64: Option<&str>,
    source_file_path: Option<&str>,
) -> Result<(String, bool, Option<Vec<u8>>), CoreError> {
    let kf_bytes = resolve_raw_key_file_bytes(
        import_key_file_path,
        import_key_file_bytes_base64,
        "导入密钥文件",
    )?;

    if let Some(src_str) = source_file_path.map(str::trim).filter(|s| !s.is_empty()) {
        if !format.trim().eq_ignore_ascii_case("kdbx") {
            return Err(CoreError::Validation(
                "仅 KeePass (.kdbx) 导入支持按本地源路径直接读取".to_string(),
            ));
        }
        if data.trim().is_empty() {
            let src_path = std::path::Path::new(src_str);
            let meta = std::fs::metadata(src_path).map_err(|e| {
                CoreError::Validation(format!("无法访问 .kdbx 文件 ({}): {e}", src_path.display()))
            })?;
            if meta.len() > MAX_IMPORT_KDBX_SOURCE_BYTES {
                return Err(CoreError::Validation(
                    ".kdbx 文件超过 64 MiB 导入限制".to_string(),
                ));
            }
            let bytes = std::fs::read(src_path).map_err(|e| {
                CoreError::Validation(format!("读取 .kdbx 文件失败 ({}): {e}", src_path.display()))
            })?;
            if !crate::importers::is_kdbx_bytes(&bytes) {
                return Err(CoreError::Validation(
                    "目标文件不是有效的 KeePass (.kdbx) 数据库（魔数不匹配）".to_string(),
                ));
            }
            return Ok((B64.encode(&bytes), true, kf_bytes));
        }
    }

    Ok((data.to_string(), is_base64, kf_bytes))
}
