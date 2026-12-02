use super::autofill_rpc::upsert_section_field;
use super::*;

pub(super) fn rpc_generate(core: &AppCore, params: &Value) -> Result<Value, String> {
    let mut opts = GeneratorOptions::default();
    let mode_str = params
        .get("mode")
        .and_then(|v| v.as_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    if mode_str == "passphrase"
        || params.get("passphrase").and_then(|v| v.as_bool()) == Some(true)
    {
        opts.mode = GeneratorMode::Passphrase;
    } else if mode_str == "pin" {
        opts.mode = GeneratorMode::Pin;
    }

    if let Some(len) = params.get("length").and_then(|v| v.as_u64()) {
        let len_usize = (len as usize).clamp(4, 128);
        match opts.mode {
            GeneratorMode::Passphrase => opts.word_count = len_usize.clamp(3, 12),
            GeneratorMode::Pin => opts.pin_length = len_usize.clamp(4, 16),
            GeneratorMode::Password => opts.length = len_usize,
        }
    }
    if let Some(wc) = params.get("wordCount").and_then(|v| v.as_u64()) {
        opts.word_count = (wc as usize).clamp(3, 12);
    }
    if let Some(pl) = params.get("pinLength").and_then(|v| v.as_u64()) {
        opts.pin_length = (pl as usize).clamp(4, 16);
    }
    if let Some(b) = params.get("includeDigits").and_then(|v| v.as_bool()) {
        opts.include_digits = b;
    }
    if let Some(b) = params.get("includeSymbols").and_then(|v| v.as_bool()) {
        opts.include_symbols = b;
    }
    if let Some(b) = params.get("excludeAmbiguous").and_then(|v| v.as_bool()) {
        opts.exclude_ambiguous = b;
    }
    if let Some(b) = params.get("capitalize").and_then(|v| v.as_bool()) {
        opts.capitalize = b;
    }
    if let Some(b) = params.get("includeNumberInPhrase").and_then(|v| v.as_bool()) {
        opts.include_number_in_phrase = b;
    }
    if let Some(sep) = params.get("separator").and_then(|v| v.as_str()) {
        if !sep.is_empty() && sep.len() <= 4 {
            opts.separator = sep.to_string();
        }
    }

    let res = core.generator_generate(opts);
    serde_json::to_value(res).map_err(|e| e.to_string())
}

pub(super) async fn rpc_generate_masked_email(core: &Arc<AppCore>, params: &Value) -> Result<Value, String> {
    let domain_hint = params
        .get("domain")
        .or_else(|| params.get("url"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let alias = core
        .generator_generate_masked_email(domain_hint)
        .await
        .map_err(|e| e.to_string())?;
    Ok(json!({
        "email": alias,
        "value": alias,
    }))
}

pub(super) async fn rpc_resolve_secret_ref(core: &Arc<AppCore>, params: &Value) -> Result<Value, String> {
    require_unlocked(core)?;
    let reference = params
        .get("reference")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing reference parameter".to_string())?;
    let (item, value) = core
        .resolve_secret_reference(reference)
        .map_err(|e| e.to_string())?;
    if item.payload.reprompt {
        core.session_verify_biometric_reprompt(None)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(json!({
        "id": item.id,
        "title": item.title,
        "value": value,
    }))
}

pub(super) fn rpc_clipboard_copy(core: &AppCore, params: &Value) -> Result<Value, String> {
    require_unlocked(core)?;
    let value = params
        .get("value")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing value parameter".to_string())?;
    let label = params
        .get("label")
        .and_then(|v| v.as_str())
        .unwrap_or("Browser Extension");
    let sensitive = params
        .get("sensitive")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    core.clipboard_copy_secret(value, label, sensitive)
        .map_err(|e| e.to_string())?;
    Ok(json!({ "copied": true }))
}

fn find_item_by_id_or_title(core: &AppCore, id_or_title: &str) -> Result<ItemDetail, String> {
    let needle = id_or_title.trim();
    if needle.is_empty() {
        return Err("Missing item ID or title".to_string());
    }
    if let Some(exact) = core.item_get(needle).map_err(|e| e.to_string())? {
        return Ok(exact);
    }

    let list = core
        .item_list(ItemFilter {
            trashed: Some(false),
            ..Default::default()
        })
        .map_err(|e| e.to_string())?;

    let needle_lower = needle.to_lowercase();
    let matched = list
        .iter()
        .find(|s| s.title.to_lowercase() == needle_lower)
        .or_else(|| {
            list.iter()
                .find(|s| s.title.to_lowercase().contains(&needle_lower))
        })
        .ok_or_else(|| format!("Matching item not found: {needle}"))?;

    core.item_get(&matched.id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "Item not found".to_string())
}

pub(super) fn extract_credentials(item: &ItemDetail) -> (Option<String>, Option<String>, Option<String>) {
    let mut username = None;
    let mut password = None;
    let mut totp = None;
    for sec in &item.payload.sections {
        for f in &sec.fields {
            if f.value.trim().is_empty() {
                continue;
            }
            if username.is_none()
                && (f.purpose == Some(FieldPurpose::Username) || f.field_type == FieldType::Email)
            {
                username = Some(f.value.clone());
            }
            if password.is_none()
                && (f.purpose == Some(FieldPurpose::Password)
                    || f.field_type == FieldType::Password)
            {
                password = Some(f.value.clone());
            }
            if totp.is_none()
                && (f.purpose == Some(FieldPurpose::Totp) || f.field_type == FieldType::Totp)
            {
                totp = Some(f.value.clone());
            }
        }
    }
    (username, password, totp)
}

pub(super) fn sanitize_rpc_item_value(val: &mut Value, role: ClientRole, reveal_cli: bool) {
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    let redact_all_sensitive = role == ClientRole::Cli && !reveal_cli;
    if redact_all_sensitive {
        if obj.get("password").and_then(|v| v.as_str()).is_some() {
            obj.insert("password".to_string(), Value::String("[REDACTED]".to_string()));
        }
        if obj.get("totp").and_then(|v| v.as_str()).is_some() {
            obj.insert("totp".to_string(), Value::String("[REDACTED]".to_string()));
        }
        obj.insert("redacted".to_string(), Value::Bool(true));
    }

    if let Some(payload) = obj.get_mut("payload").and_then(|v| v.as_object_mut()) {
        if let Some(passkeys) = payload.get_mut("passkeys").and_then(|v| v.as_array_mut()) {
            for pk in passkeys {
                if let Some(pk_obj) = pk.as_object_mut() {
                    pk_obj.remove("privateKeyPkcs8");
                }
            }
        }
        if let Some(history) = payload
            .get_mut("passwordHistory")
            .and_then(|v| v.as_array_mut())
        {
            for entry in history {
                if let Some(e_obj) = entry.as_object_mut() {
                    if e_obj.get("password").and_then(|v| v.as_str()).is_some() {
                        e_obj.insert("password".to_string(), Value::String("[REDACTED]".to_string()));
                    }
                }
            }
        }
        if let Some(sections) = payload.get_mut("sections").and_then(|v| v.as_array_mut()) {
            for sec in sections {
                let Some(fields) = sec.get_mut("fields").and_then(|v| v.as_array_mut()) else {
                    continue;
                };
                for f in fields {
                    let Some(f_obj) = f.as_object_mut() else {
                        continue;
                    };
                    let ftype = f_obj.get("fieldType").and_then(|v| v.as_str()).unwrap_or("");
                    let is_ssh_priv = ftype == "SshPrivateKey";
                    let is_sensitive_field = f_obj
                        .get("sensitive")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false)
                        || matches!(
                            ftype,
                            "Password" | "Totp" | "SshPrivateKey"
                        );
                    if is_ssh_priv || (redact_all_sensitive && is_sensitive_field) {
                        f_obj.insert("value".to_string(), Value::String("[REDACTED]".to_string()));
                    }
                }
            }
        }
    }
}

pub(super) async fn rpc_get(core: &AppCore, role: ClientRole, params: &Value) -> Result<Value, String> {
    let id_or_title = params
        .get("idOrTitle")
        .or_else(|| params.get("itemId"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing idOrTitle parameter".to_string())?;
    let item = find_item_by_id_or_title(core, id_or_title)?;
    let reveal_cli = params
        .get("reveal")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if item.payload.reprompt {
        let verify_bio = params
            .get("verifyBiometric")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if verify_bio {
            core.session_verify_biometric_reprompt(None)
                .await
                .map_err(|e| e.to_string())?;
        } else {
            return Err("This item requires master password reprompt".to_string());
        }
    }

    if let Some(field_name) = params
        .get("field")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let target_lower = field_name.to_lowercase();
        if target_lower == "notes" {
            return Ok(json!({
                "id": item.id,
                "title": item.title,
                "field": field_name,
                "value": item.payload.notes,
            }));
        }
        if target_lower == "title" {
            return Ok(json!({
                "id": item.id,
                "title": item.title,
                "field": field_name,
                "value": item.title,
            }));
        }

        for sec in &item.payload.sections {
            for f in &sec.fields {
                let purpose_match = f
                    .purpose
                    .and_then(|p| serde_json::to_value(p).ok())
                    .and_then(|v| v.as_str().map(str::to_string))
                    .map(|p| p.eq_ignore_ascii_case(&target_lower))
                    .unwrap_or(false);
                let type_match = serde_json::to_value(f.field_type)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_string))
                    .map(|t| t.eq_ignore_ascii_case(&target_lower))
                    .unwrap_or(false);
                let label_match = f.label.to_lowercase() == target_lower;
                if purpose_match || type_match || label_match {
                    if role == ClientRole::BrowserExtension
                        && f.field_type == FieldType::SshPrivateKey
                    {
                        return Err("Browser extension cannot access SSH private keys".to_string());
                    }
                    let is_linked_sensitive = f.field_type == FieldType::Linked
                        && matches!(f.linked_id, Some(101 | 303 | 305 | 412 | 414 | 415));
                    let redacted = role == ClientRole::Cli
                        && !reveal_cli
                        && (f.sensitive
                            || is_linked_sensitive
                            || matches!(
                                f.field_type,
                                FieldType::Password
                                    | FieldType::Totp
                                    | FieldType::SshPrivateKey
                            ));
                    let value = if redacted {
                        "[REDACTED]".to_string()
                    } else if f.field_type == FieldType::Linked {
                        f.linked_id
                            .and_then(|lid| {
                                keysmith_core::domain::resolve_linked_field_value(&item.payload, lid)
                            })
                            .unwrap_or_default()
                    } else {
                        f.value.clone()
                    };
                    return Ok(json!({
                        "id": item.id,
                        "title": item.title,
                        "field": field_name,
                        "value": value,
                        "redacted": redacted,
                    }));
                }
            }
        }
        return Err(format!("Field \"{field_name}\" not found in item \"{}\"", item.title));
    }

    let mut resolved_item = item.clone();
    for sec in &mut resolved_item.payload.sections {
        for f in &mut sec.fields {
            if f.field_type == FieldType::Linked {
                if let Some(lid) = f.linked_id {
                    if let Some(resolved) =
                        keysmith_core::domain::resolve_linked_field_value(&item.payload, lid)
                    {
                        f.value = resolved;
                    }
                    if matches!(lid, 101 | 303 | 305 | 412 | 414 | 415) {
                        f.sensitive = true;
                    }
                }
            }
        }
    }
    let (username, password, totp) = extract_credentials(&resolved_item);
    let mut val = serde_json::to_value(&resolved_item).map_err(|e| e.to_string())?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("hasTotp".to_string(), Value::Bool(totp.is_some()));
        if let Some(ref sso) = item.payload.sso_provider {
            obj.insert("ssoProvider".to_string(), Value::String(sso.clone()));
        }
        if let Some(u) = username {
            obj.insert("username".to_string(), Value::String(u));
        }
        if let Some(p) = password {
            obj.insert("password".to_string(), Value::String(p));
        }
        if let Some(t) = totp {
            obj.insert("totp".to_string(), Value::String(t));
        }
    }
    sanitize_rpc_item_value(&mut val, role, reveal_cli);
    Ok(val)
}

pub(super) async fn rpc_totp(core: &AppCore, params: &Value) -> Result<Value, String> {
    let id_or_title = params
        .get("idOrTitle")
        .or_else(|| params.get("itemId"))
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing idOrTitle parameter".to_string())?;
    let item = find_item_by_id_or_title(core, id_or_title)?;
    if item.payload.reprompt {
        let verify_bio = params
            .get("verifyBiometric")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if verify_bio {
            core.session_verify_biometric_reprompt(None)
                .await
                .map_err(|e| e.to_string())?;
        } else {
            return Err("This item requires master password reprompt".to_string());
        }
    }
    let (_, _, totp_opt) = extract_credentials(&item);
    let secret = totp_opt.ok_or_else(|| format!("TOTP is not configured on item \"{}\"", item.title))?;
    let code = core.totp_compute(&secret).map_err(|e| e.to_string())?;
    serde_json::to_value(code).map_err(|e| e.to_string())
}

pub(super) async fn rpc_item_update_quick(
    app: &AppHandle,
    core: &Arc<AppCore>,
    params: &Value,
) -> Result<Value, String> {
    require_unlocked(core)?;
    let item_id = params
        .get("itemId")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing itemId parameter".to_string())?;
    let existing = core
        .item_get(item_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Item not found: {item_id}"))?;

    if existing.payload.reprompt {
        let verify_bio = params
            .get("verifyBiometric")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if verify_bio {
            core.session_verify_biometric_reprompt(None)
                .await
                .map_err(|e| e.to_string())?;
        } else {
            return Err("This item requires master password reprompt".to_string());
        }
    }

    let mut draft = existing.to_draft();
    if let Some(title) = params
        .get("title")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        draft.title = title.to_string();
    }
    if let Some(username) = params.get("username").and_then(|v| v.as_str()) {
        upsert_section_field(
            &mut draft.sections,
            FieldPurpose::Username,
            "用户名",
            FieldType::Text,
            false,
            username.trim(),
        );
    }
    if let Some(password) = params.get("password").and_then(|v| v.as_str()) {
        upsert_section_field(
            &mut draft.sections,
            FieldPurpose::Password,
            "密码",
            FieldType::Password,
            true,
            password,
        );
    }
    if let Some(notes) = params.get("notes").and_then(|v| v.as_str()) {
        draft.notes = notes.to_string();
    }
    if let Some(url_str) = params.get("url").and_then(|v| v.as_str()) {
        let trimmed_url = url_str.trim();
        if trimmed_url.is_empty() {
            if !draft.urls.is_empty() {
                draft.urls.remove(0);
            }
        } else if let Some(first) = draft.urls.first_mut() {
            first.uri = trimmed_url.to_string();
        } else {
            draft.urls.push(ItemUrl {
                id: format!("u-{}", new_uuid()),
                uri: trimmed_url.to_string(),
                label: None,
                match_rule: UrlMatchRule::Domain,
            });
        }
    }

    let updated = core
        .item_update(&existing.id, draft)
        .await
        .map_err(|e| e.to_string())?;
    emit_data_changed(app, false, vec![updated.id.clone()], Vec::new());
    emit_sync_status_and_poke(app, core);
    Ok(json!({ "updated": true, "id": updated.id, "title": updated.title }))
}

pub(super) async fn rpc_item_trash(
    app: &AppHandle,
    core: &Arc<AppCore>,
    params: &Value,
) -> Result<Value, String> {
    require_unlocked(core)?;
    let item_id = params
        .get("itemId")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing itemId parameter".to_string())?;
    let existing = core
        .item_get(item_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Item not found: {item_id}"))?;
    if existing.payload.reprompt {
        let verify_bio = params
            .get("verifyBiometric")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        if verify_bio {
            core.session_verify_biometric_reprompt(None)
                .await
                .map_err(|e| e.to_string())?;
        } else {
            return Err("This item requires master password reprompt".to_string());
        }
    }
    core.item_trash(&existing.id)
        .await
        .map_err(|e| e.to_string())?;
    emit_data_changed(app, true, Vec::new(), vec![existing.id.clone()]);
    emit_sync_status_and_poke(app, core);
    Ok(json!({ "trashed": true, "id": existing.id }))
}
