use super::*;
use super::vault_rpc::extract_credentials;


pub(super) fn parse_url_host(raw: &str) -> Option<(Url, String)> {
    let candidate = if raw.contains("://") {
        raw.to_string()
    } else {
        format!("https://{raw}")
    };
    let parsed = Url::parse(&candidate).ok()?;
    let host = parsed.host_str()?.to_ascii_lowercase();
    Some((parsed, host))
}

pub(super) fn registrable_domain(host: &str) -> &str {
    let parts: Vec<&str> = host.split('.').collect();
    if parts.len() >= 2 {
        let idx = host.len() - parts[parts.len() - 1].len() - parts[parts.len() - 2].len() - 1;
        &host[idx..]
    } else {
        host
    }
}

pub(super) fn url_matches_target(
    item_uri: &str,
    rule: UrlMatchRule,
    target_raw: &str,
    target_url: &Url,
    target_host: &str,
    custom_equivalents: &[Vec<String>],
) -> bool {
    if rule == UrlMatchRule::Never || item_uri.trim().is_empty() {
        return false;
    }
    match rule {
        UrlMatchRule::Never => false,
        UrlMatchRule::Exact => item_uri.trim().eq_ignore_ascii_case(target_raw.trim()),
        UrlMatchRule::StartsWith => target_raw
            .trim()
            .to_ascii_lowercase()
            .starts_with(&item_uri.trim().to_ascii_lowercase()),
        UrlMatchRule::Host => {
            if let Some((item_parsed, item_host)) = parse_url_host(item_uri) {
                item_host == target_host
                    && item_parsed.port_or_known_default() == target_url.port_or_known_default()
            } else {
                false
            }
        }
        UrlMatchRule::Domain => {
            if let Some((_, item_host)) = parse_url_host(item_uri) {
                if item_host == target_host
                    || registrable_domain(&item_host) == registrable_domain(target_host)
                {
                    return true;
                }
                domains_are_equivalent(&item_host, target_host, custom_equivalents)
            } else {
                false
            }
        }
    }
}

pub(super) fn item_matches_url(
    item: &ItemDetail,
    raw_url: &str,
    target_url: &Url,
    target_host: &str,
    custom_equivalents: &[Vec<String>],
) -> bool {
    if item.payload.urls.iter().any(|u| {
        url_matches_target(
            &u.uri,
            u.match_rule,
            raw_url,
            target_url,
            target_host,
            custom_equivalents,
        )
    }) {
        return true;
    }
    item.payload.passkeys.iter().any(|pk| {
        let pk_rp = pk.rp_id.trim().to_ascii_lowercase();
        !pk_rp.is_empty()
            && (target_host == pk_rp
                || target_host.ends_with(&format!(".{pk_rp}"))
                || registrable_domain(&pk_rp) == registrable_domain(target_host)
                || domains_are_equivalent(&pk_rp, target_host, custom_equivalents))
    })
}

pub(super) fn rpc_url_match(core: &AppCore, params: &Value) -> Result<Value, String> {
    let raw_url = params
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing url parameter".to_string())?;

    let Some((target_url, target_host)) = parse_url_host(raw_url) else {
        return Ok(json!([]));
    };

    let settings = core.app_settings_get().unwrap_or_default();
    let site_disabled =
        is_domain_autofill_disabled(&target_host, &settings.disabled_autofill_domains);
    let auto_copy_totp = settings.auto_copy_totp_on_fill;
    let custom_equiv = &settings.all_equivalent_domain_groups();

    let summaries = core
        .item_list(ItemFilter {
            trashed: Some(false),
            archived: Some(false),
            ..Default::default()
        })
        .map_err(|e| e.to_string())?;

    let mut matches = Vec::new();
    for sum in summaries {
        if sum.primary_url.is_none()
            && !sum.has_passkey
            && sum.category != ItemCategory::Login
            && sum.category != ItemCategory::Password
            && sum.category != ItemCategory::Passkey
        {
            continue;
        }
        let Ok(Some(item)) = core.item_get(&sum.id) else {
            continue;
        };
        if !item_matches_url(&item, raw_url, &target_url, &target_host, custom_equiv) {
            continue;
        }

        let (username, password, totp_secret) = extract_credentials(&item);
        let reprompt = item.payload.reprompt;
        let totp_code = if reprompt {
            None
        } else {
            totp_secret
                .as_deref()
                .and_then(|s| core.totp_compute(s).ok())
                .map(|c| c.code)
        };
        let urls: Vec<&str> = item.payload.urls.iter().map(|u| u.uri.as_str()).collect();
        let passkey_count = item.payload.passkeys.len();

        matches.push(json!({
            "id": item.id,
            "title": item.title,
            "category": item.payload.category,
            "favorite": item.favorite,
            "reprompt": reprompt,
            "ssoProvider": item.payload.sso_provider,
            "username": username,
            "password": if reprompt { Value::Null } else { password.map(Value::String).unwrap_or(Value::Null) },
            "totp": totp_code,
            "hasTotp": totp_secret.is_some(),
            "hasPasskey": passkey_count > 0,
            "passkeyCount": passkey_count,
            "autoCopyTotp": auto_copy_totp,
            "siteAutofillDisabled": site_disabled,
            "urls": urls,
        }));
    }

    Ok(Value::Array(matches))
}

fn find_field_value<'a>(item: &'a ItemDetail, purposes: &[FieldPurpose], labels: &[&str], types: &[FieldType]) -> Option<String> {
    let all_fields: Vec<&ItemField> = item
        .payload
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .collect();
    for p in purposes {
        if let Some(f) = all_fields.iter().find(|f| f.purpose == Some(*p) && !f.value.trim().is_empty()) {
            return Some(f.value.trim().to_string());
        }
    }
    for t in types {
        if let Some(f) = all_fields.iter().find(|f| f.field_type == *t && !f.value.trim().is_empty()) {
            return Some(f.value.trim().to_string());
        }
    }
    for lbl in labels {
        let lbl_lower = lbl.to_ascii_lowercase();
        if let Some(f) = all_fields
            .iter()
            .find(|f| !f.value.trim().is_empty() && f.label.to_ascii_lowercase().contains(&lbl_lower))
        {
            return Some(f.value.trim().to_string());
        }
    }
    None
}

pub(super) fn rpc_cards_and_identities(core: &AppCore) -> Result<Value, String> {
    require_unlocked(core)?;
    let summaries = core
        .item_list(ItemFilter {
            trashed: Some(false),
            archived: Some(false),
            ..Default::default()
        })
        .map_err(|e| e.to_string())?;

    let mut cards = Vec::new();
    let mut identities = Vec::new();

    for sum in summaries {
        match sum.category {
            ItemCategory::CreditCard => {
                let Ok(Some(item)) = core.item_get(&sum.id) else {
                    continue;
                };
                let reprompt = item.payload.reprompt;
                let number = find_field_value(&item, &[FieldPurpose::CardNumber], &["卡号", "number"], &[FieldType::Number]);
                let last4 = number.as_deref().map(mask_card_number).unwrap_or_default();
                let expiry = find_field_value(&item, &[FieldPurpose::CardExpiry], &["有效期", "exp"], &[FieldType::MonthYear]);
                let (exp_year, exp_month) = if let Some(exp) = &expiry {
                    if let Some((y, m)) = exp.split_once('-').or_else(|| exp.split_once('/')) {
                        (y.trim().to_string(), m.trim().to_string())
                    } else {
                        (String::new(), String::new())
                    }
                } else {
                    (String::new(), String::new())
                };
                let holder = find_field_value(&item, &[], &["持卡人", "holder", "name"], &[]);
                let cvv = find_field_value(&item, &[FieldPurpose::CardCvv], &["cvv", "安全码"], &[]);
                let brand = find_field_value(&item, &[], &["卡组织", "brand"], &[]);

                cards.push(json!({
                    "id": item.id,
                    "title": item.title,
                    "reprompt": reprompt,
                    "holder": holder,
                    "maskedNumber": last4,
                    "number": if reprompt { Value::Null } else { number.map(Value::String).unwrap_or(Value::Null) },
                    "expiry": expiry,
                    "expYear": exp_year,
                    "expMonth": exp_month,
                    "cvv": if reprompt { Value::Null } else { cvv.map(Value::String).unwrap_or(Value::Null) },
                    "brand": brand,
                }));
            }
            ItemCategory::Identity => {
                let Ok(Some(item)) = core.item_get(&sum.id) else {
                    continue;
                };
                let reprompt = item.payload.reprompt;
                let first_name = find_field_value(&item, &[], &["名", "first"], &[]);
                let last_name = find_field_value(&item, &[], &["姓", "last"], &[]);
                let full_name = find_field_value(&item, &[], &["姓名", "full"], &[]).or_else(|| {
                    match (first_name.as_deref(), last_name.as_deref()) {
                        (Some(f), Some(l)) => Some(format!("{f} {l}")),
                        (Some(f), None) => Some(f.to_string()),
                        (None, Some(l)) => Some(l.to_string()),
                        _ => None,
                    }
                });
                let company = find_field_value(&item, &[], &["公司", "company"], &[]);
                let email = find_field_value(&item, &[FieldPurpose::Username], &["邮箱", "email"], &[FieldType::Email]);
                let phone = find_field_value(&item, &[], &["电话", "手机", "phone"], &[FieldType::Phone]);
                let address = find_field_value(&item, &[], &["地址", "address"], &[FieldType::Address]);

                identities.push(json!({
                    "id": item.id,
                    "title": item.title,
                    "reprompt": reprompt,
                    "fullName": full_name,
                    "firstName": first_name,
                    "lastName": last_name,
                    "company": company,
                    "email": email,
                    "phone": phone,
                    "address": address,
                }));
            }
            _ => {}
        }
    }

    Ok(json!({ "cards": cards, "identities": identities }))
}

pub(super) fn rpc_check_login_save(core: &AppCore, params: &Value) -> Result<Value, String> {
    if core.session_get_state().status != AuthStatus::Unlocked {
        return Ok(json!({ "shouldPrompt": false, "reason": "locked" }));
    }
    let raw_url = params
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing url parameter".to_string())?;
    let username = params
        .get("username")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let password = params
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if password.is_empty() {
        return Ok(json!({ "shouldPrompt": false, "reason": "empty_password" }));
    }

    let Some((target_url, target_host)) = parse_url_host(raw_url) else {
        return Ok(json!({ "shouldPrompt": false, "reason": "invalid_url" }));
    };
    let custom_equiv = core
        .app_settings_get()
        .map(|s| s.all_equivalent_domain_groups())
        .unwrap_or_default();

    let summaries = core
        .item_list(ItemFilter {
            trashed: Some(false),
            archived: Some(false),
            ..Default::default()
        })
        .map_err(|e| e.to_string())?;

    let mut matched_same_domain: Vec<(String, String, Option<String>, Option<String>)> = Vec::new();
    for sum in summaries {
        if sum.category != ItemCategory::Login && sum.category != ItemCategory::Password {
            continue;
        }
        let Ok(Some(item)) = core.item_get(&sum.id) else {
            continue;
        };
        if !item_matches_url(&item, raw_url, &target_url, &target_host, &custom_equiv) {
            continue;
        }
        let (u, p, _) = extract_credentials(&item);
        if let (Some(existing_u), Some(existing_p)) = (u.as_deref(), p.as_deref()) {
            let user_same = if username.is_empty() {
                false
            } else {
                existing_u.trim().eq_ignore_ascii_case(username)
            };
            if user_same && existing_p == password {
                return Ok(json!({
                    "shouldPrompt": false,
                    "reason": "already_saved",
                    "itemId": item.id,
                }));
            }
            if user_same && existing_p != password {
                return Ok(json!({
                    "shouldPrompt": true,
                    "mode": "update",
                    "itemId": item.id,
                    "title": item.title,
                    "existingUsername": existing_u,
                    "suggestedTitle": extract_domain(raw_url),
                }));
            }
        }
        matched_same_domain.push((item.id, item.title, u, p));
    }

    // Also handle password-only change forms where username wasn't present on the page
    if username.is_empty() && matched_same_domain.len() == 1 {
        let (id, title, existing_u, existing_p) = &matched_same_domain[0];
        if existing_p.as_deref() == Some(password) {
            return Ok(json!({
                "shouldPrompt": false,
                "reason": "already_saved",
                "itemId": id,
            }));
        }
        return Ok(json!({
            "shouldPrompt": true,
            "mode": "update",
            "itemId": id,
            "title": title,
            "existingUsername": existing_u,
            "suggestedTitle": extract_domain(raw_url),
        }));
    }

    Ok(json!({
        "shouldPrompt": true,
        "mode": "create",
        "suggestedTitle": extract_domain(raw_url),
        "existingCount": matched_same_domain.len(),
    }))
}

pub(super) fn upsert_section_field(
    sections: &mut Vec<ItemSection>,
    purpose: FieldPurpose,
    label: &str,
    field_type: FieldType,
    sensitive: bool,
    value: &str,
) {
    for sec in sections.iter_mut() {
        if let Some(f) = sec.fields.iter_mut().find(|f| f.purpose == Some(purpose)) {
            f.value = value.to_string();
            return;
        }
    }
    if sections.is_empty() {
        sections.push(ItemSection {
            id: format!("sec-{}", new_uuid()),
            title: "登录信息".to_string(),
            fields: Vec::new(),
        });
    }
    sections[0].fields.push(ItemField {
        id: format!("f-{}", new_uuid()),
        label: label.to_string(),
        field_type,
        value: value.to_string(),
        sensitive,
        copyable: true,
        purpose: Some(purpose),
        linked_id: None,
    });
}

pub(super) async fn rpc_save_or_update_login(
    app: &AppHandle,
    core: &Arc<AppCore>,
    params: &Value,
) -> Result<Value, String> {
    require_unlocked(core)?;

    let raw_url = params
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing url parameter".to_string())?;
    let username = params
        .get("username")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let password = params
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let title_param = params
        .get("title")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let item_id = params
        .get("itemId")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let host = extract_domain(raw_url);
    let normalized_url = if raw_url.contains("://") {
        Url::parse(raw_url)
            .map(|u| format!("{}://{}", u.scheme(), u.host_str().unwrap_or(&host)))
            .unwrap_or_else(|_| raw_url.to_string())
    } else {
        format!("https://{host}")
    };

    if let Some(id) = item_id {
        let existing = core
            .item_get(id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Item not found: {id}"))?;
        let mut draft = existing.to_draft();
        if let Some(t) = title_param {
            draft.title = t;
        }
        if !username.is_empty() {
            upsert_section_field(
                &mut draft.sections,
                FieldPurpose::Username,
                "用户名",
                FieldType::Text,
                false,
                &username,
            );
        }
        if !password.is_empty() {
            upsert_section_field(
                &mut draft.sections,
                FieldPurpose::Password,
                "密码",
                FieldType::Password,
                true,
                &password,
            );
        }
        if let Some((target_url, target_host)) = parse_url_host(raw_url) {
            let custom_equiv = core
                .app_settings_get()
                .map(|s| s.all_equivalent_domain_groups())
                .unwrap_or_default();
            let already_has_url = draft.urls.iter().any(|u| {
                url_matches_target(
                    &u.uri,
                    u.match_rule,
                    raw_url,
                    &target_url,
                    &target_host,
                    &custom_equiv,
                )
            });
            if !already_has_url {
                draft.urls.push(ItemUrl {
                    id: format!("u-{}", new_uuid()),
                    uri: normalized_url,
                    label: None,
                    match_rule: UrlMatchRule::Domain,
                });
            }
        }
        let saved = core
            .item_update(&existing.id, draft)
            .await
            .map_err(|e| e.to_string())?;
        emit_data_changed(app, false, vec![saved.id.clone()], Vec::new());
        emit_sync_status_and_poke(app, core);
        return Ok(json!({
            "action": "updated",
            "itemId": saved.id,
            "title": saved.title,
        }));
    }

    if username.is_empty() && password.is_empty() {
        return Err("Username and password cannot both be empty".to_string());
    }

    let title = title_param.unwrap_or_else(|| {
        if host.is_empty() {
            "新登录条目".to_string()
        } else {
            host.clone()
        }
    });

    let mut fields = Vec::new();
    if !username.is_empty() {
        fields.push(ItemField {
            id: format!("f-user-{}", new_uuid()),
            label: "用户名".to_string(),
            field_type: FieldType::Text,
            value: username,
            sensitive: false,
            copyable: true,
            purpose: Some(FieldPurpose::Username),
            linked_id: None,
        });
    }
    if !password.is_empty() {
        fields.push(ItemField {
            id: format!("f-pass-{}", new_uuid()),
            label: "密码".to_string(),
            field_type: FieldType::Password,
            value: password,
            sensitive: true,
            copyable: true,
            purpose: Some(FieldPurpose::Password),
            linked_id: None,
        });
    }

    let draft = ItemDraft {
        id: None,
        vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
        title,
        favorite: false,
        category: ItemCategory::Login,
        subtitle: None,
        icon: if host.is_empty() {
            None
        } else {
            Some(ItemIcon::Domain { host })
        },
        tags: Vec::new(),
        urls: vec![ItemUrl {
            id: format!("u-{}", new_uuid()),
            uri: normalized_url,
            label: None,
            match_rule: UrlMatchRule::Domain,
        }],
        sections: vec![ItemSection {
            id: format!("sec-{}", new_uuid()),
            title: "登录信息".to_string(),
            fields,
        }],
        passkeys: Vec::new(),
        notes: String::new(),
        password_history: Vec::new(),
        watchtower: WatchtowerFlags::default(),
        archived: false,
        reprompt: false,
        ..Default::default()
    };

    let saved = core
        .item_create(draft)
        .await
        .map_err(|e| e.to_string())?;
    emit_data_changed(app, false, vec![saved.id.clone()], Vec::new());
    emit_sync_status_and_poke(app, core);
    Ok(json!({
        "action": "created",
        "itemId": saved.id,
        "title": saved.title,
    }))
}

pub(super) fn rpc_check_sso_save(core: &AppCore, params: &Value) -> Result<Value, String> {
    if core.session_get_state().status != AuthStatus::Unlocked {
        return Ok(json!({ "shouldPrompt": false, "reason": "locked" }));
    }
    let raw_url = params
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing url parameter".to_string())?;
    let provider = params
        .get("provider")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing provider parameter".to_string())?;

    let Some((target_url, target_host)) = parse_url_host(raw_url) else {
        return Ok(json!({ "shouldPrompt": false, "reason": "invalid_url" }));
    };

    let settings = core.app_settings_get().unwrap_or_default();
    if is_domain_autofill_disabled(&target_host, &settings.disabled_autofill_domains) {
        return Ok(json!({ "shouldPrompt": false, "reason": "site_disabled" }));
    }

    let summaries = core
        .item_list(ItemFilter {
            trashed: Some(false),
            archived: Some(false),
            ..Default::default()
        })
        .map_err(|e| e.to_string())?;

    let mut attach_candidate: Option<(String, String, Option<String>)> = None;
    for sum in summaries {
        if sum.category != ItemCategory::Login
            && sum.category != ItemCategory::Password
            && sum.category != ItemCategory::Passkey
        {
            continue;
        }
        let Ok(Some(item)) = core.item_get(&sum.id) else {
            continue;
        };
        if !item_matches_url(
            &item,
            raw_url,
            &target_url,
            &target_host,
            &settings.all_equivalent_domain_groups(),
        ) {
            continue;
        }
        if let Some(ref existing_sso) = item.payload.sso_provider {
            if existing_sso.trim().eq_ignore_ascii_case(provider) {
                return Ok(json!({
                    "shouldPrompt": false,
                    "reason": "already_saved",
                    "itemId": item.id,
                }));
            }
        } else if attach_candidate.is_none() && sum.category == ItemCategory::Login {
            let (u, _, _) = extract_credentials(&item);
            attach_candidate = Some((item.id, item.title, u));
        }
    }

    if let Some((item_id, title, existing_u)) = attach_candidate {
        return Ok(json!({
            "shouldPrompt": true,
            "mode": "attach",
            "itemId": item_id,
            "title": title,
            "existingUsername": existing_u,
            "provider": provider,
            "suggestedTitle": extract_domain(raw_url),
        }));
    }

    Ok(json!({
        "shouldPrompt": true,
        "mode": "create",
        "provider": provider,
        "suggestedTitle": extract_domain(raw_url),
    }))
}

pub(super) async fn rpc_save_sso_login(
    app: &AppHandle,
    core: &Arc<AppCore>,
    params: &Value,
) -> Result<Value, String> {
    require_unlocked(core)?;

    let raw_url = params
        .get("url")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing url parameter".to_string())?;
    let provider = params
        .get("provider")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing provider parameter".to_string())?
        .to_string();
    let username = params
        .get("username")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let title_param = params
        .get("title")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let item_id = params
        .get("itemId")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let host = extract_domain(raw_url);
    let normalized_url = if raw_url.contains("://") {
        Url::parse(raw_url)
            .map(|u| format!("{}://{}", u.scheme(), u.host_str().unwrap_or(&host)))
            .unwrap_or_else(|_| raw_url.to_string())
    } else {
        format!("https://{host}")
    };

    if let Some(id) = item_id {
        let existing = core
            .item_get(id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Item not found: {id}"))?;
        let mut draft = existing.to_draft();
        draft.sso_provider = Some(provider.clone());
        if let Some(t) = title_param {
            draft.title = t;
        }
        if !username.is_empty() {
            upsert_section_field(
                &mut draft.sections,
                FieldPurpose::Username,
                "用户名",
                FieldType::Text,
                false,
                &username,
            );
        }
        if let Some((target_url, target_host)) = parse_url_host(raw_url) {
            let custom_equiv = core
                .app_settings_get()
                .map(|s| s.all_equivalent_domain_groups())
                .unwrap_or_default();
            let already_has_url = draft.urls.iter().any(|u| {
                url_matches_target(
                    &u.uri,
                    u.match_rule,
                    raw_url,
                    &target_url,
                    &target_host,
                    &custom_equiv,
                )
            });
            if !already_has_url {
                draft.urls.push(ItemUrl {
                    id: format!("u-{}", new_uuid()),
                    uri: normalized_url,
                    label: None,
                    match_rule: UrlMatchRule::Domain,
                });
            }
        }
        let saved = core
            .item_update(&existing.id, draft)
            .await
            .map_err(|e| e.to_string())?;
        emit_data_changed(app, false, vec![saved.id.clone()], Vec::new());
        emit_sync_status_and_poke(app, core);
        return Ok(json!({
            "action": "updated",
            "itemId": saved.id,
            "title": saved.title,
            "ssoProvider": provider,
        }));
    }

    let title = title_param.unwrap_or_else(|| {
        if host.is_empty() {
            format!("{provider} SSO")
        } else {
            host.clone()
        }
    });

    let mut fields = Vec::new();
    if !username.is_empty() {
        fields.push(ItemField {
            id: format!("f-user-{}", new_uuid()),
            label: "用户名".to_string(),
            field_type: FieldType::Text,
            value: username,
            sensitive: false,
            copyable: true,
            purpose: Some(FieldPurpose::Username),
            linked_id: None,
        });
    }

    let draft = ItemDraft {
        id: None,
        vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
        title,
        favorite: false,
        category: ItemCategory::Login,
        subtitle: None,
        icon: if host.is_empty() {
            None
        } else {
            Some(ItemIcon::Domain { host })
        },
        tags: Vec::new(),
        urls: vec![ItemUrl {
            id: format!("u-{}", new_uuid()),
            uri: normalized_url,
            label: None,
            match_rule: UrlMatchRule::Domain,
        }],
        sections: vec![ItemSection {
            id: format!("sec-{}", new_uuid()),
            title: "登录信息".to_string(),
            fields,
        }],
        passkeys: Vec::new(),
        notes: String::new(),
        password_history: Vec::new(),
        watchtower: WatchtowerFlags::default(),
        archived: false,
        reprompt: false,
        sso_provider: Some(provider.clone()),
        ..Default::default()
    };

    let saved = core
        .item_create(draft)
        .await
        .map_err(|e| e.to_string())?;
    emit_data_changed(app, false, vec![saved.id.clone()], Vec::new());
    emit_sync_status_and_poke(app, core);
    Ok(json!({
        "action": "created",
        "itemId": saved.id,
        "title": saved.title,
        "ssoProvider": provider,
    }))
}
