use super::*;
use super::autofill_rpc::{
    item_matches_url, parse_url_host, registrable_domain, url_matches_target,
};
use super::vault_rpc::extract_credentials;


fn extract_str_array(val: Option<&Value>) -> Vec<String> {
    val.and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|elem| {
                    elem.as_str()
                        .map(str::to_string)
                        .or_else(|| elem.get("id").and_then(|id| id.as_str()).map(str::to_string))
                })
                .collect()
        })
        .unwrap_or_default()
}

pub(super) fn passkey_eligible_for_get_request(
    pk: &keysmith_core::domain::PasskeyCredential,
    allow_ids: &[String],
) -> bool {
    if !allow_ids.is_empty() {
        passkey_matches_credential_list(pk, allow_ids)
    } else {
        pk.discoverable
    }
}

pub(super) fn rpc_passkey_list_for_rp(core: &AppCore, params: &Value) -> Result<Value, String> {
    let rp_id_raw = params
        .get("rpId")
        .and_then(|v| v.as_str())
        .map(normalize_rp_id)
        .unwrap_or_default();
    let rp_id_explicit = params
        .get("rpIdExplicit")
        .and_then(|v| v.as_bool())
        .unwrap_or(!rp_id_raw.is_empty());
    let origin = params
        .get("origin")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let tab_url = params
        .get("tabUrl")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");

    let resolved_rp_id = if rp_id_raw.is_empty() {
        parse_url_host(origin)
            .map(|(_, h)| normalize_rp_id(&h))
            .unwrap_or_default()
    } else {
        rp_id_raw
    };
    eprintln!(
        "[audit] passkey_list_for_rp rp_id={} origin={} tab_url={}",
        resolved_rp_id, origin, tab_url
    );

    let state = core.session_get_state();
    if state.status != AuthStatus::Unlocked {
        return Ok(json!({
            "locked": true,
            "signedOut": state.status == AuthStatus::Unauthenticated,
            "biometricEnabled": state.biometric_enabled,
            "rpId": resolved_rp_id,
            "excluded": false,
            "passkeys": [],
            "candidates": [],
        }));
    }

    let custom_equiv = core
        .app_settings_get()
        .map(|s| s.all_equivalent_domain_groups())
        .unwrap_or_default();

    if !origin.is_empty() && !rp_id_matches_origin_ext(&resolved_rp_id, origin, &custom_equiv) {
        return Err(format!("Passkey RP ID ({resolved_rp_id}) does not match origin ({origin})"));
    }

    let allow_ids = extract_str_array(params.get("allowCredentials"));
    let exclude_ids = extract_str_array(params.get("excludeCredentials"));

    let summaries = core
        .item_list(ItemFilter {
            trashed: Some(false),
            archived: Some(false),
            ..Default::default()
        })
        .map_err(|e| e.to_string())?;

    let parsed_origin = if origin.is_empty() {
        None
    } else {
        parse_url_host(origin)
    };
    let parsed_rp = if resolved_rp_id.is_empty() {
        None
    } else {
        parse_url_host(&resolved_rp_id)
    };

    let mut passkeys = Vec::new();
    let mut candidates = Vec::new();
    let mut excluded = false;

    for sum in summaries {
        if !sum.has_passkey
            && sum.category != ItemCategory::Login
            && sum.category != ItemCategory::Passkey
            && sum.category != ItemCategory::Password
        {
            continue;
        }
        let Ok(Some(item)) = core.item_get(&sum.id) else {
            continue;
        };

        let mut item_has_matching_rp_passkey = false;
        for pk in &item.payload.passkeys {
            if pk.private_key_pkcs8.trim().is_empty() {
                continue;
            }
            let pk_rp = normalize_rp_id(&pk.rp_id);
            let rp_matches = !pk_rp.is_empty()
                && (pk_rp == resolved_rp_id
                    || domains_are_equivalent(&pk_rp, &resolved_rp_id, &custom_equiv)
                    || (!rp_id_explicit
                        && !origin.is_empty()
                        && rp_id_matches_origin_ext(&pk_rp, origin, &custom_equiv)));
            if !rp_matches {
                continue;
            }
            item_has_matching_rp_passkey = true;
            if !exclude_ids.is_empty() && passkey_matches_credential_list(pk, &exclude_ids) {
                excluded = true;
            }
            if !passkey_eligible_for_get_request(pk, &allow_ids) {
                continue;
            }
            passkeys.push(json!({
                "itemId": item.id,
                "itemTitle": item.title,
                "credentialId": pk.credential_id,
                "rpId": pk_rp,
                "rpName": pk.rp_name,
                "userName": pk.user_name,
                "userDisplayName": pk.user_display_name,
                "discoverable": pk.discoverable,
                "createdAt": pk.created_at,
                "lastUsedAt": pk.last_used_at,
                "reprompt": item.payload.reprompt,
            }));
        }

        if matches!(item.payload.category, ItemCategory::Login | ItemCategory::Passkey) {
            let matches_origin = parsed_origin
                .as_ref()
                .map(|(orig_url, orig_host)| {
                    item_matches_url(&item, origin, orig_url, orig_host, &custom_equiv)
                })
                .unwrap_or(false)
                || parsed_rp
                    .as_ref()
                    .map(|(rp_url, rp_host)| {
                        item_matches_url(&item, &resolved_rp_id, rp_url, rp_host, &custom_equiv)
                    })
                    .unwrap_or(false)
                || item_has_matching_rp_passkey;
            if matches_origin {
                let (username, _, _) = extract_credentials(&item);
                candidates.push(json!({
                    "itemId": item.id,
                    "title": item.title,
                    "username": username,
                    "passkeyCount": item.payload.passkeys.len(),
                    "favorite": item.favorite,
                    "reprompt": item.payload.reprompt,
                }));
            }
        }
    }

    candidates.sort_by_key(|c| !c.get("favorite").and_then(|v| v.as_bool()).unwrap_or(false));

    Ok(json!({
        "locked": false,
        "rpId": resolved_rp_id,
        "excluded": excluded,
        "passkeys": passkeys,
        "candidates": candidates,
    }))
}

pub(super) fn validate_passkey_origin_and_tab(
    origin: &str,
    tab_url: &str,
    cross_origin: bool,
) -> Result<(), String> {
    let parsed_orig = Url::parse(origin)
        .map_err(|_| format!("Invalid Passkey origin: {origin}"))?;
    if !matches!(parsed_orig.scheme(), "http" | "https") {
        return Err(format!("Unsupported Passkey origin scheme: {origin}"));
    }
    if !cross_origin && !tab_url.is_empty() {
        if let Ok(parsed_tab) = Url::parse(tab_url) {
            if matches!(parsed_tab.scheme(), "http" | "https")
                && parsed_tab.origin().ascii_serialization()
                    != parsed_orig.origin().ascii_serialization()
            {
                return Err(format!(
                    "Non-cross-origin Passkey tab origin ({}) does not match frame origin ({origin})",
                    parsed_tab.origin().ascii_serialization()
                ));
            }
        }
    }
    Ok(())
}

pub(super) async fn rpc_passkey_create(
    app: &AppHandle,
    core: &Arc<AppCore>,
    params: &Value,
) -> Result<Value, String> {
    require_unlocked(core)?;

    let origin = params
        .get("origin")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing origin parameter".to_string())?
        .to_string();
    let tab_url = params
        .get("tabUrl")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let options = params
        .get("options")
        .ok_or_else(|| "Missing WebAuthn options parameter".to_string())?;
    let cross_origin_flag = params
        .get("crossOrigin")
        .and_then(|v| v.as_bool())
        .or_else(|| options.get("crossOrigin").and_then(|v| v.as_bool()))
        .unwrap_or(false);
    validate_passkey_origin_and_tab(&origin, tab_url, cross_origin_flag)?;

    let rp_id = options
        .get("rp")
        .and_then(|r| r.get("id"))
        .and_then(|v| v.as_str())
        .map(normalize_rp_id)
        .filter(|s| !s.is_empty())
        .or_else(|| parse_url_host(&origin).map(|(_, h)| normalize_rp_id(&h)))
        .ok_or_else(|| "Unable to resolve WebAuthn RP ID".to_string())?;
    eprintln!(
        "[audit] passkey_create rp_id={} origin={} tab_url={}",
        rp_id, origin, tab_url
    );

    let custom_equiv = core
        .app_settings_get()
        .map(|s| s.all_equivalent_domain_groups())
        .unwrap_or_default();

    if !rp_id_matches_origin_ext(&rp_id, &origin, &custom_equiv) {
        return Err(format!("Passkey RP ID ({rp_id}) does not match origin ({origin})"));
    }

    let exclude_ids = extract_str_array(options.get("excludeCredentials"));
    if !exclude_ids.is_empty() {
        let existing_items = core
            .item_list(ItemFilter {
                passkey_only: Some(true),
                trashed: Some(false),
                archived: Some(false),
                ..Default::default()
            })
            .map_err(|e| e.to_string())?;
        for sum in existing_items {
            if let Ok(Some(item)) = core.item_get(&sum.id) {
                if item.payload.passkeys.iter().any(|pk| {
                    normalize_rp_id(&pk.rp_id) == rp_id
                        && passkey_matches_credential_list(pk, &exclude_ids)
                }) {
                    return Ok(json!({
                        "handled": true,
                        "errorName": "InvalidStateError",
                        "error": "A passkey for this account is already registered in Keysmith",
                    }));
                }
            }
        }
    }

    let rp_name = options
        .get("rp")
        .and_then(|r| r.get("name"))
        .and_then(|v| v.as_str())
        .unwrap_or(&rp_id)
        .to_string();
    let user = options
        .get("user")
        .ok_or_else(|| "Missing WebAuthn user field".to_string())?;
    let user_id_b64u = user
        .get("id")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let raw_user_name = user
        .get("name")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let raw_user_display = user
        .get("displayName")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let user_name = raw_user_name
        .or(raw_user_display)
        .unwrap_or("Passkey User")
        .to_string();
    let user_display_name = raw_user_display.unwrap_or(&user_name).to_string();
    let challenge_b64u = options
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing WebAuthn challenge".to_string())?
        .to_string();

    let pub_key_cred_params: Vec<i32> = options
        .get("pubKeyCredParams")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|p| {
                    p.get("alg").and_then(|a| {
                        a.as_i64()
                            .map(|n| n as i32)
                            .or_else(|| a.as_str().and_then(|s| s.trim().parse::<i32>().ok()))
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    let discoverable = options
        .get("authenticatorSelection")
        .and_then(|s| s.get("residentKey").or_else(|| s.get("requireResidentKey")))
        .map(|v| match v {
            Value::Bool(b) => *b,
            Value::String(s) => s != "discouraged",
            _ => true,
        })
        .unwrap_or(true);
    let authenticator_attachment = options
        .get("authenticatorSelection")
        .and_then(|s| s.get("authenticatorAttachment"))
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let cross_origin = cross_origin_flag;

    let prf_ext_in = options.get("extensions").and_then(|e| e.get("prf"));
    let prf_requested = prf_ext_in.is_some();
    let prf_eval_first_b64u = prf_ext_in
        .and_then(|p| p.get("eval"))
        .and_then(|ev| ev.get("first"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let prf_eval_second_b64u = prf_ext_in
        .and_then(|p| p.get("eval"))
        .and_then(|ev| ev.get("second"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let created = create_passkey_credential(&PasskeyCreateParams {
        origin: origin.clone(),
        rp_id: rp_id.clone(),
        rp_name: rp_name.clone(),
        user_id_b64u,
        user_name: user_name.clone(),
        user_display_name,
        challenge_b64u,
        pub_key_cred_params,
        discoverable,
        cross_origin,
        authenticator_attachment,
        prf_requested,
        prf_eval_first_b64u,
        prf_eval_second_b64u,
        custom_equivalent_domains: custom_equiv.clone(),
    })
    .map_err(|e| e.to_string())?;

    let target_item_id = params
        .get("itemId")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let saved = if let Some(item_id) = target_item_id {
        let existing = core
            .item_get(item_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("Target item not found: {item_id}"))?;
        let mut draft = existing.to_draft();
        draft.passkeys.push(created.credential);
        if let Some((orig_url, orig_host)) = parse_url_host(&origin) {
            let has_url = draft.urls.iter().any(|u| {
                url_matches_target(
                    &u.uri,
                    u.match_rule,
                    &origin,
                    &orig_url,
                    &orig_host,
                    &custom_equiv,
                )
            });
            if !has_url {
                draft.urls.push(ItemUrl {
                    id: format!("u-{}", new_uuid()),
                    uri: origin.clone(),
                    label: None,
                    match_rule: UrlMatchRule::Domain,
                });
            }
        }
        core.item_update(&existing.id, draft)
            .await
            .map_err(|e| e.to_string())?
    } else {
        let title = params
            .get("title")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                if !rp_name.trim().is_empty() && rp_name != rp_id {
                    rp_name.clone()
                } else {
                    rp_id.clone()
                }
            });
        let draft = ItemDraft {
            id: None,
            vault_id: DEFAULT_PERSONAL_VAULT_ID.to_string(),
            title,
            favorite: false,
            category: ItemCategory::Login,
            subtitle: None,
            icon: Some(ItemIcon::Domain {
                host: rp_id.clone(),
            }),
            tags: Vec::new(),
            urls: vec![ItemUrl {
                id: format!("u-{}", new_uuid()),
                uri: origin.clone(),
                label: None,
                match_rule: UrlMatchRule::Domain,
            }],
            sections: vec![ItemSection {
                id: format!("sec-{}", new_uuid()),
                title: "登录信息".to_string(),
                fields: vec![ItemField {
                    id: format!("f-user-{}", new_uuid()),
                    label: "用户名".to_string(),
                    field_type: FieldType::Text,
                    value: user_name,
                    sensitive: false,
                    copyable: true,
                    purpose: Some(FieldPurpose::Username),
                    linked_id: None,
                }],
            }],
            passkeys: vec![created.credential],
            notes: String::new(),
            password_history: Vec::new(),
            watchtower: WatchtowerFlags::default(),
            archived: false,
            reprompt: false,
            ..Default::default()
        };
        core.item_create(draft).await.map_err(|e| e.to_string())?
    };

    emit_data_changed(app, false, vec![saved.id.clone()], Vec::new());
    emit_sync_status_and_poke(app, core);

    Ok(json!({
        "handled": true,
        "itemId": saved.id,
        "title": saved.title,
        "credential": created.response_json,
    }))
}

pub(super) async fn rpc_passkey_assert(
    app: &AppHandle,
    core: &Arc<AppCore>,
    params: &Value,
) -> Result<Value, String> {
    require_unlocked(core)?;

    let origin = params
        .get("origin")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing origin parameter".to_string())?
        .to_string();
    let tab_url = params
        .get("tabUrl")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .unwrap_or("");
    let item_id = params
        .get("itemId")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing itemId parameter".to_string())?;
    let credential_id = params
        .get("credentialId")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Missing credentialId parameter".to_string())?;
    let options = params
        .get("options")
        .ok_or_else(|| "Missing WebAuthn options parameter".to_string())?;
    let challenge_b64u = options
        .get("challenge")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "Missing WebAuthn challenge".to_string())?
        .to_string();

    let item = core
        .item_get(item_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("Item not found: {item_id}"))?;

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
            return Err("This passkey requires master password reprompt".to_string());
        }
    }

    let pk_idx = item
        .payload
        .passkeys
        .iter()
        .position(|pk| {
            pk.credential_id == credential_id
                || passkey_matches_credential_list(pk, &[credential_id.to_string()])
        })
        .ok_or_else(|| "Matching passkey credential not found".to_string())?;

    let pk = &item.payload.passkeys[pk_idx];
    let rp_id_explicit = options
        .get("rpIdExplicit")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);
    let rp_id = if rp_id_explicit {
        options
            .get("rpId")
            .and_then(|v| v.as_str())
            .map(normalize_rp_id)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| normalize_rp_id(&pk.rp_id))
    } else {
        normalize_rp_id(&pk.rp_id)
    };
    let cross_origin = params
        .get("crossOrigin")
        .and_then(|v| v.as_bool())
        .or_else(|| options.get("crossOrigin").and_then(|v| v.as_bool()))
        .unwrap_or(false);
    validate_passkey_origin_and_tab(&origin, tab_url, cross_origin)?;
    eprintln!(
        "[audit] passkey_assert rp_id={} origin={} tab_url={}",
        rp_id, origin, tab_url
    );

    let custom_equiv = core
        .app_settings_get()
        .map(|s| s.all_equivalent_domain_groups())
        .unwrap_or_default();

    let prf_ext_in = options.get("extensions").and_then(|e| e.get("prf"));
    let cred_b64u_id = keysmith_core::passkey::decode_credential_id_bytes(&pk.credential_id)
        .ok()
        .map(|b| keysmith_core::passkey::encode_b64u(&b))
        .unwrap_or_default();
    let eval_source = prf_ext_in
        .and_then(|p| p.get("evalByCredential"))
        .and_then(|m| m.get(&cred_b64u_id).or_else(|| m.get(&pk.credential_id)))
        .or_else(|| prf_ext_in.and_then(|p| p.get("eval")));
    let prf_eval_first_b64u = eval_source
        .and_then(|ev| ev.get("first"))
        .and_then(|v| v.as_str())
        .map(str::to_string);
    let prf_eval_second_b64u = eval_source
        .and_then(|ev| ev.get("second"))
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let (next_sign_count, response_json) = assert_passkey_credential(
        pk,
        &PasskeyAssertParams {
            origin,
            rp_id,
            challenge_b64u,
            cross_origin,
            prf_eval_first_b64u,
            prf_eval_second_b64u,
            custom_equivalent_domains: custom_equiv,
        },
    )
    .map_err(|e| e.to_string())?;

    let mut draft = item.to_draft();
    if let Some(target_pk) = draft.passkeys.get_mut(pk_idx) {
        target_pk.sign_count = next_sign_count;
        target_pk.last_used_at = Some(now_rfc3339());
    }

    if let Ok(updated) = core.item_update(&item.id, draft).await {
        emit_data_changed(app, false, vec![updated.id], Vec::new());
        emit_sync_status_and_poke(app, core);
    }

    Ok(json!({
        "handled": true,
        "credential": response_json,
    }))
}


pub(super) fn rpc_passkey_match(core: &AppCore, params: &Value) -> Result<Value, String> {
    let rp_id = params
        .get("rpId")
        .and_then(|v| v.as_str())
        .or_else(|| {
            params
                .get("options")
                .and_then(|o| o.get("rpId").or_else(|| o.get("rp").and_then(|r| r.get("id"))))
                .and_then(|v| v.as_str())
        })
        .unwrap_or("")
        .to_string();

    let resolved_rp_id = if rp_id.is_empty() {
        params
            .get("origin")
            .and_then(|v| v.as_str())
            .and_then(|o| parse_url_host(o).map(|(_, h)| h))
            .unwrap_or_default()
    } else {
        rp_id
    };

    if resolved_rp_id.is_empty() {
        return Ok(json!({ "handled": false, "fallback": true }));
    }

    let Ok(items) = core.item_list(ItemFilter {
        passkey_only: Some(true),
        trashed: Some(false),
        archived: Some(false),
        ..Default::default()
    }) else {
        return Ok(json!({ "handled": false, "fallback": true }));
    };

    let custom_equiv = core
        .app_settings_get()
        .map(|s| s.all_equivalent_domain_groups())
        .unwrap_or_default();

    let mut matched_count = 0usize;
    for sum in items {
        if let Ok(Some(detail)) = core.item_get(&sum.id) {
            for pk in &detail.payload.passkeys {
                if pk.rp_id.eq_ignore_ascii_case(&resolved_rp_id)
                    || registrable_domain(&pk.rp_id.to_ascii_lowercase())
                        == registrable_domain(&resolved_rp_id.to_ascii_lowercase())
                    || domains_are_equivalent(&pk.rp_id, &resolved_rp_id, &custom_equiv)
                {
                    matched_count += 1;
                }
            }
        }
    }

    Ok(json!({
        "handled": false,
        "fallback": true,
        "matchedCount": matched_count,
    }))
}
