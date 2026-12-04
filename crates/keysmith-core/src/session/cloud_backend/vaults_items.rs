use super::*;

impl CloudBackend {
    // --- Vaults ---

    pub async fn vault_create(
        &self,
        name: &str,
        color: Option<&str>,
        icon: Option<&str>,
    ) -> Result<Vault, CoreError> {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Validation("保险库名称不能为空".to_string()));
        }
        let color_str = color.unwrap_or("#0572EC");
        let icon_str = icon.unwrap_or("folder");

        let (mut account, name_enc) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let enc = encode_vault_name(trimmed, icon_str, color_str, &cloud.usk)?;
            (acc, enc)
        };

        let mut id = new_uuid();
        let mut revision_date = Utc::now().to_rfc3339();
        let mut dirty_op = Some("create".to_string());
        let mut synced_remotely = false;

        if self.is_auto_sync_enabled() && self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let name_enc_clone = name_enc.clone();
            if let Err(e) = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let name_enc = name_enc_clone.clone();
                    async move { client.create_folder(&server_url, &tok, &name_enc).await }
                })
                .await
                .map(|remote| {
                    id = remote.id;
                    if let Some(rev) = remote.revision_date {
                        revision_date = rev;
                    }
                    dirty_op = None;
                    synced_remotely = true;
                })
            {
                eprintln!("[keysmith sync] immediate vault_create push failed: {e}");
            }
        }

        self.storage.upsert_vault(&StoredVault {
            id: id.clone(),
            account_id: account.id.clone(),
            name_enc,
            revision_date,
            dirty_op,
            is_organization: false,
            organization_id: None,
        })?;

        let vault = Vault {
            id,
            name: trimmed.to_string(),
            icon: icon_str.to_string(),
            color: color_str.to_string(),
            is_default: false,
            is_organization: false,
            travel_safe: false,
            item_count: 0,
        };

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.working.vaults.push(vault.clone());
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(vault)
    }

    pub async fn vault_rename(&self, id: &str, name: &str) -> Result<Vault, CoreError> {
        if id == DEFAULT_PERSONAL_VAULT_ID {
            return Err(CoreError::Validation("默认保险库不支持重命名".to_string()));
        }
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Validation("保险库名称不能为空".to_string()));
        }

        let (mut account, mut target, name_enc) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let found = unlocked
                .working
                .vaults
                .iter()
                .find(|v| v.id == id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("保险库不存在".to_string()))?;
            if found.is_organization {
                return Err(CoreError::Validation("组织集合不支持客户端重命名".to_string()));
            }
            let enc = encode_vault_meta(
                trimmed,
                &found.icon,
                &found.color,
                found.travel_safe,
                &cloud.usk,
            )?;
            (acc, found, enc)
        };

        target.name = trimmed.to_string();
        let mut revision_date = Utc::now().to_rfc3339();
        let mut dirty_op = Some("update".to_string());
        let mut synced_remotely = false;

        if self.is_auto_sync_enabled() && self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            let name_enc_clone = name_enc.clone();
            if let Err(e) = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let id = id_owned.clone();
                    let name_enc = name_enc_clone.clone();
                    async move { client.update_folder(&server_url, &tok, &id, &name_enc).await }
                })
                .await
                .map(|remote| {
                    if let Some(rev) = remote.revision_date {
                        revision_date = rev;
                    }
                    dirty_op = None;
                    synced_remotely = true;
                })
            {
                eprintln!("[keysmith sync] immediate vault_rename push failed: {e}");
            }
        }

        self.storage.upsert_vault(&StoredVault {
            id: id.to_string(),
            account_id: account.id.clone(),
            name_enc,
            revision_date,
            dirty_op,
            is_organization: false,
            organization_id: None,
        })?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Some(v) = unlocked.working.vaults.iter_mut().find(|v| v.id == id) {
                v.name = target.name.clone();
                target = v.clone();
            }
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(target)
    }

    pub async fn vault_set_travel_safe(
        &self,
        id: &str,
        travel_safe: bool,
    ) -> Result<Vault, CoreError> {
        let (mut account, mut target, name_enc_opt) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let found = unlocked
                .working
                .vaults
                .iter()
                .find(|v| v.id == id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("保险库不存在".to_string()))?;
            let enc = if !found.is_default && !found.is_organization {
                Some(encode_vault_meta(
                    &found.name,
                    &found.icon,
                    &found.color,
                    travel_safe,
                    &cloud.usk,
                )?)
            } else {
                None
            };
            (acc, found, enc)
        };

        target.travel_safe = travel_safe;
        let mut synced_remotely = false;

        if id == DEFAULT_PERSONAL_VAULT_ID {
            self.storage.set_app_setting(
                &format!("personal_travel_safe:{}", account.id),
                if travel_safe { "true" } else { "false" },
            )?;
        } else {
            self.storage.set_app_setting(
                &format!("vault_travel_safe:{}:{}", account.id, id),
                if travel_safe { "true" } else { "false" },
            )?;
            if let Some(name_enc) = name_enc_opt {
                let mut revision_date = Utc::now().to_rfc3339();
                let mut dirty_op = Some("update".to_string());
                if self.is_auto_sync_enabled() && self.has_online_session() {
                    let client = self.client.clone();
                    let server_url = account.server_url.clone();
                    let id_owned = id.to_string();
                    let name_enc_clone = name_enc.clone();
                    if let Err(e) = self
                        .with_fresh_token(&mut account, move |tok| {
                            let client = client.clone();
                            let server_url = server_url.clone();
                            let id = id_owned.clone();
                            let name_enc = name_enc_clone.clone();
                            async move {
                                client.update_folder(&server_url, &tok, &id, &name_enc).await
                            }
                        })
                        .await
                        .map(|remote| {
                            if let Some(rev) = remote.revision_date {
                                revision_date = rev;
                            }
                            dirty_op = None;
                            synced_remotely = true;
                        })
                    {
                        eprintln!(
                            "[keysmith sync] immediate vault_set_travel_safe push failed: {e}"
                        );
                    }
                }
                self.storage.upsert_vault(&StoredVault {
                    id: id.to_string(),
                    account_id: account.id.clone(),
                    name_enc,
                    revision_date,
                    dirty_op,
                    is_organization: false,
                    organization_id: None,
                })?;
            }
        }

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Some(v) = unlocked.working.vaults.iter_mut().find(|v| v.id == id) {
                v.travel_safe = travel_safe;
                target = v.clone();
            }
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(target)
    }

    pub async fn vault_delete(&self, id: &str) -> Result<(), CoreError> {
        if id == DEFAULT_PERSONAL_VAULT_ID {
            return Err(CoreError::Validation("默认保险库不可删除".to_string()));
        }

        let (mut account, affected_ciphers) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let found = unlocked
                .working
                .vaults
                .iter()
                .find(|v| v.id == id)
                .ok_or_else(|| CoreError::NotFound("保险库不存在".to_string()))?;
            if found.is_organization {
                return Err(CoreError::Validation("组织集合不可在此删除".to_string()));
            }
            let affected: Vec<CipherDto> = cloud
                .ciphers
                .values()
                .filter(|c| c.folder_id.as_deref() == Some(id))
                .cloned()
                .collect();
            (acc, affected)
        };

        let mut deleted_remotely = false;
        if self.is_auto_sync_enabled() && self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            match self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let id = id_owned.clone();
                    async move { client.delete_folder(&server_url, &tok, &id).await }
                })
                .await
            {
                Ok(()) => {
                    deleted_remotely = true;
                }
                Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                    deleted_remotely = true;
                }
                Err(e) => {
                    eprintln!("[keysmith sync] immediate vault_delete push failed: {e}");
                }
            }
        }

        let cipher_dirty = if deleted_remotely { None } else { Some("update") };
        for mut c in affected_ciphers {
            c.folder_id = None;
            let _ = self.storage.upsert_cipher(&account.id, &c, cipher_dirty);
        }

        if deleted_remotely {
            self.storage.delete_vault_row(id)?;
        } else {
            self.storage.upsert_vault(&StoredVault {
                id: id.to_string(),
                account_id: account.id.clone(),
                name_enc: String::new(),
                revision_date: Utc::now().to_rfc3339(),
                dirty_op: Some("delete".to_string()),
                is_organization: false,
                organization_id: None,
            })?;
        }

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            unlocked.working.vaults.retain(|v| v.id != id);
            for item in unlocked.working.items.values_mut() {
                if item.vault_id == id {
                    item.vault_id = DEFAULT_PERSONAL_VAULT_ID.to_string();
                }
            }
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                for c in cloud.ciphers.values_mut() {
                    if c.folder_id.as_deref() == Some(id) {
                        c.folder_id = None;
                    }
                }
            }
            unlocked.working.recompute_vault_counts();
        }
        if deleted_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(())
    }

    // --- Items ---

    pub(super) fn preserve_local_fido2_if_stripped(local: &CipherDto, remote: &mut CipherDto) {
        let Some(local_creds) = local
            .login
            .as_ref()
            .map(|l| &l.fido2_credentials)
            .filter(|v| !v.is_empty())
        else {
            return;
        };
        let remote_empty = remote
            .login
            .as_ref()
            .map(|l| l.fido2_credentials.is_empty())
            .unwrap_or(true);
        if remote_empty {
            eprintln!(
                "[keysmith] warning: remote cipher {} omitted fido2Credentials; preserving {} local credential(s)",
                remote.id,
                local_creds.len()
            );
            let mut login = remote.login.take().unwrap_or_default();
            login.fido2_credentials = local_creds.clone();
            remote.login = Some(login);
        }
    }

    pub(super) fn server_stripped_ssh_key(
        local: &CipherDto,
        remote: &CipherDto,
        usk: &UserSymmetricKey,
    ) -> bool {
        if local.cipher_type != 5 {
            return false;
        }
        let has_non_empty = |s: Option<&str>, key: &UserSymmetricKey| {
            s.and_then(|enc| {
                if enc.trim().is_empty() {
                    None
                } else {
                    key.decrypt_string(enc).ok()
                }
            })
            .is_some_and(|plain| !plain.trim().is_empty())
        };
        let local_per_key = decrypt_cipher_key(local, usk);
        let local_eff = local_per_key.as_ref().unwrap_or(usk);
        let local_had_material = local
            .ssh_key
            .as_ref()
            .is_some_and(|s| {
                has_non_empty(s.private_key.as_deref(), local_eff)
                    || has_non_empty(s.public_key.as_deref(), local_eff)
            });
        if !local_had_material {
            return false;
        }
        let remote_per_key = decrypt_cipher_key(remote, usk);
        let remote_eff = remote_per_key.as_ref().unwrap_or(usk);
        let remote_has_material = remote
            .ssh_key
            .as_ref()
            .is_some_and(|s| {
                has_non_empty(s.private_key.as_deref(), remote_eff)
                    || has_non_empty(s.public_key.as_deref(), remote_eff)
            });
        !remote_has_material
    }

    pub(super) fn is_unsupported_cipher_type_err(err: &CoreError) -> bool {
        let lower = err.to_string().to_ascii_lowercase();
        !lower.contains("(401")
            && !lower.contains("(403")
            && !lower.contains("(404")
            && (lower.contains("(400")
                || lower.contains("(422")
                || lower.contains("invalid cipher type")
                || lower.contains("unsupported cipher"))
    }

    pub(super) fn item_detail_to_draft(item: &ItemDetail) -> ItemDraft {
        ItemDraft {
            id: Some(item.id.clone()),
            vault_id: item.vault_id.clone(),
            title: item.title.clone(),
            favorite: item.favorite,
            category: item.payload.category,
            subtitle: item.payload.subtitle.clone(),
            icon: item.payload.icon.clone(),
            tags: item.payload.tags.clone(),
            urls: item.payload.urls.clone(),
            sections: item.payload.sections.clone(),
            passkeys: item.payload.passkeys.clone(),
            notes: item.payload.notes.clone(),
            password_history: item.payload.password_history.clone(),
            watchtower: item.payload.watchtower,
            archived: item.payload.archived,
            reprompt: item.payload.reprompt,
            sso_provider: item.payload.sso_provider.clone(),
            linked_item_ids: item.payload.linked_item_ids.clone(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn resolve_remote_mutation_with_ssh_fallback(
        &self,
        account: &mut StoredAccount,
        draft: &ItemDraft,
        prev_item: Option<&ItemDetail>,
        local_cipher: CipherDto,
        local_item: ItemDetail,
        remote_result: Result<CipherDto, CoreError>,
        usk: &UserSymmetricKey,
        encrypted_for: &str,
        is_create: bool,
    ) -> Result<(CipherDto, ItemDetail, Option<&'static str>, bool), CoreError> {
        let default_dirty = if is_create { "create" } else { "update" };
        match remote_result {
            Ok(mut remote) => {
                Self::preserve_local_fido2_if_stripped(&local_cipher, &mut remote);
                if Self::server_stripped_ssh_key(&local_cipher, &remote, usk) {
                    eprintln!(
                        "[keysmith] warning: remote server stripped sshKey on cipher_type=5 ({}); falling back to Keysmith v1 envelope",
                        remote.id
                    );
                    let (env_cipher, env_item) = draft_to_keysmith_envelope_cipher(
                        &remote.id,
                        draft,
                        Some(&remote),
                        prev_item,
                        usk,
                    )?;
                    let client = self.client.clone();
                    let server_url = account.server_url.clone();
                    let remote_id = remote.id.clone();
                    let env_clone = env_cipher.clone();
                    let enc_for_owned = encrypted_for.to_string();
                    match self
                        .with_fresh_token(account, move |tok| {
                            let client = client.clone();
                            let server_url = server_url.clone();
                            let remote_id = remote_id.clone();
                            let env_cipher = env_clone.clone();
                            let enc_for = enc_for_owned.clone();
                            async move {
                                client
                                    .update_cipher(&server_url, &tok, &remote_id, &env_cipher, &enc_for)
                                    .await
                            }
                        })
                        .await
                    {
                        Ok(updated_remote) => {
                            let item = cipher_to_item(&updated_remote, usk).unwrap_or(env_item);
                            return Ok((updated_remote, item, None, true));
                        }
                        Err(err) => {
                            eprintln!(
                                "[keysmith] warning: sshKey fallback update failed, keeping local envelope pending sync: {err}"
                            );
                            return Ok((env_cipher, env_item, Some("update"), false));
                        }
                    }
                }
                let mut item = local_item;
                match cipher_to_item(&remote, usk) {
                    Ok(decoded) => item = decoded,
                    Err(_) => item.id = remote.id.clone(),
                }
                Ok((remote, item, None, true))
            }
            Err(err)
                if local_cipher.cipher_type == 5 && Self::is_unsupported_cipher_type_err(&err) =>
            {
                eprintln!(
                    "[keysmith] warning: remote rejected cipher_type=5 ({err}); retrying with Keysmith v1 envelope"
                );
                let prev_c = if is_create { None } else { Some(&local_cipher) };
                let (env_cipher, env_item) = draft_to_keysmith_envelope_cipher(
                    &local_cipher.id,
                    draft,
                    prev_c,
                    prev_item,
                    usk,
                )?;
                let client = self.client.clone();
                let server_url = account.server_url.clone();
                let env_clone = env_cipher.clone();
                let enc_for_owned = encrypted_for.to_string();
                let target_id = env_cipher.id.clone();
                let retry_res = self
                    .with_fresh_token(account, move |tok| {
                        let client = client.clone();
                        let server_url = server_url.clone();
                        let env_cipher = env_clone.clone();
                        let target_id = target_id.clone();
                        let enc_for = enc_for_owned.clone();
                        async move {
                            if is_create {
                                client
                                    .create_cipher(&server_url, &tok, &env_cipher, &enc_for)
                                    .await
                            } else {
                                client
                                    .update_cipher(&server_url, &tok, &target_id, &env_cipher, &enc_for)
                                    .await
                            }
                        }
                    })
                    .await;
                match retry_res {
                    Ok(updated_remote) => {
                        let item = cipher_to_item(&updated_remote, usk).unwrap_or(env_item);
                        Ok((updated_remote, item, None, true))
                    }
                    Err(e2) => {
                        eprintln!(
                            "[keysmith] warning: Keysmith v1 envelope fallback failed, queued offline {default_dirty}: {e2}"
                        );
                        Ok((env_cipher, env_item, Some(default_dirty), false))
                    }
                }
            }
            Err(err) => {
                eprintln!(
                    "[keysmith] remote {}_cipher failed, queued offline {default_dirty}: {err}",
                    if is_create { "create" } else { "update" }
                );
                Ok((local_cipher, local_item, Some(default_dirty), false))
            }
        }
    }

    pub async fn item_create(&self, draft: ItemDraft) -> Result<ItemDetail, CoreError> {
        let local_id = new_uuid();
        let (mut account, mut cipher, mut item, usk) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let (c, it) = draft_to_cipher(&local_id, &draft, None, None, &cloud.usk)?;
            (acc, c, it, cloud.usk.clone())
        };

        let mut dirty_op = Some("create");
        let mut synced_remotely = false;
        if self.is_auto_sync_enabled() && self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let cipher_clone = cipher.clone();
            let encrypted_for = account.id.clone();
            let res = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let cipher = cipher_clone.clone();
                    let encrypted_for = encrypted_for.clone();
                    async move {
                        client
                            .create_cipher(&server_url, &tok, &cipher, &encrypted_for)
                            .await
                    }
                })
                .await;
            let encrypted_for = account.id.clone();
            let (next_c, next_it, next_dirty, next_synced) = self
                .resolve_remote_mutation_with_ssh_fallback(
                    &mut account,
                    &draft,
                    None,
                    cipher,
                    item,
                    res,
                    &usk,
                    &encrypted_for,
                    true,
                )
                .await?;
            cipher = next_c;
            item = next_it;
            dirty_op = next_dirty;
            synced_remotely = next_synced;
        }

        self.storage.upsert_cipher(&account.id, &cipher, dirty_op)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.ciphers.insert(cipher.id.clone(), cipher);
            }
            unlocked.working.items.insert(item.id.clone(), item.clone());
            unlocked.working.recompute_vault_counts();
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(item)
    }

    pub async fn item_update(&self, id: &str, draft: ItemDraft) -> Result<ItemDetail, CoreError> {
        let (mut account, mut cipher, mut item, prev_item, was_offline_create, prev_revision_date, eff_usk) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let prev_item = unlocked
                .working
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?
                .clone();
            let prev_cipher = cloud.ciphers.get(id);
            let prev_rev = prev_cipher.and_then(|c| c.revision_date.clone());
            let eff_usk = prev_cipher
                .and_then(|c| c.organization_id.as_ref())
                .and_then(|oid| cloud.org_keys.get(oid))
                .unwrap_or(&cloud.usk);
            let (c, it) = draft_to_cipher(id, &draft, prev_cipher, Some(&prev_item), eff_usk)?;

            let pending_create = self
                .storage
                .list_ciphers(&acc.id)?
                .into_iter()
                .find(|sc| sc.id == id)
                .and_then(|sc| sc.dirty_op)
                .as_deref()
                == Some("create");

            (acc, c, it, prev_item, pending_create, prev_rev, eff_usk.clone())
        };

        let mut dirty_op = Some(if was_offline_create { "create" } else { "update" });
        let mut synced_remotely = false;
        if self.is_auto_sync_enabled() && self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            let cipher_clone = cipher.clone();
            let encrypted_for = account.id.clone();
            let res = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let id = id_owned.clone();
                    let cipher = cipher_clone.clone();
                    let encrypted_for = encrypted_for.clone();
                    async move {
                        if was_offline_create {
                            client
                                .create_cipher(&server_url, &tok, &cipher, &encrypted_for)
                                .await
                        } else {
                            client
                                .update_cipher(&server_url, &tok, &id, &cipher, &encrypted_for)
                                .await
                        }
                    }
                })
                .await;
            let encrypted_for = account.id.clone();
            let (next_c, next_it, next_dirty, next_synced) = self
                .resolve_remote_mutation_with_ssh_fallback(
                    &mut account,
                    &draft,
                    Some(&prev_item),
                    cipher,
                    item,
                    res,
                    &eff_usk,
                    &encrypted_for,
                    was_offline_create,
                )
                .await?;
            cipher = next_c;
            item = next_it;
            dirty_op = next_dirty;
            synced_remotely = next_synced;
        }

        // Preserve base server revision_date when queuing an offline update so sync_now detects true conflicts accurately
        if dirty_op == Some("update") {
            if let Some(prev_rev) = prev_revision_date {
                cipher.revision_date = Some(prev_rev);
            }
        }

        self.storage.upsert_cipher(&account.id, &cipher, dirty_op)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.ciphers.insert(cipher.id.clone(), cipher);
            }
            unlocked.working.items.insert(item.id.clone(), item.clone());
            unlocked.working.recompute_vault_counts();
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(item)
    }

    pub async fn item_duplicate(&self, id: &str) -> Result<ItemDetail, CoreError> {
        let mut draft = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .working
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            item.to_draft()
        };
        draft.id = None;
        draft.title = format!("{} (副本)", draft.title);
        draft.archived = false;
        draft.passkeys.clear(); // Passkey private keys should not be accidentally cloned
        self.item_create(draft).await
    }

    pub async fn item_set_archived(
        &self,
        id: &str,
        archived: bool,
    ) -> Result<ItemDetail, CoreError> {
        let mut draft = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .working
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            item.to_draft()
        };
        draft.archived = archived;
        self.item_update(id, draft).await
    }

    pub async fn item_move_vault(
        &self,
        ids: &[String],
        target_vault_id: &str,
    ) -> Result<usize, CoreError> {
        let drafts: Vec<(String, ItemDraft)> = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            if !unlocked
                .working
                .vaults
                .iter()
                .any(|v| v.id == target_vault_id)
            {
                return Err(CoreError::NotFound("目标保险库不存在".to_string()));
            }
            ids.iter()
                .filter_map(|id| {
                    unlocked.working.items.get(id).map(|it| {
                        let mut d = it.to_draft();
                        d.vault_id = target_vault_id.to_string();
                        (id.clone(), d)
                    })
                })
                .collect()
        };

        let mut count = 0;
        for (id, draft) in drafts {
            self.item_update(&id, draft).await?;
            count += 1;
        }
        Ok(count)
    }

    pub async fn item_batch_trash(&self, ids: &[String]) -> Result<usize, CoreError> {
        let mut count = 0;
        for id in ids {
            if self.item_trash(id).await.is_ok() {
                count += 1;
            }
        }
        Ok(count)
    }

    pub async fn item_batch_add_tag(&self, ids: &[String], tag: &str) -> Result<usize, CoreError> {
        let clean_tag = tag.trim();
        if clean_tag.is_empty() {
            return Err(CoreError::Validation("标签不能为空".to_string()));
        }

        let drafts: Vec<(String, ItemDraft)> = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            ids.iter()
                .filter_map(|id| {
                    unlocked.working.items.get(id).map(|it| {
                        let mut d = it.to_draft();
                        if !d.tags.iter().any(|t| t == clean_tag) {
                            d.tags.push(clean_tag.to_string());
                        }
                        (id.clone(), d)
                    })
                })
                .collect()
        };

        let mut count = 0;
        for (id, draft) in drafts {
            self.item_update(&id, draft).await?;
            count += 1;
        }
        Ok(count)
    }

    pub async fn item_update_watchtower_flags(
        &self,
        id: &str,
        patch: WatchtowerFlagsPatch,
    ) -> Result<ItemDetail, CoreError> {
        let mut draft = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .working
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            item.to_draft()
        };
        if let Some(v) = patch.ignore_weak {
            draft.watchtower.ignore_weak = v;
        }
        if let Some(v) = patch.ignore_reused {
            draft.watchtower.ignore_reused = v;
        }
        if let Some(v) = patch.ignore_missing_2fa {
            draft.watchtower.ignore_missing_2fa = v;
        }
        if let Some(v) = patch.ignore_unsecured_url {
            draft.watchtower.ignore_unsecured_url = v;
        }
        if let Some(v) = patch.ignore_expiring {
            draft.watchtower.ignore_expiring = v;
        }
        if let Some(v) = patch.ignore_passkey_available {
            draft.watchtower.ignore_passkey_available = v;
        }
        self.item_update(id, draft).await
    }

    pub async fn item_toggle_favorite(
        &self,
        id: &str,
        favorite: bool,
    ) -> Result<ItemDetail, CoreError> {
        let mut draft = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let item = unlocked
                .working
                .items
                .get(id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            item.to_draft()
        };
        draft.favorite = favorite;
        self.item_update(id, draft).await
    }

    pub async fn item_trash(&self, id: &str) -> Result<(), CoreError> {
        let (mut account, mut cipher) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let c = cloud
                .ciphers
                .get(id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            (acc, c)
        };

        let now = Utc::now().to_rfc3339();
        cipher.deleted_date = Some(now.clone());

        let mut dirty_op = Some("trash");
        let mut synced_remotely = false;
        if self.is_auto_sync_enabled() && self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            match self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let id = id_owned.clone();
                    async move { client.trash_cipher(&server_url, &tok, &id).await }
                })
                .await
            {
                Ok(()) => {
                    dirty_op = None;
                    synced_remotely = true;
                }
                Err(e) => {
                    eprintln!("[keysmith sync] immediate item_trash push failed: {e}");
                }
            }
        }

        self.storage.upsert_cipher(&account.id, &cipher, dirty_op)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.ciphers.insert(id.to_string(), cipher);
            }
            if let Some(it) = unlocked.working.items.get_mut(id) {
                it.deleted_at = Some(now);
            }
            unlocked.working.recompute_vault_counts();
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(())
    }

    pub async fn item_restore(&self, id: &str) -> Result<(), CoreError> {
        let (mut account, mut cipher) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let c = cloud
                .ciphers
                .get(id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            (acc, c)
        };

        cipher.deleted_date = None;

        let mut dirty_op = Some("restore");
        let mut synced_remotely = false;
        if self.is_auto_sync_enabled() && self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            match self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let id = id_owned.clone();
                    async move { client.restore_cipher(&server_url, &tok, &id).await }
                })
                .await
            {
                Ok(remote) => {
                    cipher = remote;
                    dirty_op = None;
                    synced_remotely = true;
                }
                Err(e) => {
                    eprintln!("[keysmith sync] immediate item_restore push failed: {e}");
                }
            }
        }

        self.storage.upsert_cipher(&account.id, &cipher, dirty_op)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.ciphers.insert(id.to_string(), cipher);
            }
            if let Some(it) = unlocked.working.items.get_mut(id) {
                it.deleted_at = None;
            }
            unlocked.working.recompute_vault_counts();
        }
        if synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(())
    }

    pub async fn item_delete_permanent(&self, id: &str) -> Result<(), CoreError> {
        let (mut account, cipher_opt) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            (acc, cloud.ciphers.get(id).cloned())
        };

        let was_offline_create = self
            .storage
            .list_ciphers(&account.id)?
            .into_iter()
            .find(|sc| sc.id == id)
            .and_then(|sc| sc.dirty_op)
            .as_deref()
            == Some("create");

        let online = self.has_online_session();
        let mut deleted_remotely = false;
        if !was_offline_create && self.is_auto_sync_enabled() && online {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            match self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let id = id_owned.clone();
                    async move { client.delete_cipher_permanent(&server_url, &tok, &id).await }
                })
                .await
            {
                Ok(()) => {
                    deleted_remotely = true;
                }
                Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                    deleted_remotely = true;
                }
                Err(e) => {
                    eprintln!("[keysmith sync] immediate item_delete_permanent push failed: {e}");
                }
            }
        }

        if deleted_remotely || was_offline_create || !online {
            self.storage.delete_cipher_row(id)?;
        } else if let Some(c) = cipher_opt {
            self.storage
                .upsert_cipher(&account.id, &c, Some("delete"))?;
        }

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.ciphers.remove(id);
            }
            unlocked.working.items.remove(id);
            unlocked.working.recompute_vault_counts();
        }
        if deleted_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(())
    }

    pub async fn item_empty_trash(&self) -> Result<usize, CoreError> {
        let (mut account, trashed) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let list: Vec<(String, Option<CipherDto>)> = unlocked
                .working
                .items
                .values()
                .filter(|it| it.deleted_at.is_some())
                .map(|it| (it.id.clone(), cloud.ciphers.get(&it.id).cloned()))
                .collect();
            (acc, list)
        };

        let offline_created_ids: HashSet<String> = self
            .storage
            .list_ciphers(&account.id)?
            .into_iter()
            .filter(|sc| sc.dirty_op.as_deref() == Some("create"))
            .map(|sc| sc.id)
            .collect();
        let online = self.has_online_session();
        let should_push = self.is_auto_sync_enabled() && online;

        let mut purged = 0usize;
        let mut any_synced_remotely = false;
        let mut removed_ids: Vec<String> = Vec::new();
        for (id, cipher_opt) in trashed {
            let was_offline = offline_created_ids.contains(&id);
            let mut deleted_remotely = false;
            if should_push && !was_offline {
                let client = self.client.clone();
                let server_url = account.server_url.clone();
                let id_owned = id.clone();
                if self
                    .with_fresh_token(&mut account, move |tok| {
                        let client = client.clone();
                        let server_url = server_url.clone();
                        let id = id_owned.clone();
                        async move { client.delete_cipher_permanent(&server_url, &tok, &id).await }
                    })
                    .await
                    .is_ok()
                {
                    deleted_remotely = true;
                    any_synced_remotely = true;
                }
            }
            if deleted_remotely || was_offline || !online {
                self.storage.delete_cipher_row(&id)?;
            } else if let Some(c) = cipher_opt {
                self.storage
                    .upsert_cipher(&account.id, &c, Some("delete"))?;
            }
            removed_ids.push(id);
            purged += 1;
        }

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            for id in removed_ids {
                if let Ok(cloud) = unlocked.backend.cloud_mut() {
                    cloud.ciphers.remove(&id);
                }
                unlocked.working.items.remove(&id);
            }
            unlocked.working.recompute_vault_counts();
        }
        if any_synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(purged)
    }

    pub async fn purge_expired_trash(&self) -> Result<usize, CoreError> {
        let (mut account, expired) = {
            let guard = self.read_state()?;
            if guard.mode == AccountMode::Local {
                return Ok(0);
            }
            let Some(acc) = guard.account.clone() else {
                return Ok(0);
            };
            if acc.trash_auto_purge_days == 0 {
                return Ok(0);
            }
            let Some(unlocked) = guard.unlocked.as_ref() else {
                return Ok(0);
            };
            let Ok(cloud) = unlocked.backend.cloud() else {
                return Ok(0);
            };
            let cutoff = Utc::now() - Duration::days(acc.trash_auto_purge_days as i64);
            let list: Vec<(String, Option<CipherDto>)> = unlocked
                .working
                .items
                .values()
                .filter(|it| {
                    it.deleted_at
                        .as_deref()
                        .and_then(|ts| DateTime::parse_from_rfc3339(ts).ok())
                        .map(|dt| dt.with_timezone(&Utc) <= cutoff)
                        .unwrap_or(false)
                })
                .map(|it| (it.id.clone(), cloud.ciphers.get(&it.id).cloned()))
                .collect();
            (acc, list)
        };

        if expired.is_empty() {
            return Ok(0);
        }

        let online = self.has_online_session();
        let should_push = self.is_auto_sync_enabled() && online;
        let mut purged = 0usize;
        let mut any_synced_remotely = false;
        let mut removed_ids = Vec::with_capacity(expired.len());
        for (id, cipher_opt) in expired {
            let mut deleted_remotely = false;
            if should_push {
                let client = self.client.clone();
                let server_url = account.server_url.clone();
                let id_owned = id.clone();
                if self
                    .with_fresh_token(&mut account, move |tok| {
                        let client = client.clone();
                        let server_url = server_url.clone();
                        let id = id_owned.clone();
                        async move { client.delete_cipher_permanent(&server_url, &tok, &id).await }
                    })
                    .await
                    .is_ok()
                {
                    deleted_remotely = true;
                    any_synced_remotely = true;
                }
            }
            if deleted_remotely || !online {
                self.storage.delete_cipher_row(&id)?;
            } else if let Some(c) = cipher_opt {
                self.storage
                    .upsert_cipher(&account.id, &c, Some("delete"))?;
            }
            removed_ids.push(id);
            purged += 1;
        }

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            for id in removed_ids {
                if let Ok(cloud) = unlocked.backend.cloud_mut() {
                    cloud.ciphers.remove(&id);
                }
                unlocked.working.items.remove(&id);
            }
            unlocked.working.recompute_vault_counts();
        }
        if any_synced_remotely {
            self.mark_remote_mutation_synced(&mut account, &mut guard);
        }
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(purged)
    }


    // --- Organizations & Collections (Cloud-only) ---

    pub fn organization_list(&self) -> Result<Vec<OrganizationInfo>, CoreError> {
        let guard = self.read_state()?;
        guard.require_cloud()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("Vault is locked".to_string()))?;
        Ok(unlocked.backend.cloud()?.organizations.clone())
    }

    pub async fn item_share_to_organization(
        &self,
        item_id: &str,
        organization_id: &str,
        collection_ids: Vec<String>,
    ) -> Result<ItemDetail, CoreError> {
        self.require_cloud()?;
        let org_id = organization_id.trim().to_string();
        if org_id.is_empty() || collection_ids.is_empty() {
            return Err(CoreError::Validation(
                "Organization ID and at least one collection are required".to_string(),
            ));
        }

        let (mut account, mut org_cipher, org_usk) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("No active account".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("Vault is locked".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let item = unlocked
                .working
                .items
                .get(item_id)
                .ok_or_else(|| CoreError::NotFound("Item not found".to_string()))?;
            let org_usk = cloud
                .org_keys
                .get(&org_id)
                .cloned()
                .ok_or_else(|| {
                    CoreError::Crypto(
                        "Missing decrypted organization symmetric key; re-sync or log in again"
                            .to_string(),
                    )
                })?;
            let draft = item.to_draft();
            let (mut c, _) = draft_to_cipher(&item.id, &draft, None, Some(item), &org_usk)?;
            c.organization_id = Some(org_id.clone());
            c.folder_id = None;
            c.collection_ids = collection_ids.clone();
            (acc, c, org_usk)
        };

        if !self.has_online_session() {
            return Err(CoreError::InvalidState(
                "Sharing to an organization requires server connectivity".to_string(),
            ));
        }

        let client = self.client.clone();
        let server_url = account.server_url.clone();
        let item_id_owned = item_id.to_string();
        let cipher_clone = org_cipher.clone();
        let col_ids_clone = collection_ids.clone();
        let encrypted_for = account.id.clone();

        org_cipher = self
            .with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let id = item_id_owned.clone();
                let c = cipher_clone.clone();
                let cols = col_ids_clone.clone();
                let encrypted_for = encrypted_for.clone();
                async move {
                    client
                        .share_cipher(&server_url, &tok, &id, &c, &cols, &encrypted_for)
                        .await
                }
            })
            .await?;

        self.storage.upsert_cipher(&account.id, &org_cipher, None)?;
        let updated_item = cipher_to_item(&org_cipher, &org_usk)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.ciphers.insert(org_cipher.id.clone(), org_cipher);
            }
            unlocked
                .working
                .items
                .insert(updated_item.id.clone(), updated_item.clone());
            unlocked.working.recompute_vault_counts();
        }
        self.mark_remote_mutation_synced(&mut account, &mut guard);
        guard.sync_status.pending_count = self.storage.count_pending_dirty(&account.id)?;
        Ok(updated_item)
    }
}
