use super::*;

impl CloudBackend {
    // --- Sync ---

    async fn push_create_folder_and_remap(
        &self,
        account: &mut StoredAccount,
        sv: &StoredVault,
        folder_id_remap: &mut HashMap<String, String>,
        remote_folder_ids: &mut HashSet<String>,
    ) -> Result<(), CoreError> {
        let client = self.client.clone();
        let server_url = account.server_url.clone();
        let name_enc = sv.name_enc.clone();
        let remote = self
            .with_fresh_token(account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let name_enc = name_enc.clone();
                async move { client.create_folder(&server_url, &tok, &name_enc).await }
            })
            .await?;
        folder_id_remap.insert(sv.id.clone(), remote.id.clone());
        remote_folder_ids.insert(remote.id.clone());
        self.storage.delete_vault_row(&sv.id)?;
        self.storage.upsert_vault(&StoredVault {
            id: remote.id,
            account_id: account.id.clone(),
            name_enc: remote.name,
            revision_date: remote.revision_date.unwrap_or_default(),
            dirty_op: None,
            is_organization: false,
            organization_id: None,
        })?;
        Ok(())
    }

    async fn ensure_remote_ssh_or_envelope(
        &self,
        account: &mut StoredAccount,
        local_dto: &CipherDto,
        remote: CipherDto,
        encrypted_for: &str,
    ) -> Result<CipherDto, CoreError> {
        let usk_opt = self.read_state().ok().and_then(|g| {
            let unlocked = g.unlocked.as_ref()?;
            let cloud = unlocked.backend.cloud().ok()?;
            Some(
                local_dto
                    .organization_id
                    .as_ref()
                    .and_then(|oid| cloud.org_keys.get(oid))
                    .unwrap_or(&cloud.usk)
                    .clone(),
            )
        });
        let Some(usk) = usk_opt else {
            return Ok(remote);
        };
        if !Self::server_stripped_ssh_key(local_dto, &remote, &usk) {
            return Ok(remote);
        }
        crate::debug_log!(
            "sync",
            "remote stripped sshKey on cipher_type=5 ({}); falling back to Keysmith v1 envelope",
            remote.id
        );
        let decoded = cipher_to_item(local_dto, &usk)?;
        let draft = Self::item_detail_to_draft(&decoded);
        let (env_cipher, _) =
            draft_to_keysmith_envelope_cipher(&remote.id, &draft, Some(&remote), Some(&decoded), &usk)?;
        let client = self.client.clone();
        let server_url = account.server_url.clone();
        let remote_id = remote.id.clone();
        let env_clone = env_cipher.clone();
        let enc_for_owned = encrypted_for.to_string();
        let updated_remote = self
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
            .await?;
        Ok(updated_remote)
    }

    async fn push_recreate_cipher(
        &self,
        account: &mut StoredAccount,
        old_id: &str,
        dto: &CipherDto,
        encrypted_for: &str,
    ) -> Result<(), CoreError> {
        let client = self.client.clone();
        let server_url = account.server_url.clone();
        let dto_clone = dto.clone();
        let encrypted_for_owned = encrypted_for.to_string();
        let remote_res = self
            .with_fresh_token(account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let dto = dto_clone.clone();
                let encrypted_for = encrypted_for_owned.clone();
                async move {
                    client
                        .create_cipher(&server_url, &tok, &dto, &encrypted_for)
                        .await
                }
            })
            .await;

        let mut remote = match remote_res {
            Ok(r) => r,
            Err(e) if dto.cipher_type == 5 && Self::is_unsupported_cipher_type_err(&e) => {
                let usk_opt = self.read_state().ok().and_then(|g| {
                    g.unlocked
                        .as_ref()
                        .and_then(|u| u.backend.cloud().ok())
                        .map(|c| c.usk.clone())
                });
                let Some(usk) = usk_opt else {
                    return Err(e);
                };
                let decoded = cipher_to_item(dto, &usk)?;
                let draft = Self::item_detail_to_draft(&decoded);
                let (env_cipher, _) =
                    draft_to_keysmith_envelope_cipher(&dto.id, &draft, None, Some(&decoded), &usk)?;
                let client = self.client.clone();
                let server_url = account.server_url.clone();
                let enc_for_owned = encrypted_for.to_string();
                self.with_fresh_token(account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let env_cipher = env_cipher.clone();
                    let enc_for = enc_for_owned.clone();
                    async move {
                        client
                            .create_cipher(&server_url, &tok, &env_cipher, &enc_for)
                            .await
                    }
                })
                .await?
            }
            Err(e) => return Err(e),
        };
        Self::preserve_local_fido2_if_stripped(dto, &mut remote);
        let remote = self
            .ensure_remote_ssh_or_envelope(account, dto, remote, encrypted_for)
            .await?;
        self.storage.delete_cipher_row(old_id)?;
        self.storage.upsert_cipher(&account.id, &remote, None)?;
        Ok(())
    }

    fn summarize_push_errors(errors: &[String]) -> String {
        let mut order: Vec<String> = Vec::new();
        let mut counts: HashMap<String, usize> = HashMap::new();
        for err in errors {
            let trimmed = err.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Some(cnt) = counts.get_mut(trimmed) {
                *cnt += 1;
            } else {
                order.push(trimmed.to_string());
                counts.insert(trimmed.to_string(), 1);
            }
        }
        order
            .into_iter()
            .map(|msg| {
                let n = counts.get(&msg).copied().unwrap_or(1);
                if n > 1 {
                    format!("{msg}（共 {n} 项）")
                } else {
                    msg
                }
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    pub async fn sync_now(&self) -> Result<SyncStatus, CoreError> {
        self.require_cloud()?;
        let _sync_guard = self.sync_lock.lock().await;

        let (mut account, usk_opt, org_keys) = {
            let mut guard = self.write_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            guard.sync_status.state = SyncStateKind::Syncing;
            guard.sync_status.message = None;
            let cloud_opt = guard
                .unlocked
                .as_ref()
                .and_then(|u| u.backend.cloud().ok());
            let usk_opt = cloud_opt.map(|c| c.usk.clone());
            let org_keys = cloud_opt
                .map(|c| c.org_keys.clone())
                .unwrap_or_default();
            (acc, usk_opt, org_keys)
        };

        match self.sync_now_inner(&mut account, usk_opt, org_keys).await {
            Ok(status) => Ok(status),
            Err(err) => {
                let pending_count = self
                    .storage
                    .count_pending_dirty(&account.id)
                    .unwrap_or(0);
                crate::debug_log!(
                    "sync",
                    "sync_now failed -> Error (pending={pending_count}): {err}"
                );
                if let Ok(mut guard) = self.write_state() {
                    guard.sync_status.state = SyncStateKind::Error;
                    guard.sync_status.pending_count = pending_count;
                    guard.sync_status.message = Some(err.to_string());
                }
                Err(err)
            }
        }
    }

    async fn sync_now_inner(
        &self,
        account: &mut StoredAccount,
        usk_opt: Option<UserSymmetricKey>,
        org_keys: HashMap<String, UserSymmetricKey>,
    ) -> Result<SyncStatus, CoreError> {
        let sync_started = std::time::Instant::now();
        crate::debug_log!(
            "sync",
            "sync_now start (server={})",
            crate::debug_log::sanitize_url_for_log(&account.server_url)
        );
        let client = self.client.clone();
        let server_url = account.server_url.clone();
        let mut sync_resp = match self
            .with_fresh_token(account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                async move { client.sync(&server_url, &tok).await }
            })
            .await
        {
            Ok(resp) => resp,
            Err(e) => {
                let pending_count = self
                    .storage
                    .count_pending_dirty(&account.id)
                    .unwrap_or(0);
                crate::debug_log!(
                    "sync",
                    "pull failed -> Offline (pending={pending_count}, {}ms): {e}",
                    sync_started.elapsed().as_millis()
                );
                let mut guard = self.write_state()?;
                guard.sync_status.state = SyncStateKind::Offline;
                guard.sync_status.pending_count = pending_count;
                guard.sync_status.message = Some(e.to_string());
                return Ok(guard.sync_status.clone());
            }
        };

        let mut remote_folder_ids: HashSet<String> =
            sync_resp.folders.iter().map(|f| f.id.clone()).collect();
        let remote_org_ids: HashSet<String> = sync_resp
            .organizations
            .iter()
            .chain(sync_resp.profile.organizations.iter())
            .map(|o| o.id.clone())
            .collect();
        let encrypted_for = if !sync_resp.profile.id.trim().is_empty() {
            sync_resp.profile.id.clone()
        } else {
            account.id.clone()
        };
        let mut actually_pushed = false;
        let mut push_errors: Vec<String> = Vec::new();

        // 1. Push dirty vaults
        let dirty_vaults: Vec<StoredVault> = self
            .storage
            .list_vaults(&account.id)?
            .into_iter()
            .filter(|v| v.dirty_op.is_some())
            .collect();
        let dirty_ciphers: Vec<StoredCipher> = self
            .storage
            .list_ciphers(&account.id)?
            .into_iter()
            .filter(|c| c.dirty_op.is_some())
            .collect();
        if !dirty_vaults.is_empty() || !dirty_ciphers.is_empty() {
            crate::debug_log!(
                "sync",
                "pushing dirty changes (vaults={}, ciphers={})",
                dirty_vaults.len(),
                dirty_ciphers.len()
            );
        }

        let mut folder_id_remap: HashMap<String, String> = HashMap::new();
        for sv in dirty_vaults {
            match sv.dirty_op.as_deref() {
                Some("create") => {
                    match self
                        .push_create_folder_and_remap(
                            account,
                            &sv,
                            &mut folder_id_remap,
                            &mut remote_folder_ids,
                        )
                        .await
                    {
                        Ok(()) => actually_pushed = true,
                        Err(e) => {
                            crate::debug_log!("sync", "folder create {} failed: {e}", sv.id);
                            push_errors.push(format!("文件夹创建失败: {e}"));
                        }
                    }
                }
                Some("update") => {
                    if !remote_folder_ids.contains(&sv.id) {
                        match self
                            .push_create_folder_and_remap(
                                account,
                                &sv,
                                &mut folder_id_remap,
                                &mut remote_folder_ids,
                            )
                            .await
                        {
                            Ok(()) => actually_pushed = true,
                            Err(e) => {
                                crate::debug_log!(
                                    "sync",
                                    "folder recreate {} failed: {e}",
                                    sv.id
                                );
                                push_errors.push(format!("文件夹同步失败: {e}"));
                            }
                        }
                    } else {
                        let client = self.client.clone();
                        let server_url = account.server_url.clone();
                        let id_owned = sv.id.clone();
                        let name_enc = sv.name_enc.clone();
                        match self
                            .with_fresh_token(account, move |tok| {
                                let client = client.clone();
                                let server_url = server_url.clone();
                                let id = id_owned.clone();
                                let name_enc = name_enc.clone();
                                async move {
                                    client.update_folder(&server_url, &tok, &id, &name_enc).await
                                }
                            })
                            .await
                        {
                            Ok(remote) => {
                                self.storage.upsert_vault(&StoredVault {
                                    id: remote.id,
                                    account_id: account.id.clone(),
                                    name_enc: remote.name,
                                    revision_date: remote.revision_date.unwrap_or_default(),
                                    dirty_op: None,
                                    is_organization: false,
                                    organization_id: None,
                                })?;
                                actually_pushed = true;
                            }
                            Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                                match self
                                    .push_create_folder_and_remap(
                                        account,
                                        &sv,
                                        &mut folder_id_remap,
                                        &mut remote_folder_ids,
                                    )
                                    .await
                                {
                                    Ok(()) => actually_pushed = true,
                                    Err(e2) => {
                                        crate::debug_log!(
                                            "sync",
                                            "folder recreate after 404 {} failed: {e2}",
                                            sv.id
                                        );
                                        push_errors.push(format!("文件夹同步失败: {e2}"));
                                    }
                                }
                            }
                            Err(e) => {
                                crate::debug_log!("sync", "folder update {} failed: {e}", sv.id);
                                push_errors.push(format!("文件夹更新失败: {e}"));
                            }
                        }
                    }
                }
                Some("delete") => {
                    if !remote_folder_ids.contains(&sv.id) {
                        self.storage.delete_vault_row(&sv.id)?;
                        actually_pushed = true;
                    } else {
                        let client = self.client.clone();
                        let server_url = account.server_url.clone();
                        let id_owned = sv.id.clone();
                        match self
                            .with_fresh_token(account, move |tok| {
                                let client = client.clone();
                                let server_url = server_url.clone();
                                let id = id_owned.clone();
                                async move { client.delete_folder(&server_url, &tok, &id).await }
                            })
                            .await
                        {
                            Ok(()) => {
                                self.storage.delete_vault_row(&sv.id)?;
                                actually_pushed = true;
                            }
                            Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                                self.storage.delete_vault_row(&sv.id)?;
                                actually_pushed = true;
                            }
                            Err(e) => {
                                crate::debug_log!("sync", "folder delete {} failed: {e}", sv.id);
                                push_errors.push(format!("文件夹删除失败: {e}"));
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        // 2. Push dirty ciphers with conflict copy preservation and stale-ID healing
        let remote_by_id: HashMap<String, CipherDto> = sync_resp
            .ciphers
            .iter()
            .cloned()
            .map(|c| (c.id.clone(), c))
            .collect();

        for sc in dirty_ciphers {
            let Ok(mut dto) = serde_json::from_str::<CipherDto>(&sc.raw_json) else {
                continue;
            };
            if let Some(old_fid) = dto.folder_id.clone() {
                if let Some(new_fid) = folder_id_remap.get(&old_fid) {
                    dto.folder_id = Some(new_fid.clone());
                } else if !remote_folder_ids.contains(&old_fid) {
                    dto.folder_id = None;
                }
            }
            if let Some(org_id) = dto.organization_id.as_deref() {
                if !remote_org_ids.contains(org_id) {
                    dto.organization_id = None;
                }
            }

            if matches!(sc.dirty_op.as_deref(), Some("create") | Some("update")) {
                if let Some(usk) = &usk_opt {
                    let base_key = match dto.organization_id.as_deref() {
                        Some(oid) => org_keys.get(oid),
                        None => Some(usk),
                    };
                    if let Some(bk) = base_key {
                        let _ = repair_cipher_fido2_for_bitwarden(&mut dto, bk);
                    }
                }
            }

            match sc.dirty_op.as_deref() {
                Some("create") => {
                    match self
                        .push_recreate_cipher(account, &sc.id, &dto, &encrypted_for)
                        .await
                    {
                        Ok(()) => actually_pushed = true,
                        Err(e) => {
                            crate::debug_log!("sync", "cipher create {} failed: {e}", sc.id);
                            push_errors.push(format!("条目创建失败: {e}"));
                        }
                    }
                }
                Some("update") => {
                    let Some(remote_orig) = remote_by_id.get(&dto.id) else {
                        match self
                            .push_recreate_cipher(account, &sc.id, &dto, &encrypted_for)
                            .await
                        {
                            Ok(()) => actually_pushed = true,
                            Err(e) => {
                                crate::debug_log!(
                                    "sync",
                                    "cipher recreate missing remote {} failed: {e}",
                                    sc.id
                                );
                                push_errors.push(format!("条目同步失败: {e}"));
                            }
                        }
                        continue;
                    };

                    let has_conflict = remote_orig
                        .revision_date
                        .as_deref()
                        .map(|remote_rev| {
                            remote_rev != sc.revision_date && !sc.revision_date.is_empty()
                        })
                        .unwrap_or(false);

                    if has_conflict {
                        if let Some(usk) = &usk_opt {
                            let orig_title = dto
                                .name
                                .as_deref()
                                .and_then(|n| usk.decrypt_string(n).ok())
                                .map(|z| z.to_string())
                                .unwrap_or_else(|| "未命名条目".to_string());
                            let stamp = Utc::now().format("%Y-%m-%d %H:%M").to_string();
                            let copy_title = format!("{orig_title} (冲突副本 {stamp})");
                            dto.id = new_uuid();
                            dto.name = Some(usk.encrypt_string(&copy_title)?);
                            dto.organization_id = None;
                            let client = self.client.clone();
                            let server_url = account.server_url.clone();
                            let dto_clone = dto.clone();
                            let encrypted_for_owned = encrypted_for.clone();
                            match self
                                .with_fresh_token(account, move |tok| {
                                    let client = client.clone();
                                    let server_url = server_url.clone();
                                    let dto = dto_clone.clone();
                                    let encrypted_for = encrypted_for_owned.clone();
                                    async move {
                                        client
                                            .create_cipher(&server_url, &tok, &dto, &encrypted_for)
                                            .await
                                    }
                                })
                                .await
                            {
                                Ok(mut copy_remote) => {
                                    Self::preserve_local_fido2_if_stripped(&dto, &mut copy_remote);
                                    self.storage.upsert_cipher(
                                        &account.id,
                                        &copy_remote,
                                        None,
                                    )?;
                                    self.storage.upsert_cipher(
                                        &account.id,
                                        remote_orig,
                                        None,
                                    )?;
                                    actually_pushed = true;
                                }
                                Err(e) => {
                                    crate::debug_log!(
                                        "sync",
                                        "conflict copy create {} failed: {e}",
                                        sc.id
                                    );
                                    push_errors.push(format!("冲突副本保存失败: {e}"));
                                }
                            }
                        } else {
                            push_errors.push("存在同步冲突，请先解锁保险库".to_string());
                        }
                    } else {
                        dto.organization_id = remote_orig.organization_id.clone();
                        let client = self.client.clone();
                        let server_url = account.server_url.clone();
                        let dto_clone = dto.clone();
                        let encrypted_for_owned = encrypted_for.clone();
                        match self
                            .with_fresh_token(account, move |tok| {
                                let client = client.clone();
                                let server_url = server_url.clone();
                                let dto = dto_clone.clone();
                                let encrypted_for = encrypted_for_owned.clone();
                                async move {
                                    client
                                        .update_cipher(
                                            &server_url,
                                            &tok,
                                            &dto.id,
                                            &dto,
                                            &encrypted_for,
                                        )
                                        .await
                                }
                            })
                            .await
                        {
                            Ok(mut remote) => {
                                Self::preserve_local_fido2_if_stripped(&dto, &mut remote);
                                match self
                                    .ensure_remote_ssh_or_envelope(
                                        account,
                                        &dto,
                                        remote,
                                        &encrypted_for,
                                    )
                                    .await
                                {
                                    Ok(final_remote) => {
                                        self.storage.upsert_cipher(&account.id, &final_remote, None)?;
                                        actually_pushed = true;
                                    }
                                    Err(e2) => {
                                        push_errors.push(format!("SSH 密钥回退同步失败: {e2}"));
                                    }
                                }
                            }
                            Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                                match self
                                    .push_recreate_cipher(account, &sc.id, &dto, &encrypted_for)
                                    .await
                                {
                                    Ok(()) => actually_pushed = true,
                                    Err(e2) => {
                                        crate::debug_log!(
                                            "sync",
                                            "cipher recreate after 404 {} failed: {e2}",
                                            sc.id
                                        );
                                        push_errors.push(format!("条目同步失败: {e2}"));
                                    }
                                }
                            }
                            Err(e) => {
                                crate::debug_log!(
                                    "sync",
                                    "cipher update {} failed: {e}",
                                    dto.id
                                );
                                push_errors.push(format!("条目更新失败: {e}"));
                            }
                        }
                    }
                }
                Some("trash") => {
                    if !remote_by_id.contains_key(&dto.id) {
                        self.storage.delete_cipher_row(&sc.id)?;
                        actually_pushed = true;
                    } else {
                        let client = self.client.clone();
                        let server_url = account.server_url.clone();
                        let id_owned = dto.id.clone();
                        match self
                            .with_fresh_token(account, move |tok| {
                                let client = client.clone();
                                let server_url = server_url.clone();
                                let id = id_owned.clone();
                                async move { client.trash_cipher(&server_url, &tok, &id).await }
                            })
                            .await
                        {
                            Ok(()) => {
                                self.storage.upsert_cipher(&account.id, &dto, None)?;
                                actually_pushed = true;
                            }
                            Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                                self.storage.delete_cipher_row(&sc.id)?;
                                actually_pushed = true;
                            }
                            Err(e) => {
                                crate::debug_log!("sync", "cipher trash {} failed: {e}", dto.id);
                                push_errors.push(format!("移入废纸篓失败: {e}"));
                            }
                        }
                    }
                }
                Some("restore") => {
                    if !remote_by_id.contains_key(&dto.id) {
                        dto.deleted_date = None;
                        match self
                            .push_recreate_cipher(account, &sc.id, &dto, &encrypted_for)
                            .await
                        {
                            Ok(()) => actually_pushed = true,
                            Err(e) => {
                                crate::debug_log!(
                                    "sync",
                                    "cipher restore-recreate {} failed: {e}",
                                    sc.id
                                );
                                push_errors.push(format!("条目恢复失败: {e}"));
                            }
                        }
                    } else {
                        let client = self.client.clone();
                        let server_url = account.server_url.clone();
                        let id_owned = dto.id.clone();
                        match self
                            .with_fresh_token(account, move |tok| {
                                let client = client.clone();
                                let server_url = server_url.clone();
                                let id = id_owned.clone();
                                async move { client.restore_cipher(&server_url, &tok, &id).await }
                            })
                            .await
                        {
                            Ok(remote) => {
                                self.storage.upsert_cipher(&account.id, &remote, None)?;
                                actually_pushed = true;
                            }
                            Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                                dto.deleted_date = None;
                                match self
                                    .push_recreate_cipher(account, &sc.id, &dto, &encrypted_for)
                                    .await
                                {
                                    Ok(()) => actually_pushed = true,
                                    Err(e2) => {
                                        crate::debug_log!(
                                            "sync",
                                            "cipher restore after 404 {} failed: {e2}",
                                            sc.id
                                        );
                                        push_errors.push(format!("条目恢复失败: {e2}"));
                                    }
                                }
                            }
                            Err(e) => {
                                crate::debug_log!(
                                    "sync",
                                    "cipher restore {} failed: {e}",
                                    dto.id
                                );
                                push_errors.push(format!("条目恢复失败: {e}"));
                            }
                        }
                    }
                }
                Some("delete") => {
                    if !remote_by_id.contains_key(&dto.id) {
                        self.storage.delete_cipher_row(&sc.id)?;
                        actually_pushed = true;
                    } else {
                        let client = self.client.clone();
                        let server_url = account.server_url.clone();
                        let id_owned = dto.id.clone();
                        match self
                            .with_fresh_token(account, move |tok| {
                                let client = client.clone();
                                let server_url = server_url.clone();
                                let id = id_owned.clone();
                                async move {
                                    client
                                        .delete_cipher_permanent(&server_url, &tok, &id)
                                        .await
                                }
                            })
                            .await
                        {
                            Ok(()) => {
                                self.storage.delete_cipher_row(&dto.id)?;
                                actually_pushed = true;
                            }
                            Err(e) if crate::protocol::is_not_found_or_missing_cipher_err(&e) => {
                                self.storage.delete_cipher_row(&dto.id)?;
                                actually_pushed = true;
                            }
                            Err(e) => {
                                crate::debug_log!("sync", "cipher delete {} failed: {e}", dto.id);
                                push_errors.push(format!("彻底删除失败: {e}"));
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        if actually_pushed {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            if let Ok(fresh) = self
                .with_fresh_token(account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    async move { client.sync(&server_url, &tok).await }
                })
                .await
            {
                sync_resp = fresh;
            }
        }

        if let Some(usk) = &usk_opt {
            let still_dirty_ids: HashSet<String> = self
                .storage
                .list_ciphers(&account.id)?
                .into_iter()
                .filter(|c| c.dirty_op.is_some())
                .map(|c| c.id)
                .collect();

            for c in &mut sync_resp.ciphers {
                if still_dirty_ids.contains(&c.id) {
                    continue;
                }
                let base_key = match c.organization_id.as_deref() {
                    Some(oid) => {
                        let Some(ok) = org_keys.get(oid) else {
                            continue;
                        };
                        ok
                    }
                    None => usk,
                };
                let mut repaired = c.clone();
                if repair_cipher_fido2_for_bitwarden(&mut repaired, base_key).unwrap_or(false) {
                    let client = self.client.clone();
                    let server_url = account.server_url.clone();
                    let id_owned = repaired.id.clone();
                    let repaired_clone = repaired.clone();
                    let enc_for_owned = encrypted_for.clone();
                    match self
                        .with_fresh_token(account, move |tok| {
                            let client = client.clone();
                            let server_url = server_url.clone();
                            let id = id_owned.clone();
                            let dto = repaired_clone.clone();
                            let encrypted_for = enc_for_owned.clone();
                            async move {
                                client
                                    .update_cipher(&server_url, &tok, &id, &dto, &encrypted_for)
                                    .await
                            }
                        })
                        .await
                    {
                        Ok(mut updated_remote) => {
                            Self::preserve_local_fido2_if_stripped(&repaired, &mut updated_remote);
                            crate::debug_log!(
                                "sync",
                                "repaired Bitwarden FIDO2 credential encoding for cipher {}",
                                updated_remote.id
                            );
                            *c = updated_remote;
                        }
                        Err(e) => {
                            crate::debug_log!(
                                "sync",
                                "best-effort FIDO2 repair skipped for cipher {}: {e}",
                                c.id
                            );
                        }
                    }
                }
            }
        }

        let now = Utc::now().to_rfc3339();
        account.last_sync_at = Some(now.clone());

        let storage = self.storage.clone();
        let account_clone = account.clone();
        let folders = sync_resp.folders;
        let collections = sync_resp.collections;
        let ciphers = sync_resp.ciphers;
        let sends = sync_resp.sends;
        let synced_domains = sync_resp.domains;
        let orgs: Vec<OrganizationDto> = if !sync_resp.organizations.is_empty() {
            sync_resp.organizations
        } else {
            sync_resp.profile.organizations
        };

        let (pending_count, refreshed_unlocked) = tokio::task::spawn_blocking(move || {
            let mut eff_folders = folders;
            let mut eff_collections = collections;
            let mut eff_ciphers = ciphers;

            if account_clone.travel_mode {
                let raw_settings = storage.get_all_app_settings().unwrap_or_default();
                let personal_safe = raw_settings
                    .get(&format!("personal_travel_safe:{}", account_clone.id))
                    .map(|v| v != "false")
                    .unwrap_or(true);
                let mut safe_ids = HashSet::new();
                if personal_safe {
                    safe_ids.insert(DEFAULT_PERSONAL_VAULT_ID.to_string());
                }
                eff_folders.retain(|f| {
                    let setting_override = raw_settings
                        .get(&format!("vault_travel_safe:{}:{}", account_clone.id, f.id))
                        .map(|v| v == "true");
                    let meta_safe = usk_opt
                        .as_ref()
                        .and_then(|u| folder_to_vault(f, u, 0).ok())
                        .map(|v| v.travel_safe)
                        .unwrap_or(false);
                    let is_safe = setting_override.unwrap_or(meta_safe);
                    if is_safe {
                        safe_ids.insert(f.id.clone());
                    }
                    is_safe
                });
                eff_collections.retain(|c| {
                    let is_safe = raw_settings
                        .get(&format!("vault_travel_safe:{}:{}", account_clone.id, c.id))
                        .map(|v| v == "true")
                        .unwrap_or(false);
                    if is_safe {
                        safe_ids.insert(c.id.clone());
                    }
                    is_safe
                });
                eff_ciphers.retain(|c| {
                    let vid = c
                        .folder_id
                        .as_deref()
                        .or_else(|| c.collection_ids.first().map(String::as_str))
                        .unwrap_or(DEFAULT_PERSONAL_VAULT_ID);
                    safe_ids.contains(vid)
                });
            }

            storage.replace_synced_organizations(&account_clone.id, &orgs)?;
            storage.replace_synced_vaults_clean(
                &account_clone.id,
                &eff_folders,
                &eff_collections,
            )?;
            storage.replace_synced_ciphers_clean(&account_clone.id, &eff_ciphers)?;
            storage.replace_synced_sends(&account_clone.id, &sends)?;
            Self::persist_synced_domains(&storage, &account_clone.id, synced_domains.as_ref())?;
            storage.upsert_account(&account_clone)?;
            let pending = storage.count_pending_dirty(&account_clone.id)?;
            let unlocked = match usk_opt {
                Some(usk) => Some(Self::load_unlocked_from_storage_sync(
                    &storage,
                    &account_clone.id,
                    &account_clone.server_url,
                    usk,
                )?),
                None => None,
            };
            Ok::<_, CoreError>((pending, unlocked))
        })
        .await
        .map_err(|e| CoreError::Internal(format!("同步落盘与解密失败: {e}")))??;

        let client_rev = self.client.clone();
        let server_url_rev = account.server_url.clone();
        let latest_rev = self
            .with_fresh_token(account, move |tok| {
                let client = client_rev.clone();
                let server_url = server_url_rev.clone();
                async move { client.get_revision_date(&server_url, &tok).await }
            })
            .await
            .ok();
        let stored_rev = self.persist_server_revision(&account.id, latest_rev);

        let (final_state, final_message) = if pending_count > 0 && !push_errors.is_empty() {
            let summary = Self::summarize_push_errors(&push_errors);
            (
                SyncStateKind::Error,
                if summary.is_empty() {
                    None
                } else {
                    Some(summary)
                },
            )
        } else {
            (SyncStateKind::Idle, None)
        };

        let out_status = {
            let mut guard = self.write_state()?;
            let signalr_connected = guard.sync_status.signalr_connected;
            guard.account = Some(account.clone());
            if let Some(u) = refreshed_unlocked {
                guard.unlocked = Some(u);
            }
            if stored_rev.is_some() {
                guard.last_server_revision = stored_rev;
            }
            guard.sync_status = SyncStatus {
                state: final_state,
                pending_count,
                last_sync_at: now,
                message: final_message,
                signalr_connected,
            };
            guard.sync_status.clone()
        };
        crate::debug_log!(
            "sync",
            "sync_now finished (state={:?}, pending={}, {}ms{})",
            out_status.state,
            out_status.pending_count,
            sync_started.elapsed().as_millis(),
            out_status
                .message
                .as_deref()
                .map(|m| format!(", message={m}"))
                .unwrap_or_default()
        );
        let _ = self.purge_expired_trash().await;
        self.maybe_create_scheduled_snapshot();
        Ok(out_status)
    }

    pub async fn check_and_sync_if_changed(
        &self,
        sync_if_revision_unknown: bool,
    ) -> Result<bool, CoreError> {
        self.require_cloud()?;
        let (mut account, prev_rev, prev_state) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let Some(unlocked) = guard.unlocked.as_ref() else {
                return Ok(false);
            };
            let Some(acc) = guard.account.clone() else {
                return Ok(false);
            };
            let Ok(cloud) = unlocked.backend.cloud() else {
                return Ok(false);
            };
            if cloud
                .access_token
                .as_deref()
                .map(|t| t.trim().is_empty())
                .unwrap_or(true)
            {
                return Ok(false);
            }
            let rev = guard.last_server_revision.clone();
            let st = guard.sync_status.state.clone();
            (acc, rev, st)
        };

        let pending_count = self.storage.count_pending_dirty(&account.id)?;
        if pending_count > 0 {
            let st = self.sync_now().await?;
            return Ok(st.state == SyncStateKind::Idle && st.pending_count == 0);
        }

        let client = self.client.clone();
        let server_url = account.server_url.clone();
        let remote_rev = self
            .with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                async move { client.get_revision_date(&server_url, &tok).await }
            })
            .await?;

        let prev_rev = prev_rev.or_else(|| {
            self.storage
                .get_all_app_settings()
                .ok()
                .and_then(|m| m.get(&format!("server_revision:{}", account.id)).cloned())
                .filter(|s| !s.trim().is_empty())
        });

        let changed = match prev_rev {
            Some(ref p) => !remote_rev.is_empty() && p != &remote_rev,
            None => sync_if_revision_unknown,
        };
        let needs_recovery = matches!(prev_state, SyncStateKind::Offline | SyncStateKind::Error);
        crate::debug_log!(
            "sync",
            "check_and_sync_if_changed (prev_state={prev_state:?}, changed={changed}, needs_recovery={needs_recovery}, remote_rev={remote_rev})"
        );

        if changed || needs_recovery {
            let st = self.sync_now().await?;
            if st.state == SyncStateKind::Idle {
                if !remote_rev.is_empty() {
                    let stored_rev = self.persist_server_revision(&account.id, Some(remote_rev));
                    if let Ok(mut guard) = self.write_state() {
                        if guard.last_server_revision.is_none() {
                            guard.last_server_revision = stored_rev;
                        }
                    }
                }
                return Ok(true);
            }
            return Ok(false);
        }

        if prev_rev.is_none() && !remote_rev.is_empty() {
            let stored_rev = self.persist_server_revision(&account.id, Some(remote_rev));
            if let Ok(mut guard) = self.write_state() {
                guard.last_server_revision = stored_rev;
            }
        }
        Ok(false)
    }

}
