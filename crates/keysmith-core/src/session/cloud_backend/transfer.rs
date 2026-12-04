use super::*;

impl CloudBackend {
    // --- Generator History ---

    pub fn generator_history_list(&self) -> Result<Vec<GeneratorHistoryEntry>, CoreError> {
        let guard = self.read_state()?;
        guard.require_cloud()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        let cloud = unlocked.backend.cloud()?;

        let rows = self.storage.list_generator_history(&acc.id)?;
        let mut entries = Vec::with_capacity(rows.len());
        for row in rows {
            let value = cloud
                .usk
                .decrypt_string(&row.value_enc)
                .map(|z| z.to_string())?;
            let source = match row.source_enc {
                Some(enc) => Some(cloud.usk.decrypt_string(&enc).map(|z| z.to_string())?),
                None => None,
            };
            entries.push(GeneratorHistoryEntry {
                id: row.id,
                value,
                mode: row.mode,
                entropy_bits: row.entropy_bits,
                source,
                created_at: row.created_at,
            });
        }
        Ok(entries)
    }

    pub fn generator_history_record(
        &self,
        value: &str,
        mode: &str,
        entropy_bits: u32,
        source: Option<&str>,
    ) -> Result<GeneratorHistoryEntry, CoreError> {
        if value.is_empty() {
            return Err(CoreError::Validation("生成密码内容不能为空".to_string()));
        }
        let guard = self.read_state()?;
        guard.require_cloud()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        let cloud = unlocked.backend.cloud()?;

        let id = new_uuid();
        let created_at = Utc::now().to_rfc3339();
        let value_enc = cloud.usk.encrypt_string(value)?;
        let source_clean = source.map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
        let source_enc = match &source_clean {
            Some(s) => Some(cloud.usk.encrypt_string(s)?),
            None => None,
        };

        self.storage
            .insert_generator_history(&StoredGeneratorHistory {
                id: id.clone(),
                account_id: acc.id.clone(),
                value_enc,
                mode: mode.to_string(),
                entropy_bits,
                source_enc,
                created_at: created_at.clone(),
            })?;

        Ok(GeneratorHistoryEntry {
            id,
            value: value.to_string(),
            mode: mode.to_string(),
            entropy_bits,
            source: source_clean,
            created_at,
        })
    }

    pub fn generator_history_clear(&self) -> Result<(), CoreError> {
        let guard = self.read_state()?;
        guard.require_cloud()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        if guard.unlocked.is_none() {
            return Err(CoreError::InvalidState("保险库已锁定，请先解锁".to_string()));
        }
        self.storage.clear_generator_history(&acc.id)
    }

    // --- Attachments ---

    pub async fn attachment_upload(
        &self,
        item_id: &str,
        file_name: &str,
        data_base64: &str,
    ) -> Result<ItemAttachment, CoreError> {
        let raw_b64 = data_base64
            .trim()
            .split_once("base64,")
            .map(|(_, rest)| rest)
            .unwrap_or_else(|| data_base64.trim());
        let raw_bytes = B64
            .decode(raw_b64)
            .map_err(|e| CoreError::Validation(format!("附件 Base64 解码失败: {e}")))?;
        self.attachment_upload_bytes(item_id, file_name, &raw_bytes)
            .await
    }

    pub(crate) async fn attachment_upload_bytes(
        &self,
        item_id: &str,
        file_name: &str,
        raw_bytes: &[u8],
    ) -> Result<ItemAttachment, CoreError> {
        let clean_name = file_name.trim();
        if clean_name.is_empty() {
            return Err(CoreError::Validation("附件文件名不能为空".to_string()));
        }

        let (mut account, usk, item) = {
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
            let item = unlocked
                .working
                .items
                .get(item_id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            (acc, cloud.usk.clone(), item)
        };

        let size = raw_bytes.len() as u64;
        let file_name_enc = usk.encrypt_string(clean_name)?;

        // Attempt remote Vaultwarden attachment upload when online
        let mut uploaded_att: Option<ItemAttachment> = None;
        if self.has_online_session() {
            let att_key = UserSymmetricKey::generate();
            let att_key_enc = encrypt_bytes(&*att_key.to_bytes(), usk.enc_key(), usk.mac_key())?;
            let enc_data_str = encrypt_bytes(raw_bytes, att_key.enc_key(), att_key.mac_key())?;
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let cid = item_id.to_string();
            let fname_enc_c = file_name_enc.clone();
            if let Ok(remote_cipher) = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let cid = cid.clone();
                    let fname_enc = fname_enc_c.clone();
                    let att_key_enc = att_key_enc.clone();
                    let bytes = enc_data_str.as_bytes().to_vec();
                    async move {
                        client
                            .upload_attachment(
                                &server_url,
                                &tok,
                                &cid,
                                &fname_enc,
                                &att_key_enc,
                                bytes,
                            )
                            .await
                    }
                })
                .await
            {
                if let Some(last) = remote_cipher.attachments.last() {
                    uploaded_att = Some(ItemAttachment {
                        id: last.id.clone(),
                        file_name: clean_name.to_string(),
                        size,
                        size_name: format_size_bytes(size),
                        has_local_data: false,
                    });
                }
                self.storage
                    .upsert_cipher(&account.id, &remote_cipher, None)?;
                let mut guard = self.write_state()?;
                if let Some(unlocked) = &mut guard.unlocked {
                    if let Ok(cloud) = unlocked.backend.cloud_mut() {
                        cloud
                            .ciphers
                            .insert(remote_cipher.id.clone(), remote_cipher);
                    }
                }
            }
        }

        let att = if let Some(remote) = uploaded_att {
            remote
        } else {
            let att_id = new_uuid();
            let data_enc = encrypt_bytes(raw_bytes, usk.enc_key(), usk.mac_key())?;
            self.storage.upsert_local_attachment(&StoredLocalAttachment {
                id: att_id.clone(),
                account_id: account.id.clone(),
                cipher_id: item_id.to_string(),
                file_name_enc,
                data_enc,
                size,
                created_at: Utc::now().to_rfc3339(),
            })?;
            ItemAttachment {
                id: att_id,
                file_name: clean_name.to_string(),
                size,
                size_name: format_size_bytes(size),
                has_local_data: true,
            }
        };

        // Persist attachment reference in ItemPayload & update in-memory item
        let mut next_item = item;
        next_item.payload.attachments.push(att.clone());
        let draft = next_item.to_draft();
        {
            let mut guard = self.write_state()?;
            if let Some(unlocked) = &mut guard.unlocked {
                if let Some(it) = unlocked.working.items.get_mut(item_id) {
                    it.payload.attachments = next_item.payload.attachments.clone();
                }
            }
        }
        let _ = self.item_update(item_id, draft).await;

        Ok(att)
    }

    pub async fn attachment_download(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<crate::domain::AttachmentDownloadResult, CoreError> {
        let (mut account, usk, att_meta, remote_dto, cipher_dto, base_key) = {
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
            let item = unlocked
                .working
                .items
                .get(item_id)
                .ok_or_else(|| CoreError::NotFound("条目不存在".to_string()))?;
            let meta = item
                .payload
                .attachments
                .iter()
                .find(|a| a.id == attachment_id)
                .cloned();
            let c_dto = cloud.ciphers.get(item_id).cloned();
            let r_dto = c_dto
                .as_ref()
                .and_then(|c| c.attachments.iter().find(|a| a.id == attachment_id))
                .cloned();
            let b_key = c_dto
                .as_ref()
                .and_then(|c| c.organization_id.as_ref())
                .and_then(|oid| cloud.org_keys.get(oid))
                .unwrap_or(&cloud.usk)
                .clone();
            (acc, cloud.usk.clone(), meta, r_dto, c_dto, b_key)
        };

        if let Some(local) = self
            .storage
            .get_local_attachment(&account.id, attachment_id)?
        {
            let file_name = usk
                .decrypt_string_authenticated(&local.file_name_enc)?
                .to_string();
            let pt = decrypt_bytes_authenticated(&local.data_enc, usk.enc_key(), usk.mac_key())?;
            return Ok(crate::domain::AttachmentDownloadResult {
                mime_type: guess_mime_from_filename(&file_name),
                file_name,
                data_base64: B64.encode(&*pt),
            });
        }

        if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let cid = item_id.to_string();
            let aid = attachment_id.to_string();
            let direct_url = remote_dto.as_ref().and_then(|d| d.url.clone());

            let bytes = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let cid = cid.clone();
                    let aid = aid.clone();
                    let direct_url = direct_url.clone();
                    async move {
                        client
                            .fetch_attachment_bytes(
                                &server_url,
                                &tok,
                                &cid,
                                &aid,
                                direct_url.as_deref(),
                            )
                            .await
                    }
                })
                .await?;

            let dec_bytes =
                if let Some(key_enc) = remote_dto.as_ref().and_then(|d| d.key.as_deref()) {
                    let att_wrap_key = cipher_dto
                        .as_ref()
                        .and_then(|c| decrypt_cipher_key(c, &base_key));
                    let eff_key = att_wrap_key.as_ref().unwrap_or(&base_key);
                    let att_key_bytes =
                        decrypt_bytes_authenticated(key_enc, eff_key.enc_key(), eff_key.mac_key())?;
                    let att_key = UserSymmetricKey::from_bytes(&att_key_bytes)?;
                    if let Ok(text) = std::str::from_utf8(&bytes) {
                        if text.starts_with("2.") {
                            decrypt_bytes_authenticated(text, att_key.enc_key(), att_key.mac_key())?
                                .to_vec()
                        } else if text.starts_with("0.") {
                            return Err(CoreError::Crypto(
                                "拒绝解密未携带 MAC 校验的 Type 0 附件内容".to_string(),
                            ));
                        } else {
                            bytes
                        }
                    } else {
                        bytes
                    }
                } else {
                    bytes
                };

            let file_name = att_meta
                .map(|m| m.file_name)
                .unwrap_or_else(|| format!("attachment-{attachment_id}"));
            return Ok(crate::domain::AttachmentDownloadResult {
                mime_type: guess_mime_from_filename(&file_name),
                file_name,
                data_base64: B64.encode(&dec_bytes),
            });
        }

        Err(CoreError::NotFound("附件不存在或离线不可用".to_string()))
    }

    pub async fn attachment_delete(
        &self,
        item_id: &str,
        attachment_id: &str,
    ) -> Result<(), CoreError> {
        let mut account = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            if guard.unlocked.is_none() {
                return Err(CoreError::InvalidState("保险库已锁定".to_string()));
            }
            acc
        };

        self.storage
            .delete_local_attachment(&account.id, attachment_id)?;

        if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let cid = item_id.to_string();
            let aid = attachment_id.to_string();
            let _ = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    let cid = cid.clone();
                    let aid = aid.clone();
                    async move {
                        client
                            .delete_attachment(&server_url, &tok, &cid, &aid)
                            .await
                    }
                })
                .await;
        }

        let maybe_draft = {
            let mut guard = self.write_state()?;
            if let Some(unlocked) = &mut guard.unlocked {
                if let Ok(cloud) = unlocked.backend.cloud_mut() {
                    if let Some(c) = cloud.ciphers.get_mut(item_id) {
                        c.attachments.retain(|a| a.id != attachment_id);
                    }
                }
                if let Some(it) = unlocked.working.items.get_mut(item_id) {
                    it.payload.attachments.retain(|a| a.id != attachment_id);
                    Some(it.to_draft())
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(draft) = maybe_draft {
            let _ = self.item_update(item_id, draft).await;
        }
        Ok(())
    }

    // --- Favicon ---

    pub async fn favicon_fetch(&self, host: &str) -> Result<Option<String>, CoreError> {
        let Some(clean_host) = validate_favicon_host(host) else {
            return Ok(None);
        };

        let (favicon_enabled, server_url) = {
            let guard = self.read_state()?;
            if guard.mode == AccountMode::Local {
                return Ok(None);
            }
            match &guard.account {
                Some(acc) => (acc.favicon_enabled, Some(acc.server_url.clone())),
                None => (true, None),
            }
        };

        if !favicon_enabled {
            return Ok(None);
        }

        if let Some((data_uri, fetched_at)) = self.storage.get_favicon_cache(&clean_host)? {
            if let Ok(dt) = DateTime::parse_from_rfc3339(&fetched_at) {
                if Utc::now().signed_duration_since(dt.with_timezone(&Utc)) < Duration::days(7) {
                    return Ok(Some(data_uri));
                }
            }
        }

        let target = if let Some(base) = server_url {
            let allow_http = self.client.is_insecure_origin_allowed(&base);
            if let Ok(ep) = VaultwardenClient::resolve_endpoints_with_policy(&base, allow_http) {
                Some((format!("{}/{clean_host}/icon.png", ep.icons_url), true))
            } else {
                None
            }
        } else {
            Some((format!("https://{clean_host}/favicon.ico"), false))
        };

        if let Some((url, trusted_proxy)) = target {
            if let Some(bytes) = self
                .client
                .fetch_favicon_bytes(&url, 64 * 1024, trusted_proxy)
                .await
            {
                if let Some(mime) = detect_image_mime(&bytes) {
                    let data_uri = format!("data:{mime};base64,{}", B64.encode(&bytes));
                    let _ = self.storage.upsert_favicon_cache(
                        &clean_host,
                        &data_uri,
                        &Utc::now().to_rfc3339(),
                    );
                    return Ok(Some(data_uri));
                }
            }
        }

        Ok(None)
    }

    // --- Importers & Exporters ---

    pub async fn vault_import_with_options(
        &self,
        format: &str,
        data: &str,
        is_base64: bool,
        target_vault_id: Option<&str>,
        import_passphrase: Option<&str>,
        import_key_file_bytes: Option<&[u8]>,
        selected_indices: Option<&[usize]>,
    ) -> Result<ImportSummary, CoreError> {
        let usk = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            unlocked.backend.cloud()?.usk.clone()
        };

        let parsed = parse_import_payload_with_options(
            format,
            data,
            is_base64,
            import_passphrase,
            import_key_file_bytes,
            Some(&usk),
        )?;

        let (selected_items, referenced_vaults): (Vec<(Option<String>, ItemDraft)>, Option<HashSet<String>>) =
            if let Some(indices) = selected_indices {
                if indices.is_empty() {
                    return Err(CoreError::Validation("请至少选择一个要导入的条目".to_string()));
                }
                let index_set: HashSet<usize> = indices.iter().copied().collect();
                let filtered: Vec<(Option<String>, ItemDraft)> = parsed
                    .items
                    .into_iter()
                    .enumerate()
                    .filter(|(idx, _)| index_set.contains(idx))
                    .map(|(_, entry)| entry)
                    .collect();
                if filtered.is_empty() {
                    return Err(CoreError::Validation(
                        "所选条目无效，请重新解析文件".to_string(),
                    ));
                }
                let refs: HashSet<String> = filtered
                    .iter()
                    .filter_map(|(v, _)| v.as_ref().map(|s| s.to_lowercase()))
                    .collect();
                (filtered, Some(refs))
            } else {
                (parsed.items, None)
            };

        let mut vault_name_to_id: HashMap<String, String> = {
            let guard = self.read_state()?;
            guard
                .unlocked
                .as_ref()
                .map(|u| {
                    u.working
                        .vaults
                        .iter()
                        .map(|v| (v.name.to_lowercase(), v.id.clone()))
                        .collect()
                })
                .unwrap_or_default()
        };

        let mut imported_vaults = 0usize;
        if target_vault_id.is_none() {
            for vname in parsed.vaults {
                let key = vname.to_lowercase();
                if let Some(ref refs) = referenced_vaults {
                    if !refs.contains(&key) {
                        continue;
                    }
                }
                if !vault_name_to_id.contains_key(&key) {
                    if let Ok(created) = self.vault_create(&vname, None, None).await {
                        vault_name_to_id.insert(key, created.id);
                        imported_vaults += 1;
                    }
                }
            }
        }

        let mut imported_items = 0usize;
        let mut skipped_items = parsed.skipped_items;
        let mut warnings = parsed.warnings;

        for (opt_vname, mut draft) in selected_items {
            draft.vault_id = if let Some(tid) = target_vault_id {
                tid.to_string()
            } else if let Some(vn) = opt_vname {
                vault_name_to_id
                    .get(&vn.to_lowercase())
                    .cloned()
                    .unwrap_or_else(|| DEFAULT_PERSONAL_VAULT_ID.to_string())
            } else {
                DEFAULT_PERSONAL_VAULT_ID.to_string()
            };

            match self.item_create(draft).await {
                Ok(_) => imported_items += 1,
                Err(e) => {
                    skipped_items += 1;
                    warnings.push(e.to_string());
                }
            }
        }

        Ok(ImportSummary {
            imported_vaults,
            imported_items,
            skipped_items,
            warnings,
        })
    }

    pub fn vault_export_emergency_kit(&self) -> Result<ExportResult, CoreError> {
        let guard = self.read_state()?;
        guard.require_cloud()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        let kdf_label = KdfConfig {
            kdf: acc.kdf_type,
            kdf_iterations: acc.kdf_iterations,
            kdf_memory: acc.kdf_memory,
            kdf_parallelism: acc.kdf_parallelism,
        }
        .label()
        .to_string();
        let display_name = if acc.display_name.trim().is_empty() {
            acc.email
                .split('@')
                .next()
                .unwrap_or("Keysmith User")
                .to_string()
        } else {
            acc.display_name.clone()
        };
        let now = Utc::now();
        let pdf_bytes = generate_emergency_kit_pdf(&EmergencyKitInput {
            email: acc.email.clone(),
            display_name,
            server_url: acc.server_url.clone(),
            kdf_label,
            account_id: acc.id.clone(),
            generated_at: now.format("%Y-%m-%d %H:%M UTC").to_string(),
        });
        Ok(ExportResult {
            file_name: format!("keysmith-emergency-kit-{}.pdf", now.format("%Y%m%d")),
            content: B64.encode(pdf_bytes),
        })
    }

    pub async fn vault_export_with_options(
        &self,
        format: &str,
        master_password: &str,
        export_passphrase: Option<&str>,
        vault_ids: Option<Vec<String>>,
        export_key_file_bytes: Option<Vec<u8>>,
    ) -> Result<ExportResult, CoreError> {
        if master_password.is_empty() {
            return Err(CoreError::Validation(
                "导出前需要输入主密码验证身份".to_string(),
            ));
        }

        let (account, vaults, items, usk) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .clone()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let items: Vec<ItemDetail> = unlocked.working.items.values().cloned().collect();
            (acc, unlocked.working.vaults.clone(), items, cloud.usk.clone())
        };

        // Verify master password before allowing export
        let kdf = KdfConfig {
            kdf: account.kdf_type,
            kdf_iterations: account.kdf_iterations,
            kdf_memory: account.kdf_memory,
            kdf_parallelism: account.kdf_parallelism,
        };
        let pw_owned = master_password.to_string();
        let email_owned = account.email.clone();
        let protected = account.protected_symmetric_key.clone();
        let fmt = format.to_string();
        let pass_owned = export_passphrase.map(|s| s.to_string());

        let (file_name, content) = tokio::task::spawn_blocking(move || {
            let mk = derive_master_key(&pw_owned, &email_owned, &kdf)?;
            let smk = stretch_master_key(&mk)?;
            unprotect_user_symmetric_key(&protected, &smk)
                .map_err(|_| CoreError::auth("主密码校验失败，无法导出"))?;
            let normalized_fmt = fmt.trim().to_ascii_lowercase();
            let effective_pass = if normalized_fmt == "kdbx" {
                match pass_owned.as_deref().filter(|s| !s.is_empty()) {
                    Some(p) => Some(p),
                    None if export_key_file_bytes.as_deref().is_some_and(|b| !b.is_empty()) => None,
                    None => Some(pw_owned.as_str()),
                }
            } else if normalized_fmt == "keysmith" || normalized_fmt == "keysmith_vault" {
                Some(
                    pass_owned
                        .as_deref()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(pw_owned.as_str()),
                )
            } else {
                pass_owned.as_deref()
            };
            build_export_content_with_options(
                &fmt,
                &vaults,
                &items,
                &usk,
                effective_pass,
                export_key_file_bytes.as_deref(),
                vault_ids.as_deref(),
            )
        })
        .await
        .map_err(|e| CoreError::Internal(format!("导出任务执行失败: {e}")))??;

        Ok(ExportResult { file_name, content })
    }

    // --- Local Encrypted Snapshots ---

    pub fn snapshot_list(&self) -> Result<Vec<LocalSnapshotInfo>, CoreError> {
        let guard = self.read_state()?;
        guard.require_cloud()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        let rows = self.storage.list_snapshots(&acc.id)?;
        Ok(rows
            .into_iter()
            .map(|r| LocalSnapshotInfo {
                id: r.id,
                file_name: r.file_name,
                created_at: r.created_at,
                size_bytes: r.payload_enc.len() as u64,
                item_count: r.item_count,
                vault_count: r.vault_count,
            })
            .collect())
    }

    pub fn snapshot_create(&self) -> Result<LocalSnapshotInfo, CoreError> {
        let keep_count = self
            .app_settings_get()
            .map(|s| s.snapshot_keep_count)
            .unwrap_or(5)
            .clamp(1, 50);
        let (account_id, vaults, items, usk) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            let cloud = unlocked.backend.cloud()?;
            let items: Vec<ItemDetail> = unlocked
                .working
                .items
                .values()
                .filter(|i| i.deleted_at.is_none())
                .cloned()
                .collect();
            (
                acc.id.clone(),
                unlocked.working.vaults.clone(),
                items,
                cloud.usk.clone(),
            )
        };

        let (_, payload_enc) =
            build_export_content("keysmith_encrypted_json", &vaults, &items, &usk, None)?;
        let now = Utc::now();
        let id = new_uuid();
        let short_acc = &account_id[..account_id.len().min(8)];
        let file_name = format!(
            "snapshot-{short_acc}-{}-{}.json",
            now.format("%Y%m%d-%H%M%S"),
            &id[..6]
        );
        let created_at = now.to_rfc3339();
        let size_bytes = payload_enc.len() as u64;
        let item_count = items.len();
        let vault_count = vaults.len();

        let snap = StoredSnapshot {
            id: id.clone(),
            account_id,
            file_name: file_name.clone(),
            created_at: created_at.clone(),
            item_count,
            vault_count,
            payload_enc,
        };
        self.storage.insert_snapshot(&snap, keep_count)?;

        Ok(LocalSnapshotInfo {
            id,
            file_name,
            created_at,
            size_bytes,
            item_count,
            vault_count,
        })
    }

    pub async fn snapshot_restore(&self, snapshot_id: &str) -> Result<ImportSummary, CoreError> {
        let (account_id, usk) = {
            let guard = self.read_state()?;
            guard.require_cloud()?;
            let acc = guard
                .account
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            (acc.id.clone(), unlocked.backend.cloud()?.usk.clone())
        };

        let snap = self
            .storage
            .get_snapshot(&account_id, snapshot_id)?
            .ok_or_else(|| CoreError::NotFound("指定的本地快照不存在".to_string()))?;

        let bundle = decrypt_and_parse_keysmith_bundle(&snap.payload_enc, None, Some(&usk))?;

        let mut vault_id_remap: HashMap<String, String> = HashMap::new();
        vault_id_remap.insert(
            DEFAULT_PERSONAL_VAULT_ID.to_string(),
            DEFAULT_PERSONAL_VAULT_ID.to_string(),
        );
        let existing_vaults = {
            let guard = self.read_state()?;
            let unlocked = guard
                .unlocked
                .as_ref()
                .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
            unlocked.working.list_vaults()
        };
        let mut imported_vaults = 0usize;

        for sv in &bundle.vaults {
            if sv.is_default || sv.id == DEFAULT_PERSONAL_VAULT_ID {
                continue;
            }
            if let Some(found) = existing_vaults
                .iter()
                .find(|ev| ev.id == sv.id || ev.name.eq_ignore_ascii_case(&sv.name))
            {
                vault_id_remap.insert(sv.id.clone(), found.id.clone());
            } else if let Ok(created) = self
                .vault_create(&sv.name, Some(&sv.color), Some(&sv.icon))
                .await
            {
                if sv.travel_safe {
                    let _ = self.vault_set_travel_safe(&created.id, true).await;
                }
                vault_id_remap.insert(sv.id.clone(), created.id);
                imported_vaults += 1;
            }
        }

        let existing_ids: HashSet<String> = {
            let guard = self.read_state()?;
            guard
                .unlocked
                .as_ref()
                .map(|u| u.working.items.keys().cloned().collect())
                .unwrap_or_default()
        };

        let mut imported_items = 0usize;
        let mut skipped_items = 0usize;
        let mut warnings = Vec::new();

        for detail in bundle.items {
            let mapped_vault = vault_id_remap
                .get(&detail.vault_id)
                .cloned()
                .unwrap_or_else(|| DEFAULT_PERSONAL_VAULT_ID.to_string());
            let mut draft = detail.to_draft();
            draft.vault_id = mapped_vault;

            let res = if existing_ids.contains(&detail.id) {
                if detail.deleted_at.is_none() {
                    let _ = self.item_restore(&detail.id).await;
                }
                self.item_update(&detail.id, draft).await
            } else {
                draft.id = None;
                self.item_create(draft).await
            };
            match res {
                Ok(_) => imported_items += 1,
                Err(e) => {
                    skipped_items += 1;
                    warnings.push(e.to_string());
                }
            }
        }

        Ok(ImportSummary {
            imported_vaults,
            imported_items,
            skipped_items,
            warnings,
        })
    }

    pub fn snapshot_delete(&self, snapshot_id: &str) -> Result<(), CoreError> {
        let guard = self.read_state()?;
        guard.require_cloud()?;
        let acc = guard
            .account
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("请先登录".to_string()))?;
        self.storage.delete_snapshot(&acc.id, snapshot_id)
    }

    pub fn maybe_create_scheduled_snapshot(&self) {
        let Ok(settings) = self.app_settings_get() else {
            return;
        };
        if settings.snapshot_interval_days == 0 {
            return;
        }
        let should_create = {
            let Ok(guard) = self.read_state() else {
                return;
            };
            if guard.mode == AccountMode::Local {
                return;
            }
            let Some(acc) = guard.account.as_ref() else {
                return;
            };
            if acc.travel_mode {
                return;
            }
            let Some(unlocked) = guard.unlocked.as_ref() else {
                return;
            };
            if unlocked
                .working
                .items
                .values()
                .all(|i| i.deleted_at.is_some())
            {
                return;
            }
            let Ok(existing) = self.storage.list_snapshots(&acc.id) else {
                return;
            };
            match existing.first() {
                None => true,
                Some(latest) => DateTime::parse_from_rfc3339(&latest.created_at)
                    .map(|dt| {
                        Utc::now().signed_duration_since(dt.with_timezone(&Utc))
                            >= Duration::days(settings.snapshot_interval_days as i64)
                    })
                    .unwrap_or(true),
            }
        };
        if should_create {
            let _ = self.snapshot_create();
        }
    }

}

fn detect_image_mime(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A]) {
        Some("image/png")
    } else if bytes.starts_with(&[0xFF, 0xD8, 0xFF]) {
        Some("image/jpeg")
    } else if bytes.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        Some("image/x-icon")
    } else if bytes.starts_with(b"GIF87a") || bytes.starts_with(b"GIF89a") {
        Some("image/gif")
    } else if bytes.len() >= 12 && &bytes[0..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else if bytes.starts_with(b"<svg") || bytes.starts_with(b"<?xml") {
        Some("image/svg+xml")
    } else {
        None
    }
}

fn guess_mime_from_filename(name: &str) -> String {
    let lower = name.to_ascii_lowercase();
    if lower.ends_with(".png") {
        "image/png".to_string()
    } else if lower.ends_with(".jpg") || lower.ends_with(".jpeg") {
        "image/jpeg".to_string()
    } else if lower.ends_with(".gif") {
        "image/gif".to_string()
    } else if lower.ends_with(".webp") {
        "image/webp".to_string()
    } else if lower.ends_with(".svg") {
        "image/svg+xml".to_string()
    } else if lower.ends_with(".pdf") {
        "application/pdf".to_string()
    } else if lower.ends_with(".md") || lower.ends_with(".markdown") {
        "text/markdown".to_string()
    } else if lower.ends_with(".csv") {
        "text/csv".to_string()
    } else if lower.ends_with(".json") {
        "application/json".to_string()
    } else if lower.ends_with(".yml") || lower.ends_with(".yaml") {
        "text/yaml".to_string()
    } else if lower.ends_with(".txt")
        || lower.ends_with(".pem")
        || lower.ends_with(".key")
        || lower.ends_with(".pub")
        || lower.ends_with(".crt")
        || lower.ends_with(".cer")
        || lower.ends_with(".env")
        || lower.ends_with(".toml")
        || lower.ends_with(".ini")
        || lower.ends_with(".conf")
        || lower.ends_with(".log")
        || lower.ends_with(".xml")
    {
        "text/plain".to_string()
    } else {
        "application/octet-stream".to_string()
    }
}
