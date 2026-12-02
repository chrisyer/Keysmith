use super::*;

impl CloudBackend {
    // --- Vaultwarden Sends (Cloud-only) ---

    pub async fn send_list(&self) -> Result<Vec<SendItem>, CoreError> {
        self.require_cloud()?;
        let (mut account, usk) = {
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
            (acc, unlocked.backend.cloud()?.usk.clone())
        };

        if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            if let Ok(remote_sends) = self
                .with_fresh_token(&mut account, move |tok| {
                    let client = client.clone();
                    let server_url = server_url.clone();
                    async move { client.list_sends(&server_url, &tok).await }
                })
                .await
            {
                self.storage
                    .replace_synced_sends(&account.id, &remote_sends)?;
                let mut sends = HashMap::new();
                let mut send_dtos = HashMap::new();
                let mut send_seeds = HashMap::new();
                for dto in remote_sends {
                    if let Ok((item, seed)) = decode_send_dto(&dto, &usk, &account.server_url) {
                        send_dtos.insert(dto.id.clone(), dto);
                        send_seeds.insert(item.id.clone(), seed);
                        sends.insert(item.id.clone(), item);
                    }
                }
                let mut guard = self.write_state()?;
                if let Some(unlocked) = &mut guard.unlocked {
                    if let Ok(cloud) = unlocked.backend.cloud_mut() {
                        cloud.sends = sends;
                        cloud.send_dtos = send_dtos;
                        cloud.send_seeds = send_seeds;
                    }
                }
            }
        }

        let guard = self.read_state()?;
        let unlocked = guard
            .unlocked
            .as_ref()
            .ok_or_else(|| CoreError::InvalidState("保险库已锁定，请先解锁".to_string()))?;
        let cloud = unlocked.backend.cloud()?;
        let mut out: Vec<SendItem> = cloud.sends.values().cloned().collect();
        out.sort_by(|a, b| b.revision_date.cmp(&a.revision_date));
        Ok(out)
    }

    pub async fn send_create_text(
        &self,
        input: SendCreateTextInput,
    ) -> Result<SendItem, CoreError> {
        self.require_cloud()?;
        if input.name.trim().is_empty() {
            return Err(CoreError::Validation("Send 名称不能为空".to_string()));
        }
        if input.text.is_empty() {
            return Err(CoreError::Validation("Send 文本内容不能为空".to_string()));
        }

        let (mut account, usk) = {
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
            (acc, unlocked.backend.cloud()?.usk.clone())
        };

        let seed = generate_send_seed();
        let payload = encode_send_payload(
            SendType::Text,
            &input.name,
            input.notes.as_deref(),
            Some((&input.text, input.hidden)),
            None,
            input.max_access_count,
            input.expiration_date.as_deref(),
            &input.deletion_date,
            input.password.as_deref(),
            input.disabled,
            input.hide_email,
            &seed,
            &usk,
        )?;

        let dto = if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let p_clone = payload.clone();
            self.with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let p = p_clone.clone();
                async move { client.create_text_send(&server_url, &tok, &p).await }
            })
            .await?
        } else {
            let now = Utc::now().to_rfc3339();
            let local_id = new_uuid();
            let access_id = URL_SAFE_NO_PAD.encode(&seed[..8]);
            SendDto {
                id: local_id,
                access_id,
                send_type: 0,
                name: Some(payload.name),
                notes: payload.notes,
                key: Some(payload.key),
                max_access_count: payload.max_access_count,
                access_count: 0,
                revision_date: Some(now),
                expiration_date: payload.expiration_date,
                deletion_date: payload.deletion_date,
                password: payload.password.map(serde_json::Value::String),
                disabled: payload.disabled,
                hide_email: payload.hide_email,
                text: payload.text,
                file: None,
                extra: Default::default(),
            }
        };

        let (item, decoded_seed) = decode_send_dto(&dto, &usk, &account.server_url)?;
        self.storage.upsert_send(&account.id, &dto)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.send_dtos.insert(dto.id.clone(), dto);
                cloud.send_seeds.insert(item.id.clone(), decoded_seed);
                cloud.sends.insert(item.id.clone(), item.clone());
            }
        }
        Ok(item)
    }

    pub async fn send_create_file(
        &self,
        input: SendCreateFileInput,
    ) -> Result<SendItem, CoreError> {
        self.require_cloud()?;
        const MAX_SEND_FILE_BYTES: usize = 10 * 1024 * 1024;
        if input.name.trim().is_empty() {
            return Err(CoreError::Validation("Send 名称不能为空".to_string()));
        }
        let clean_file_name = input.file_name.trim();
        if clean_file_name.is_empty() {
            return Err(CoreError::Validation("文件名不能为空".to_string()));
        }
        let raw_b64 = input
            .data_base64
            .trim()
            .split_once("base64,")
            .map(|(_, rest)| rest)
            .unwrap_or_else(|| input.data_base64.trim());
        let raw_bytes = B64
            .decode(raw_b64)
            .map_err(|e| CoreError::Validation(format!("文件 Base64 解码失败: {e}")))?;
        if raw_bytes.len() > MAX_SEND_FILE_BYTES {
            return Err(CoreError::Validation(
                "文件大小超过客户端上限 (10 MB)".to_string(),
            ));
        }

        let (mut account, usk) = {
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
            (acc, unlocked.backend.cloud()?.usk.clone())
        };

        let seed = generate_send_seed();
        let send_key = derive_send_key(&seed)?;
        let enc_bytes = encrypt_send_buffer(&raw_bytes, send_key.enc_key(), send_key.mac_key())?;
        let enc_size = enc_bytes.len() as u64;

        let payload = encode_send_payload(
            SendType::File,
            &input.name,
            input.notes.as_deref(),
            None,
            Some((clean_file_name, enc_size)),
            input.max_access_count,
            input.expiration_date.as_deref(),
            &input.deletion_date,
            input.password.as_deref(),
            input.disabled,
            input.hide_email,
            &seed,
            &usk,
        )?;
        let enc_file_name = payload
            .file
            .as_ref()
            .and_then(|f| f.file_name.clone())
            .unwrap_or_else(|| clean_file_name.to_string());

        let dto = if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let p_clone = payload.clone();
            let fname_clone = enc_file_name.clone();
            let bytes_clone = enc_bytes.clone();
            self.with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let p = p_clone.clone();
                let fname = fname_clone.clone();
                let bytes = bytes_clone.clone();
                async move {
                    client
                        .create_file_send(&server_url, &tok, &p, &fname, bytes)
                        .await
                }
            })
            .await?
        } else {
            let now = Utc::now().to_rfc3339();
            let local_id = new_uuid();
            let access_id = URL_SAFE_NO_PAD.encode(&seed[..8]);
            SendDto {
                id: local_id,
                access_id,
                send_type: 1,
                name: Some(payload.name),
                notes: payload.notes,
                key: Some(payload.key),
                max_access_count: payload.max_access_count,
                access_count: 0,
                revision_date: Some(now),
                expiration_date: payload.expiration_date,
                deletion_date: payload.deletion_date,
                password: payload.password.map(serde_json::Value::String),
                disabled: payload.disabled,
                hide_email: payload.hide_email,
                text: None,
                file: Some(SendFileDto {
                    id: Some(new_uuid()),
                    file_name: Some(enc_file_name),
                    size: Some(serde_json::Value::from(raw_bytes.len() as u64)),
                    size_name: Some(format_size_bytes(raw_bytes.len() as u64)),
                    extra: Default::default(),
                }),
                extra: Default::default(),
            }
        };

        let (item, decoded_seed) = decode_send_dto(&dto, &usk, &account.server_url)?;
        self.storage.upsert_send(&account.id, &dto)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.send_dtos.insert(dto.id.clone(), dto);
                cloud.send_seeds.insert(item.id.clone(), decoded_seed);
                cloud.sends.insert(item.id.clone(), item.clone());
            }
        }
        Ok(item)
    }

    pub async fn send_update(
        &self,
        id: &str,
        input: SendUpdateInput,
    ) -> Result<SendItem, CoreError> {
        self.require_cloud()?;
        if input.name.trim().is_empty() {
            return Err(CoreError::Validation("Send 名称不能为空".to_string()));
        }

        let (mut account, usk, existing_item, existing_dto, seed) = {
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
            let existing = cloud
                .sends
                .get(id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("Send 不存在".to_string()))?;
            let dto = cloud.send_dtos.get(id).cloned();
            let seed = cloud
                .send_seeds
                .get(id)
                .cloned()
                .unwrap_or_else(generate_send_seed);
            (acc, cloud.usk.clone(), existing, dto, seed)
        };

        let effective_text = match existing_item.send_type {
            SendType::Text => Some((
                input
                    .text
                    .as_deref()
                    .or(existing_item.text.as_deref())
                    .unwrap_or(""),
                input.hidden.unwrap_or(existing_item.hidden),
            )),
            SendType::File => None,
        };
        let effective_file = match existing_item.send_type {
            SendType::File => Some((
                existing_item.file_name.as_deref().unwrap_or("file.bin"),
                existing_item.file_size.unwrap_or(0),
            )),
            SendType::Text => None,
        };

        let mut payload = encode_send_payload(
            existing_item.send_type,
            &input.name,
            input.notes.as_deref(),
            effective_text.map(|(t, h)| (t, h)),
            effective_file,
            input.max_access_count,
            input.expiration_date.as_deref(),
            &input.deletion_date,
            input.password.as_deref(),
            input.disabled,
            input.hide_email,
            &seed,
            &usk,
        )?;
        payload.file_length = None;

        let dto = if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            let p_clone = payload.clone();
            self.with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let id = id_owned.clone();
                let p = p_clone.clone();
                async move { client.update_send(&server_url, &tok, &id, &p).await }
            })
            .await?
        } else {
            let mut next = existing_dto.unwrap_or_default();
            next.id = existing_item.id.clone();
            next.access_id = existing_item.access_id.clone();
            next.name = Some(payload.name);
            next.notes = payload.notes;
            next.key = Some(payload.key);
            next.max_access_count = payload.max_access_count;
            next.expiration_date = payload.expiration_date;
            next.deletion_date = payload.deletion_date;
            next.revision_date = Some(Utc::now().to_rfc3339());
            if let Some(pw) = payload.password {
                next.password = Some(serde_json::Value::String(pw));
            }
            next.disabled = payload.disabled;
            next.hide_email = payload.hide_email;
            if payload.text.is_some() {
                next.text = payload.text;
            }
            next
        };

        let (item, decoded_seed) = decode_send_dto(&dto, &usk, &account.server_url)?;
        self.storage.upsert_send(&account.id, &dto)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.send_dtos.insert(dto.id.clone(), dto);
                cloud.send_seeds.insert(item.id.clone(), decoded_seed);
                cloud.sends.insert(item.id.clone(), item.clone());
            }
        }
        Ok(item)
    }

    pub async fn send_remove_password(&self, id: &str) -> Result<SendItem, CoreError> {
        self.require_cloud()?;
        let (mut account, usk, existing_dto) = {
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
            let dto = cloud
                .send_dtos
                .get(id)
                .cloned()
                .ok_or_else(|| CoreError::NotFound("Send 不存在".to_string()))?;
            (acc, cloud.usk.clone(), dto)
        };

        let dto = if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            self.with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let id = id_owned.clone();
                async move { client.remove_send_password(&server_url, &tok, &id).await }
            })
            .await?
        } else {
            let mut next = existing_dto;
            next.password = None;
            next.revision_date = Some(Utc::now().to_rfc3339());
            next
        };

        let (item, decoded_seed) = decode_send_dto(&dto, &usk, &account.server_url)?;
        self.storage.upsert_send(&account.id, &dto)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.send_dtos.insert(dto.id.clone(), dto);
                cloud.send_seeds.insert(item.id.clone(), decoded_seed);
                cloud.sends.insert(item.id.clone(), item.clone());
            }
        }
        Ok(item)
    }

    pub async fn send_delete(&self, id: &str) -> Result<(), CoreError> {
        self.require_cloud()?;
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

        if self.has_online_session() {
            let client = self.client.clone();
            let server_url = account.server_url.clone();
            let id_owned = id.to_string();
            self.with_fresh_token(&mut account, move |tok| {
                let client = client.clone();
                let server_url = server_url.clone();
                let id = id_owned.clone();
                async move { client.delete_send(&server_url, &tok, &id).await }
            })
            .await?;
        }

        self.storage.delete_send_row(id)?;

        let mut guard = self.write_state()?;
        if let Some(unlocked) = &mut guard.unlocked {
            if let Ok(cloud) = unlocked.backend.cloud_mut() {
                cloud.sends.remove(id);
                cloud.send_dtos.remove(id);
                cloud.send_seeds.remove(id);
            }
        }
        Ok(())
    }

}
