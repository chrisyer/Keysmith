use super::*;

// --- Vaults & Importers/Exporters ---

#[tauri::command]
pub async fn vault_list(state: State<'_, AppState>) -> Result<Vec<Vault>, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.vault_list()).await?
}

#[tauri::command]
pub async fn vault_create(
    app: AppHandle,
    state: State<'_, AppState>,
    name: String,
    color: Option<String>,
    icon: Option<String>,
) -> Result<Vault, CoreError> {
    let vault = state
        .core
        .vault_create(&name, color.as_deref(), icon.as_deref())
        .await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(vault)
}

#[tauri::command]
pub async fn vault_rename(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    name: String,
) -> Result<Vault, CoreError> {
    let vault = state.core.vault_rename(&id, &name).await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(vault)
}

#[tauri::command]
pub async fn vault_delete(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), CoreError> {
    state.core.vault_delete(&id).await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(())
}

#[tauri::command]
pub async fn vault_set_travel_safe(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    travel_safe: bool,
) -> Result<Vault, CoreError> {
    let vault = state.core.vault_set_travel_safe(&id, travel_safe).await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(vault)
}

#[tauri::command]
pub async fn vault_import_preview(
    state: State<'_, AppState>,
    format: String,
    data: String,
    is_base64: bool,
    import_passphrase: Option<String>,
    import_key_file_path: Option<String>,
    import_key_file_bytes_base64: Option<String>,
    source_file_path: Option<String>,
) -> Result<ImportPreviewResult, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || {
        core.vault_import_preview(
            &format,
            &data,
            is_base64,
            import_passphrase.as_deref(),
            import_key_file_path.as_deref(),
            import_key_file_bytes_base64.as_deref(),
            source_file_path.as_deref(),
        )
    })
    .await?
}

#[tauri::command]
pub async fn vault_import(
    app: AppHandle,
    state: State<'_, AppState>,
    format: String,
    data: String,
    is_base64: bool,
    target_vault_id: Option<String>,
    import_passphrase: Option<String>,
    import_key_file_path: Option<String>,
    import_key_file_bytes_base64: Option<String>,
    source_file_path: Option<String>,
    selected_indices: Option<Vec<usize>>,
) -> Result<ImportSummary, CoreError> {
    let summary = state
        .core
        .vault_import_with_options(
            &format,
            &data,
            is_base64,
            target_vault_id.as_deref(),
            import_passphrase.as_deref(),
            import_key_file_path.as_deref(),
            import_key_file_bytes_base64.as_deref(),
            source_file_path.as_deref(),
            selected_indices.as_deref(),
        )
        .await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(summary)
}

#[tauri::command]
pub async fn vault_export(
    state: State<'_, AppState>,
    format: String,
    master_password: String,
    export_passphrase: Option<String>,
    vault_ids: Option<Vec<String>>,
    verify_key_file_path: Option<String>,
    verify_key_file_bytes_base64: Option<String>,
    export_key_file_path: Option<String>,
    export_key_file_bytes_base64: Option<String>,
) -> Result<ExportResult, CoreError> {
    state
        .core
        .vault_export_with_options(
            &format,
            &master_password,
            export_passphrase.as_deref(),
            VaultExportOptions {
                vault_ids,
                verify_key_file_path,
                verify_key_file_bytes_base64,
                export_key_file_path,
                export_key_file_bytes_base64,
            },
        )
        .await
}

#[tauri::command]
pub async fn vault_export_emergency_kit(
    state: State<'_, AppState>,
) -> Result<ExportResult, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.vault_export_emergency_kit()).await?
}

#[tauri::command]
pub async fn snapshot_list(
    state: State<'_, AppState>,
) -> Result<Vec<LocalSnapshotInfo>, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.snapshot_list()).await?
}

#[tauri::command]
pub async fn snapshot_create(state: State<'_, AppState>) -> Result<LocalSnapshotInfo, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.snapshot_create()).await?
}

#[tauri::command]
pub async fn snapshot_restore(
    app: AppHandle,
    state: State<'_, AppState>,
    snapshot_id: String,
) -> Result<ImportSummary, CoreError> {
    let summary = state.core.snapshot_restore(&snapshot_id).await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(summary)
}

#[tauri::command]
pub async fn snapshot_delete(
    state: State<'_, AppState>,
    snapshot_id: String,
) -> Result<(), CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.snapshot_delete(&snapshot_id)).await?
}

// --- Items & Batch Ops ---

#[tauri::command]
pub async fn item_list(
    state: State<'_, AppState>,
    filter: Option<ItemFilter>,
) -> Result<Vec<ItemSummary>, CoreError> {
    let core = Arc::clone(&state.core);
    let f = filter.unwrap_or_default();
    run_blocking(move || core.item_list(f)).await?
}

#[tauri::command]
pub async fn item_get_all_stats(state: State<'_, AppState>) -> Result<ItemStats, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.item_get_all_stats()).await?
}

#[tauri::command]
pub async fn item_get(
    state: State<'_, AppState>,
    id: String,
) -> Result<Option<ItemDetail>, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.item_get(&id)).await?
}

#[tauri::command]
pub async fn item_create(
    app: AppHandle,
    state: State<'_, AppState>,
    draft: ItemDraft,
) -> Result<ItemDetail, CoreError> {
    let created = state.core.item_create(draft).await?;
    emit_data_changed(&app, true, vec![created.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(created)
}

#[tauri::command]
pub async fn item_update(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    draft: ItemDraft,
) -> Result<ItemDetail, CoreError> {
    let updated = state.core.item_update(&id, draft).await?;
    emit_data_changed(&app, false, vec![updated.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(updated)
}

#[tauri::command]
pub async fn item_update_watchtower_flags(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    flags: WatchtowerFlagsPatch,
) -> Result<ItemDetail, CoreError> {
    let updated = state.core.item_update_watchtower_flags(&id, flags).await?;
    emit_data_changed(&app, false, vec![updated.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(updated)
}

#[tauri::command]
pub async fn item_toggle_favorite(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    favorite: bool,
) -> Result<ItemDetail, CoreError> {
    let updated = state.core.item_toggle_favorite(&id, favorite).await?;
    emit_data_changed(&app, false, vec![updated.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(updated)
}

#[tauri::command]
pub async fn item_duplicate(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<ItemDetail, CoreError> {
    let created = state.core.item_duplicate(&id).await?;
    emit_data_changed(&app, true, vec![created.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(created)
}

#[tauri::command]
pub async fn item_set_archived(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
    archived: bool,
) -> Result<ItemDetail, CoreError> {
    let updated = state.core.item_set_archived(&id, archived).await?;
    emit_data_changed(&app, true, vec![updated.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(updated)
}

#[tauri::command]
pub async fn item_move_vault(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
    target_vault_id: String,
) -> Result<usize, CoreError> {
    let count = state.core.item_move_vault(&ids, &target_vault_id).await?;
    emit_data_changed(&app, true, ids, Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(count)
}

#[tauri::command]
pub async fn item_batch_trash(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
) -> Result<usize, CoreError> {
    let count = state.core.item_batch_trash(&ids).await?;
    emit_data_changed(&app, true, Vec::new(), ids);
    emit_sync_status_and_poke(&app, &state.core);
    Ok(count)
}

#[tauri::command]
pub async fn item_batch_add_tag(
    app: AppHandle,
    state: State<'_, AppState>,
    ids: Vec<String>,
    tag: String,
) -> Result<usize, CoreError> {
    let count = state.core.item_batch_add_tag(&ids, &tag).await?;
    emit_data_changed(&app, false, ids, Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(count)
}

#[tauri::command]
pub async fn item_trash(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), CoreError> {
    state.core.item_trash(&id).await?;
    emit_data_changed(&app, true, Vec::new(), vec![id]);
    emit_sync_status_and_poke(&app, &state.core);
    Ok(())
}

#[tauri::command]
pub async fn item_restore(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), CoreError> {
    state.core.item_restore(&id).await?;
    emit_data_changed(&app, true, vec![id], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(())
}

#[tauri::command]
pub async fn item_delete_permanent(
    app: AppHandle,
    state: State<'_, AppState>,
    id: String,
) -> Result<(), CoreError> {
    state.core.item_delete_permanent(&id).await?;
    emit_data_changed(&app, true, Vec::new(), vec![id]);
    emit_sync_status_and_poke(&app, &state.core);
    Ok(())
}

#[tauri::command]
pub async fn item_empty_trash(app: AppHandle, state: State<'_, AppState>) -> Result<usize, CoreError> {
    let count = state.core.item_empty_trash().await?;
    emit_data_changed(&app, true, Vec::new(), Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(count)
}

// --- Vaultwarden Sends ---

#[tauri::command]
pub async fn send_list(state: State<'_, AppState>) -> Result<Vec<SendItem>, CoreError> {
    state.core.send_list().await
}

#[tauri::command]
pub async fn send_create_text(
    state: State<'_, AppState>,
    input: SendCreateTextInput,
) -> Result<SendItem, CoreError> {
    state.core.send_create_text(input).await
}

#[tauri::command]
pub async fn send_create_file(
    state: State<'_, AppState>,
    input: SendCreateFileInput,
) -> Result<SendItem, CoreError> {
    state.core.send_create_file(input).await
}

#[tauri::command]
pub async fn send_update(
    state: State<'_, AppState>,
    id: String,
    input: SendUpdateInput,
) -> Result<SendItem, CoreError> {
    state.core.send_update(&id, input).await
}

#[tauri::command]
pub async fn send_remove_password(
    state: State<'_, AppState>,
    id: String,
) -> Result<SendItem, CoreError> {
    state.core.send_remove_password(&id).await
}

#[tauri::command]
pub async fn send_delete(state: State<'_, AppState>, id: String) -> Result<(), CoreError> {
    state.core.send_delete(&id).await
}

// --- Attachments ---

#[tauri::command]
pub async fn attachment_upload(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    file_name: String,
    data_base64: String,
) -> Result<ItemAttachment, CoreError> {
    let att = state
        .core
        .attachment_upload(&item_id, &file_name, &data_base64)
        .await?;
    emit_data_changed(&app, false, vec![item_id], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(att)
}

#[tauri::command]
pub async fn attachment_download(
    state: State<'_, AppState>,
    item_id: String,
    attachment_id: String,
) -> Result<AttachmentDownloadResult, CoreError> {
    state
        .core
        .attachment_download(&item_id, &attachment_id)
        .await
}

#[tauri::command]
pub async fn attachment_delete(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    attachment_id: String,
) -> Result<(), CoreError> {
    state
        .core
        .attachment_delete(&item_id, &attachment_id)
        .await?;
    emit_data_changed(&app, false, vec![item_id], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(())
}

// --- Sync ---

#[tauri::command]
pub async fn sync_get_status(state: State<'_, AppState>) -> Result<SyncStatus, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.sync_get_status()).await
}

#[tauri::command]
pub async fn sync_now(
    app: AppHandle,
    state: State<'_, AppState>,
) -> Result<SyncStatus, CoreError> {
    let mut syncing = state.core.sync_get_status();
    syncing.state = SyncStateKind::Syncing;
    let _ = app.emit(EVENT_SYNC_STATUS, syncing);

    match state.core.sync_now().await {
        Ok(status) => {
            let _ = app.emit(EVENT_SYNC_STATUS, status.clone());
            emit_data_changed(&app, true, Vec::new(), Vec::new());
            if let Ok(settings) = state.core.app_settings_get() {
                let _ = app.emit(EVENT_UI_SETTINGS_CHANGED, &settings);
            }
            poke_signalr_only(&state);
            Ok(status)
        }
        Err(err) => {
            let _ = app.emit(EVENT_SYNC_STATUS, state.core.sync_get_status());
            Err(err)
        }
    }
}

// --- TOTP / Generator / Watchtower / SSH / Favicon / Clipboard ---

#[tauri::command]
pub async fn totp_compute(
    state: State<'_, AppState>,
    secret_or_uri: String,
) -> Result<TotpCode, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.totp_compute(&secret_or_uri)).await?
}

#[tauri::command]
pub async fn totp_parse_qr_image(
    state: State<'_, AppState>,
    image_base64: String,
) -> Result<String, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.totp_parse_qr_image(&image_base64)).await?
}

#[tauri::command]
pub async fn totp_scan_screen_qr() -> Result<Option<String>, CoreError> {
    run_blocking(crate::macos::scan_screen_totp_qr).await?
}

#[tauri::command]
pub async fn generator_generate(
    state: State<'_, AppState>,
    options: GeneratorOptions,
) -> Result<GeneratorResult, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.generator_generate(options)).await
}

#[tauri::command]
pub async fn generator_generate_masked_email(
    state: State<'_, AppState>,
    domain_hint: Option<String>,
) -> Result<String, CoreError> {
    state
        .core
        .generator_generate_masked_email(domain_hint.as_deref())
        .await
}

#[tauri::command]
pub async fn generator_history_list(
    state: State<'_, AppState>,
) -> Result<Vec<GeneratorHistoryEntry>, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.generator_history_list()).await?
}

#[tauri::command]
pub async fn generator_history_record(
    state: State<'_, AppState>,
    value: String,
    mode: String,
    entropy_bits: u32,
    source: Option<String>,
) -> Result<GeneratorHistoryEntry, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.generator_history_record(&value, &mode, entropy_bits, source.as_deref()))
        .await?
}

#[tauri::command]
pub async fn generator_history_clear(state: State<'_, AppState>) -> Result<(), CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.generator_history_clear()).await?
}

#[tauri::command]
pub async fn watchtower_scan(
    state: State<'_, AppState>,
    check_hibp: Option<bool>,
) -> Result<WatchtowerReport, CoreError> {
    state
        .core
        .watchtower_scan(check_hibp.unwrap_or(false))
        .await
}


#[tauri::command]
pub async fn favicon_fetch(
    state: State<'_, AppState>,
    host: String,
) -> Result<Option<String>, CoreError> {
    state.core.favicon_fetch(&host).await
}


#[tauri::command]
pub async fn organization_list(state: State<'_, AppState>) -> Result<Vec<OrganizationInfo>, CoreError> {
    let core = Arc::clone(&state.core);
    run_blocking(move || core.organization_list()).await?
}

#[tauri::command]
pub async fn item_share_to_organization(
    app: AppHandle,
    state: State<'_, AppState>,
    item_id: String,
    organization_id: String,
    collection_ids: Vec<String>,
) -> Result<ItemDetail, CoreError> {
    let updated = state
        .core
        .item_share_to_organization(&item_id, &organization_id, collection_ids)
        .await?;
    emit_data_changed(&app, true, vec![updated.id.clone()], Vec::new());
    emit_sync_status_and_poke(&app, &state.core);
    Ok(updated)
}

