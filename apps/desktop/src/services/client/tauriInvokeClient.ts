import { listen, type UnlistenFn } from '@tauri-apps/api/event';
import type {
  AccountSummary,
  AppSettings,
  AppSettingsPatch,
  AppUpdateInfo,
  AttachmentDownloadResult,
  BrowserIntegrationStatus,
  DebugLogStatus,
  ExportResult,
  GeneratorHistoryEntry,
  GeneratorMode,
  GeneratorOptions,
  GeneratorResult,
  ImportPreviewResult,
  ImportSummary,
  ItemAttachment,
  ItemDetail,
  ItemDraft,
  ItemFilter,
  ItemStats,
  ItemSummary,
  KdfConfig,
  LocalSnapshotInfo,
  LocalSyncResult,
  LocalVaultChangeCredentialsInput,
  LocalVaultCreateInput,
  LocalVaultHeaderInfo,
  LocalVaultOpenInput,
  LocalVaultProfile,
  OrganizationInfo,
  PlatformCapabilities,
  SendCreateFileInput,
  SendCreateTextInput,
  SendItem,
  SendUpdateInput,
  SessionPreferencesPatch,
  SessionState,
  SshAgentStatus,
  SshConfigFixResult,
  GitSshSigningStatus,
  SshKeyPair,
  SyncStatus,
  TotpCode,
  Vault,
  WatchtowerFlags,
  WatchtowerReport,
} from '../../types/domain';
import {
  invokeCore,
  isCommandMissingError,
  type EventListener,
  type ExtendedExportFormat,
  type ExtendedImportFormat,
  type KeysmithClient,
  type LargeTypePayload,
  type LocalItemHistoryEntry,
  type LocalMergeConflictOptions,
  type LocalSyncNowOptions,
  type ServerCheckResult,
  type TauriEventMap,
  type VaultExportOptions,
  type VaultImportOptions,
} from './types';

export class KeysmithTauriClient implements KeysmithClient {
  onEvent<K extends keyof TauriEventMap>(event: K, listener: EventListener<K>): () => void {
    let unlisten: UnlistenFn | null = null;
    let disposed = false;

    void listen<TauriEventMap[K]>(event, (e) => {
      if (!disposed) {
        listener(e.payload);
      }
    }).then((fn) => {
      if (disposed) {
        fn();
      } else {
        unlisten = fn;
      }
    });

    return () => {
      disposed = true;
      if (unlisten) {
        unlisten();
        unlisten = null;
      }
    };
  }

  authPrelogin(serverUrl: string, email: string, allowInsecureHttp = false): Promise<KdfConfig> {
    return invokeCore<KdfConfig>('auth_prelogin', { serverUrl, email, allowInsecureHttp });
  }

  authCheckServer(serverUrl: string, allowInsecureHttp = false): Promise<ServerCheckResult> {
    return invokeCore<ServerCheckResult>('auth_check_server', { serverUrl, allowInsecureHttp });
  }

  authLogin(params: {
    serverUrl: string;
    email: string;
    masterPassword: string;
    twoFactorCode?: string;
    twoFactorProvider?: number;
    twoFactorRemember?: boolean;
    allowInsecureHttp?: boolean;
  }): Promise<SessionState> {
    return invokeCore<SessionState>('auth_login', {
      serverUrl: params.serverUrl,
      email: params.email,
      masterPassword: params.masterPassword,
      twoFactorCode: params.twoFactorCode ?? null,
      twoFactorProvider: params.twoFactorProvider ?? null,
      twoFactorRemember: params.twoFactorRemember ?? false,
      allowInsecureHttp: params.allowInsecureHttp ?? false,
    });
  }

  authSendEmailTwoFactor(params: {
    serverUrl: string;
    email: string;
    masterPassword: string;
    allowInsecureHttp?: boolean;
  }): Promise<void> {
    return invokeCore<void>('auth_send_email_two_factor', {
      serverUrl: params.serverUrl,
      email: params.email,
      masterPassword: params.masterPassword,
      allowInsecureHttp: params.allowInsecureHttp ?? false,
    });
  }

  authRecoverTwoFactor(params: {
    serverUrl: string;
    email: string;
    masterPassword: string;
    recoveryCode: string;
    allowInsecureHttp?: boolean;
  }): Promise<void> {
    return invokeCore<void>('auth_recover_two_factor', {
      serverUrl: params.serverUrl,
      email: params.email,
      masterPassword: params.masterPassword,
      recoveryCode: params.recoveryCode,
      allowInsecureHttp: params.allowInsecureHttp ?? false,
    });
  }

  authTwoFactorDeviceStatus(): Promise<boolean> {
    return invokeCore<boolean>('auth_two_factor_device_status');
  }

  authForgetTwoFactorDevice(): Promise<void> {
    return invokeCore<void>('auth_forget_two_factor_device');
  }

  authOpenWebauthnWindow(params: {
    serverUrl: string;
    challengeJson: string;
    headerText: string;
    btnText: string;
    btnReturnText: string;
    allowInsecureHttp?: boolean;
  }): Promise<void> {
    return invokeCore<void>('auth_open_webauthn_window', {
      serverUrl: params.serverUrl,
      challengeJson: params.challengeJson,
      headerText: params.headerText,
      btnText: params.btnText,
      btnReturnText: params.btnReturnText,
      allowInsecureHttp: params.allowInsecureHttp ?? false,
    });
  }

  authOpenWebauthnExternal(params: {
    serverUrl: string;
    challengeJson: string;
    headerText: string;
    btnText: string;
    btnReturnText: string;
    allowInsecureHttp?: boolean;
  }): Promise<void> {
    return invokeCore<void>('auth_open_webauthn_external', {
      serverUrl: params.serverUrl,
      challengeJson: params.challengeJson,
      headerText: params.headerText,
      btnText: params.btnText,
      btnReturnText: params.btnReturnText,
      allowInsecureHttp: params.allowInsecureHttp ?? false,
    });
  }

  authRegister(params: {
    serverUrl: string;
    email: string;
    name: string;
    masterPassword: string;
    kdfConfig?: KdfConfig;
    allowInsecureHttp?: boolean;
  }): Promise<SessionState> {
    return invokeCore<SessionState>('auth_register', {
      serverUrl: params.serverUrl,
      email: params.email,
      name: params.name,
      masterPassword: params.masterPassword,
      kdfConfig: params.kdfConfig ?? null,
      allowInsecureHttp: params.allowInsecureHttp ?? false,
    });
  }

  authLogout(clearLocalCache = false): Promise<void> {
    return invokeCore<void>('auth_logout', { clearLocalCache });
  }

  sessionGetState(): Promise<SessionState> {
    return invokeCore<SessionState>('session_get_state');
  }

  sessionUpdatePreferences(patch: SessionPreferencesPatch): Promise<SessionState> {
    return invokeCore<SessionState>('session_update_preferences', { patch });
  }

  sessionUnlockPassword(masterPassword: string): Promise<SessionState> {
    return invokeCore<SessionState>('session_unlock_password', { masterPassword });
  }

  sessionUnlockBiometric(): Promise<SessionState> {
    return invokeCore<SessionState>('session_unlock_biometric');
  }

  sessionEnablePin(pin: string, requireMasterPasswordOnRestart: boolean): Promise<SessionState> {
    return invokeCore<SessionState>('session_enable_pin', { pin, requireMasterPasswordOnRestart });
  }

  sessionDisablePin(): Promise<SessionState> {
    return invokeCore<SessionState>('session_disable_pin');
  }

  sessionUnlockPin(pin: string): Promise<SessionState> {
    return invokeCore<SessionState>('session_unlock_pin', { pin });
  }

  sessionLock(reason = 'manual'): Promise<void> {
    return invokeCore<void>('session_lock', { reason });
  }

  sessionTouchActivity(): Promise<void> {
    return invokeCore<void>('session_touch_activity');
  }

  accountUpdateProfile(displayName: string): Promise<{
    rpId: string;
    userId: string;
    name: string;
    displayName: string;
  }> {
    return invokeCore('account_update_profile', { displayName });
  }

  accountList(): Promise<AccountSummary[]> {
    return invokeCore<AccountSummary[]>('account_list');
  }

  accountSwitch(accountId: string): Promise<SessionState> {
    return invokeCore<SessionState>('account_switch', { accountId });
  }

  accountRemove(accountId: string, clearLocalCache = true): Promise<SessionState> {
    return invokeCore<SessionState>('account_remove', { accountId, clearLocalCache });
  }

  vaultList(): Promise<Vault[]> {
    return invokeCore<Vault[]>('vault_list');
  }

  vaultCreate(name: string, color = '#0572EC', icon = 'folder'): Promise<Vault> {
    return invokeCore<Vault>('vault_create', { name, color, icon });
  }

  vaultRename(id: string, name: string): Promise<Vault> {
    return invokeCore<Vault>('vault_rename', { id, name });
  }

  vaultDelete(id: string): Promise<void> {
    return invokeCore<void>('vault_delete', { id });
  }

  vaultSetTravelSafe(id: string, travelSafe: boolean): Promise<Vault> {
    return invokeCore<Vault>('vault_set_travel_safe', { id, travelSafe });
  }

  vaultImportPreview(
    format: ExtendedImportFormat,
    data: string,
    isBase64: boolean,
    importPassphrase?: string,
    options?: Omit<VaultImportOptions, 'selectedIndices'>,
  ): Promise<ImportPreviewResult> {
    return invokeCore<ImportPreviewResult>('vault_import_preview', {
      format,
      data,
      isBase64,
      importPassphrase: importPassphrase && importPassphrase.length > 0 ? importPassphrase : null,
      importKeyFilePath: options?.importKeyFilePath?.trim() || null,
      importKeyFileBytesBase64: options?.importKeyFileBytesBase64?.trim() || null,
      sourceFilePath: options?.sourceFilePath?.trim() || null,
    });
  }

  vaultImport(
    format: ExtendedImportFormat,
    data: string,
    isBase64: boolean,
    targetVaultId?: string | null,
    importPassphrase?: string,
    options?: VaultImportOptions,
  ): Promise<ImportSummary> {
    return invokeCore<ImportSummary>('vault_import', {
      format,
      data,
      isBase64,
      targetVaultId: targetVaultId ?? null,
      importPassphrase: importPassphrase && importPassphrase.length > 0 ? importPassphrase : null,
      importKeyFilePath: options?.importKeyFilePath?.trim() || null,
      importKeyFileBytesBase64: options?.importKeyFileBytesBase64?.trim() || null,
      sourceFilePath: options?.sourceFilePath?.trim() || null,
      selectedIndices: options?.selectedIndices ?? null,
    });
  }

  vaultExport(
    format: ExtendedExportFormat,
    masterPassword: string,
    exportPassphrase?: string,
    options?: VaultExportOptions,
  ): Promise<ExportResult> {
    return invokeCore<ExportResult>('vault_export', {
      format,
      masterPassword,
      exportPassphrase: exportPassphrase && exportPassphrase.length > 0 ? exportPassphrase : null,
      vaultIds: options?.vaultIds ?? null,
      verifyKeyFilePath: options?.verifyKeyFilePath?.trim() || null,
      verifyKeyFileBytesBase64: options?.verifyKeyFileBytesBase64?.trim() || null,
      exportKeyFilePath: options?.exportKeyFilePath?.trim() || null,
      exportKeyFileBytesBase64: options?.exportKeyFileBytesBase64?.trim() || null,
    });
  }

  vaultExportEmergencyKit(): Promise<ExportResult> {
    return invokeCore<ExportResult>('vault_export_emergency_kit');
  }

  async localVaultInspectHeader(path: string): Promise<LocalVaultHeaderInfo> {
    return invokeCore<LocalVaultHeaderInfo>('local_vault_inspect_header', { path });
  }

  async localVaultCreate(input: LocalVaultCreateInput): Promise<SessionState> {
    return invokeCore<SessionState>('local_vault_create', { input });
  }

  async localVaultOpen(input: LocalVaultOpenInput): Promise<SessionState> {
    return invokeCore<SessionState>('local_vault_open', { input });
  }

  async localVaultUnlockBiometric(vaultId?: string, customReason?: string): Promise<SessionState> {
    try {
      return await invokeCore<SessionState>('local_vault_unlock_biometric', {
        vaultId: vaultId ?? null,
        customReason: customReason ?? null,
      });
    } catch (err) {
      if (isCommandMissingError(err)) {
        return this.sessionUnlockBiometric();
      }
      throw err;
    }
  }

  async localVaultChangeCredentials(
    input: LocalVaultChangeCredentialsInput,
  ): Promise<SessionState> {
    return invokeCore<SessionState>('local_vault_change_credentials', { input });
  }

  async localVaultSyncNow(options?: LocalSyncNowOptions): Promise<LocalSyncResult> {
    return invokeCore<LocalSyncResult>('local_vault_sync_now', {
      remotePassword: options?.remotePassword ?? null,
      remoteKeyFilePath: options?.remoteKeyFilePath ?? null,
      remoteKeyFileBytesBase64: options?.remoteKeyFileBytesBase64 ?? null,
    });
  }

  async localVaultListConflictCopies(): Promise<string[]> {
    try {
      return await invokeCore<string[]>('local_vault_list_conflict_copies');
    } catch (err) {
      if (isCommandMissingError(err)) return [];
      throw err;
    }
  }

  async localVaultMergeConflictCopies(
    paths: string[],
    options?: LocalMergeConflictOptions,
  ): Promise<LocalSyncResult> {
    return invokeCore<LocalSyncResult>('local_vault_merge_conflict_copies', {
      paths,
      conflictPassword: options?.conflictPassword ?? null,
      conflictKeyFilePath: options?.conflictKeyFilePath ?? null,
      conflictKeyFileBytesBase64: options?.conflictKeyFileBytesBase64 ?? null,
    });
  }

  async localVaultSetTarget(path: string): Promise<SessionState> {
    return invokeCore<SessionState>('local_vault_set_target', { path });
  }

  async localVaultListProfiles(): Promise<LocalVaultProfile[]> {
    try {
      return await invokeCore<LocalVaultProfile[]>('local_vault_list_profiles');
    } catch (err) {
      if (isCommandMissingError(err)) return [];
      throw err;
    }
  }

  async localVaultSwitch(vaultId: string): Promise<SessionState> {
    return invokeCore<SessionState>('local_vault_switch', { vaultId });
  }

  async localVaultRemoveProfile(vaultId: string): Promise<void> {
    try {
      await invokeCore<void>('local_vault_remove_profile', { vaultId });
    } catch (err) {
      if (isCommandMissingError(err)) return;
      throw err;
    }
  }

  async localVaultExportEmergencyKit(): Promise<ExportResult> {
    try {
      return await invokeCore<ExportResult>('local_vault_export_emergency_kit');
    } catch (err) {
      if (isCommandMissingError(err)) {
        return this.vaultExportEmergencyKit();
      }
      throw err;
    }
  }

  async localVaultGetItemHistory(itemId: string): Promise<LocalItemHistoryEntry[]> {
    try {
      return await invokeCore<LocalItemHistoryEntry[]>('local_vault_get_item_history', { itemId });
    } catch (err) {
      if (isCommandMissingError(err)) return [];
      throw err;
    }
  }

  async localVaultTakePendingOpenPath(): Promise<string | null> {
    try {
      return await invokeCore<string | null>('local_vault_take_pending_open_path');
    } catch (err) {
      if (isCommandMissingError(err)) return null;
      throw err;
    }
  }

  snapshotList(): Promise<LocalSnapshotInfo[]> {
    return invokeCore<LocalSnapshotInfo[]>('snapshot_list');
  }

  snapshotCreate(): Promise<LocalSnapshotInfo> {
    return invokeCore<LocalSnapshotInfo>('snapshot_create');
  }

  snapshotRestore(snapshotId: string): Promise<ImportSummary> {
    return invokeCore<ImportSummary>('snapshot_restore', { snapshotId });
  }

  snapshotDelete(snapshotId: string): Promise<void> {
    return invokeCore<void>('snapshot_delete', { snapshotId });
  }

  organizationList(): Promise<OrganizationInfo[]> {
    return invokeCore<OrganizationInfo[]>('organization_list');
  }

  itemShareToOrganization(
    itemId: string,
    organizationId: string,
    collectionIds: string[],
  ): Promise<ItemDetail> {
    return invokeCore<ItemDetail>('item_share_to_organization', {
      itemId,
      organizationId,
      collectionIds,
    });
  }

  itemList(filter: ItemFilter = {}): Promise<ItemSummary[]> {
    return invokeCore<ItemSummary[]>('item_list', { filter });
  }

  itemGetAllStats(): Promise<ItemStats> {
    return invokeCore<ItemStats>('item_get_all_stats');
  }

  itemGet(id: string): Promise<ItemDetail | null> {
    return invokeCore<ItemDetail | null>('item_get', { id });
  }

  itemCreate(draft: ItemDraft): Promise<ItemDetail> {
    return invokeCore<ItemDetail>('item_create', { draft });
  }

  itemUpdate(id: string, draft: ItemDraft): Promise<ItemDetail> {
    return invokeCore<ItemDetail>('item_update', { id, draft });
  }

  itemUpdateWatchtowerFlags(id: string, flags: Partial<WatchtowerFlags>): Promise<ItemDetail> {
    return invokeCore<ItemDetail>('item_update_watchtower_flags', { id, flags });
  }

  itemToggleFavorite(id: string, favorite: boolean): Promise<ItemDetail> {
    return invokeCore<ItemDetail>('item_toggle_favorite', { id, favorite });
  }

  itemDuplicate(id: string): Promise<ItemDetail> {
    return invokeCore<ItemDetail>('item_duplicate', { id });
  }

  itemSetArchived(id: string, archived: boolean): Promise<ItemDetail> {
    return invokeCore<ItemDetail>('item_set_archived', { id, archived });
  }

  itemMoveVault(ids: string[], targetVaultId: string): Promise<number> {
    return invokeCore<number>('item_move_vault', { ids, targetVaultId });
  }

  itemBatchTrash(ids: string[]): Promise<number> {
    return invokeCore<number>('item_batch_trash', { ids });
  }

  itemBatchAddTag(ids: string[], tag: string): Promise<number> {
    return invokeCore<number>('item_batch_add_tag', { ids, tag });
  }

  itemTrash(id: string): Promise<void> {
    return invokeCore<void>('item_trash', { id });
  }

  itemRestore(id: string): Promise<void> {
    return invokeCore<void>('item_restore', { id });
  }

  itemDeletePermanent(id: string): Promise<void> {
    return invokeCore<void>('item_delete_permanent', { id });
  }

  itemEmptyTrash(): Promise<number> {
    return invokeCore<number>('item_empty_trash');
  }

  sendList(): Promise<SendItem[]> {
    return invokeCore<SendItem[]>('send_list');
  }

  sendCreateText(input: SendCreateTextInput): Promise<SendItem> {
    return invokeCore<SendItem>('send_create_text', { input });
  }

  sendCreateFile(input: SendCreateFileInput): Promise<SendItem> {
    return invokeCore<SendItem>('send_create_file', { input });
  }

  sendUpdate(id: string, input: SendUpdateInput): Promise<SendItem> {
    return invokeCore<SendItem>('send_update', { id, input });
  }

  sendRemovePassword(id: string): Promise<SendItem> {
    return invokeCore<SendItem>('send_remove_password', { id });
  }

  sendDelete(id: string): Promise<void> {
    return invokeCore<void>('send_delete', { id });
  }

  attachmentUpload(itemId: string, fileName: string, dataBase64: string): Promise<ItemAttachment> {
    return invokeCore<ItemAttachment>('attachment_upload', { itemId, fileName, dataBase64 });
  }

  attachmentDownload(itemId: string, attachmentId: string): Promise<AttachmentDownloadResult> {
    return invokeCore<AttachmentDownloadResult>('attachment_download', { itemId, attachmentId });
  }

  attachmentDelete(itemId: string, attachmentId: string): Promise<void> {
    return invokeCore<void>('attachment_delete', { itemId, attachmentId });
  }

  syncGetStatus(): Promise<SyncStatus> {
    return invokeCore<SyncStatus>('sync_get_status');
  }

  syncNow(): Promise<SyncStatus> {
    return invokeCore<SyncStatus>('sync_now');
  }

  totpCompute(secretOrUri: string): Promise<TotpCode> {
    return invokeCore<TotpCode>('totp_compute', { secretOrUri });
  }

  totpParseQrImage(imageBase64: string): Promise<string> {
    return invokeCore<string>('totp_parse_qr_image', { imageBase64 });
  }

  totpScanScreenQr(): Promise<string | null> {
    return invokeCore<string | null>('totp_scan_screen_qr');
  }

  generatorGenerate(options: GeneratorOptions): Promise<GeneratorResult> {
    return invokeCore<GeneratorResult>('generator_generate', { options });
  }

  generatorGenerateMaskedEmail(domainHint?: string): Promise<string> {
    return invokeCore<string>('generator_generate_masked_email', {
      domainHint: domainHint?.trim() || null,
    });
  }

  generatorHistoryList(): Promise<GeneratorHistoryEntry[]> {
    return invokeCore<GeneratorHistoryEntry[]>('generator_history_list');
  }

  generatorHistoryRecord(
    value: string,
    mode: GeneratorMode | 'masked_email' | string,
    entropyBits: number,
    source?: string,
  ): Promise<GeneratorHistoryEntry> {
    return invokeCore<GeneratorHistoryEntry>('generator_history_record', {
      value,
      mode,
      entropyBits,
      source: source ?? null,
    });
  }

  generatorHistoryClear(): Promise<void> {
    return invokeCore<void>('generator_history_clear');
  }

  watchtowerScan(checkHibp = false): Promise<WatchtowerReport> {
    return invokeCore<WatchtowerReport>('watchtower_scan', { checkHibp });
  }

  sshGenerateEd25519(comment?: string): Promise<SshKeyPair> {
    return invokeCore<SshKeyPair>('ssh_generate_ed25519', { comment: comment ?? null });
  }

  sshAgentSocketPath(): Promise<string> {
    return invokeCore<string>('ssh_agent_socket_path');
  }

  sshAgentGetStatus(): Promise<SshAgentStatus> {
    return invokeCore<SshAgentStatus>('ssh_agent_get_status');
  }

  sshAgentConfigureSshConfig(enable: boolean): Promise<SshAgentStatus> {
    return invokeCore<SshAgentStatus>('ssh_agent_configure_ssh_config', { enable });
  }

  sshAgentFixSshConfigConflict(): Promise<SshConfigFixResult> {
    return invokeCore<SshConfigFixResult>('ssh_agent_fix_ssh_config_conflict');
  }

  sshGitGetSigningStatus(): Promise<GitSshSigningStatus> {
    return invokeCore<GitSshSigningStatus>('ssh_git_get_signing_status');
  }

  sshGitConfigureSigning(publicKey: string, signTags?: boolean): Promise<GitSshSigningStatus> {
    return invokeCore<GitSshSigningStatus>('ssh_git_configure_signing', {
      publicKey,
      signTags: signTags ?? null,
    });
  }

  sshGitClearSigning(): Promise<GitSshSigningStatus> {
    return invokeCore<GitSshSigningStatus>('ssh_git_clear_signing');
  }

  autofillAutoType(
    itemId: string,
    mode: 'credentials' | 'username' | 'password' | 'totp' = 'credentials',
    submit = true,
  ): Promise<void> {
    return invokeCore<void>('autofill_auto_type', { itemId, mode, submit });
  }

  faviconFetch(host: string): Promise<string | null> {
    return invokeCore<string | null>('favicon_fetch', { host });
  }

  clipboardCopySecret(text: string, label: string, isSensitive: boolean): Promise<void> {
    return invokeCore<void>('clipboard_copy_secret', { text, label, isSensitive });
  }

  clipboardClearNow(): Promise<void> {
    return invokeCore<void>('clipboard_clear_now');
  }

  clipboardReadImageBase64(): Promise<string | null> {
    return invokeCore<string | null>('clipboard_read_image_base64');
  }

  windowMainReady(): Promise<void> {
    return invokeCore<void>('window_main_ready');
  }

  windowSetCompactLock(compact: boolean): Promise<void> {
    return invokeCore<void>('window_set_compact_lock', { compact });
  }

  windowOpenLargeType(label: string, value: string): Promise<void> {
    return invokeCore<void>('window_open_large_type', { label, value });
  }

  windowCloseLargeType(): Promise<void> {
    return invokeCore<void>('window_close_large_type');
  }

  windowSetLargeTypePin(pinned: boolean): Promise<void> {
    return invokeCore<void>('window_set_large_type_pin', { pinned });
  }

  largeTypeGetPayload(): Promise<LargeTypePayload | null> {
    return invokeCore<LargeTypePayload | null>('large_type_get_payload');
  }

  windowToggleQuickAccess(): Promise<void> {
    return invokeCore<void>('window_toggle_quick_access');
  }

  windowHideQuickAccess(): Promise<void> {
    return invokeCore<void>('window_hide_quick_access');
  }

  windowFocusMainItem(itemId: string): Promise<void> {
    return invokeCore<void>('window_focus_main_item', { itemId });
  }

  windowOpenGenerator(): Promise<void> {
    return invokeCore<void>('window_open_generator');
  }

  windowToggleGenerator(): Promise<void> {
    return invokeCore<void>('window_toggle_generator');
  }

  windowCloseGenerator(): Promise<void> {
    return invokeCore<void>('window_close_generator');
  }

  systemOpenUrl(url: string): Promise<void> {
    return invokeCore<void>('system_open_url', { url });
  }

  browserIntegrationStatus(): Promise<BrowserIntegrationStatus> {
    return invokeCore<BrowserIntegrationStatus>('browser_integration_status');
  }

  browserIntegrationConfigure(extraExtensionId?: string): Promise<BrowserIntegrationStatus> {
    return invokeCore<BrowserIntegrationStatus>('browser_integration_configure', {
      extraExtensionId: extraExtensionId?.trim() || null,
    });
  }

  browserOpenExtensionFolder(): Promise<string> {
    return invokeCore<string>('browser_open_extension_folder');
  }

  appCheckUpdateInfo(): Promise<AppUpdateInfo> {
    return invokeCore<AppUpdateInfo>('app_check_update_info');
  }

  appInstallUpdate(version?: string): Promise<void> {
    return invokeCore<void>('app_install_update', { version });
  }

  appSettingsGet(): Promise<AppSettings> {
    return invokeCore<AppSettings>('app_settings_get');
  }

  appSettingsUpdate(patch: AppSettingsPatch): Promise<AppSettings> {
    return invokeCore<AppSettings>('app_settings_update', { patch });
  }

  debugLogGetStatus(): Promise<DebugLogStatus> {
    return invokeCore<DebugLogStatus>('debug_log_get_status');
  }

  debugLogReadTail(maxBytes?: number): Promise<string> {
    return invokeCore<string>('debug_log_read_tail', { maxBytes: maxBytes ?? null });
  }

  debugLogClear(): Promise<DebugLogStatus> {
    return invokeCore<DebugLogStatus>('debug_log_clear');
  }

  debugLogOpenFolder(): Promise<string> {
    return invokeCore<string>('debug_log_open_folder');
  }

  platformGetCapabilities(): Promise<PlatformCapabilities> {
    return invokeCore<PlatformCapabilities>('platform_get_capabilities');
  }

  appQuit(): Promise<void> {
    return invokeCore<void>('app_quit');
  }
}
