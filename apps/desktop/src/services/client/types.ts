import { invoke } from '@tauri-apps/api/core';
import type {
  AccountMode,
  AccountSummary,
  AppSettings,
  AppSettingsPatch,
  AppUpdateInfo,
  AttachmentDownloadResult,
  AuthStatus,
  BrowserIntegrationStatus,
  DebugLogStatus,
  ExportFormat,
  ExportResult,
  GeneratorHistoryEntry,
  GeneratorMode,
  GeneratorOptions,
  GeneratorResult,
  ImportFormat,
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
  LocalVaultErrorCode,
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
  UpdaterProgressPayload,
  Vault,
  WatchtowerFlags,
  WatchtowerReport,
} from '../../types/domain';

export function isTauriRuntime(): boolean {
  return typeof window !== 'undefined' && '__TAURI_INTERNALS__' in window;
}

export type ExtendedImportFormat = ImportFormat | 'kdbx';
export type ExtendedExportFormat = ExportFormat | 'kdbx' | 'keysmith';

export interface LocalSyncNowOptions {
  remotePassword?: string;
  remoteKeyFilePath?: string;
  remoteKeyFileBytesBase64?: string;
}

export interface LocalMergeConflictOptions {
  conflictPassword?: string;
  conflictKeyFilePath?: string;
  conflictKeyFileBytesBase64?: string;
}

export interface VaultImportOptions {
  importKeyFilePath?: string;
  importKeyFileBytesBase64?: string;
  sourceFilePath?: string;
  selectedIndices?: number[];
}

export interface VaultExportOptions {
  vaultIds?: string[];
  verifyKeyFilePath?: string;
  verifyKeyFileBytesBase64?: string;
  exportKeyFilePath?: string;
  exportKeyFileBytesBase64?: string;
}

export interface LocalItemHistoryEntry {
  itemId: string;
  savedAt: string;
  reason: 'edit' | 'sync_conflict' | string;
  deviceLabel: string;
  item: ItemDetail;
}

/**
 * Strictly checks session mode; never infer local mode from empty email or serverUrl.
 */
export function isLocalMode(
  sessionOrMode?: { mode?: AccountMode } | AccountMode | null,
): boolean {
  if (!sessionOrMode) return false;
  if (typeof sessionOrMode === 'string') return sessionOrMode === 'local';
  return sessionOrMode.mode === 'local';
}

const LOCAL_VAULT_ERROR_CODES: readonly LocalVaultErrorCode[] = [
  'KdbxDetected',
  'UnsupportedMajorVersion',
  'KdfLimitsExceeded',
  'KeyFileRequired',
  'InvalidCredentialsOrCorrupted',
  'VaultIdMismatch',
];

export function extractLocalVaultErrorCode(err: unknown): LocalVaultErrorCode | null {
  const code =
    err && typeof err === 'object' && 'code' in err && typeof (err as { code?: unknown }).code === 'string'
      ? (err as { code: string }).code
      : '';
  const message =
    err instanceof Error
      ? err.message
      : typeof err === 'string'
        ? err
        : err && typeof err === 'object' && 'message' in err && typeof (err as { message?: unknown }).message === 'string'
          ? (err as { message: string }).message
          : '';
  for (const candidate of LOCAL_VAULT_ERROR_CODES) {
    if (code === candidate || message.includes(candidate)) {
      return candidate;
    }
  }
  return null;
}

export function isCommandMissingError(err: unknown): boolean {
  const msg =
    err instanceof Error
      ? err.message
      : typeof err === 'string'
        ? err
        : err && typeof err === 'object' && 'message' in err
          ? String((err as { message?: unknown }).message ?? '')
          : String(err ?? '');
  return /command .+ not found|unknown command|not registered|not allowed/i.test(msg);
}

export class KeysmithIpcError extends Error {
  code?: string;
  twoFactorRequired?: boolean;
  twoFactorProviders?: number[];
  twoFactorMeta?: Record<string, unknown>;

  constructor(
    message: string,
    extra?: {
      code?: string;
      twoFactorRequired?: boolean;
      twoFactorProviders?: number[];
      twoFactorMeta?: Record<string, unknown>;
    },
  ) {
    super(message);
    this.name = 'KeysmithIpcError';
    this.code = extra?.code;
    this.twoFactorRequired = extra?.twoFactorRequired;
    this.twoFactorProviders = extra?.twoFactorProviders;
    this.twoFactorMeta = extra?.twoFactorMeta;
  }
}

export type ServerCheckResult = {
  ok: boolean;
  version: string;
  disableUserRegistration?: boolean;
};

export type LargeTypePayload = {
  label: string;
  value: string;
};

export type AuthWebauthnCallbackPayload = {
  token?: string | null;
  error?: string | null;
  cancelled?: boolean;
};

export type TauriEventMap = {
  'session:state_changed': { status: AuthStatus; reason?: string };
  'sync:status': SyncStatus;
  'sync:data_changed': { vaultChanged: boolean; updatedItemIds: string[]; deletedItemIds: string[] };
  'clipboard:cleared': { label: string };
  'clipboard:tick': { label: string; remainingSeconds: number; totalSeconds: number } | null;
  'ui:toggle_quick_access': unknown;
  'large-type:updated': LargeTypePayload;
  'ui:focus_item': { itemId: string } | string;
  'ui:settings_changed': AppSettings;
  'ui:open_about': { checkUpdates?: boolean } | null;
  'ui:open_settings': unknown;
  'ui:new_item': unknown;
  'ui:focus_search': unknown;
  'ui:sync_vault': unknown;
  'ui:window_shown': unknown;
  'ui:open_local_vault': { path: string };
  'auth:webauthn_callback': AuthWebauthnCallbackPayload;
  'updater:progress': UpdaterProgressPayload;
};

export type EventListener<K extends keyof TauriEventMap> = (payload: TauriEventMap[K]) => void;

export interface KeysmithClient {
  onEvent<K extends keyof TauriEventMap>(event: K, listener: EventListener<K>): () => void;

  authPrelogin(serverUrl: string, email: string, allowInsecureHttp?: boolean): Promise<KdfConfig>;
  authCheckServer(serverUrl: string, allowInsecureHttp?: boolean): Promise<ServerCheckResult>;
  authLogin(params: {
    serverUrl: string;
    email: string;
    masterPassword: string;
    twoFactorCode?: string;
    twoFactorProvider?: number;
    twoFactorRemember?: boolean;
    allowInsecureHttp?: boolean;
  }): Promise<SessionState>;
  authSendEmailTwoFactor(params: {
    serverUrl: string;
    email: string;
    masterPassword: string;
    allowInsecureHttp?: boolean;
  }): Promise<void>;
  authRecoverTwoFactor(params: {
    serverUrl: string;
    email: string;
    masterPassword: string;
    recoveryCode: string;
    allowInsecureHttp?: boolean;
  }): Promise<void>;
  authTwoFactorDeviceStatus(): Promise<boolean>;
  authForgetTwoFactorDevice(): Promise<void>;
  authOpenWebauthnWindow(params: {
    serverUrl: string;
    challengeJson: string;
    headerText: string;
    btnText: string;
    btnReturnText: string;
    allowInsecureHttp?: boolean;
  }): Promise<void>;
  authOpenWebauthnExternal(params: {
    serverUrl: string;
    challengeJson: string;
    headerText: string;
    btnText: string;
    btnReturnText: string;
    allowInsecureHttp?: boolean;
  }): Promise<void>;
  authRegister(params: {
    serverUrl: string;
    email: string;
    name: string;
    masterPassword: string;
    kdfConfig?: KdfConfig;
    allowInsecureHttp?: boolean;
  }): Promise<SessionState>;
  authLogout(clearLocalCache?: boolean): Promise<void>;
  sessionGetState(): Promise<SessionState>;
  sessionUpdatePreferences(patch: SessionPreferencesPatch): Promise<SessionState>;
  sessionUnlockPassword(masterPassword: string): Promise<SessionState>;
  sessionUnlockBiometric(): Promise<SessionState>;
  sessionEnablePin(pin: string, requireMasterPasswordOnRestart: boolean): Promise<SessionState>;
  sessionDisablePin(): Promise<SessionState>;
  sessionUnlockPin(pin: string): Promise<SessionState>;
  sessionLock(reason?: string): Promise<void>;
  sessionTouchActivity(): Promise<void>;

  accountUpdateProfile(displayName: string): Promise<{
    rpId: string;
    userId: string;
    name: string;
    displayName: string;
  }>;
  accountList(): Promise<AccountSummary[]>;
  accountSwitch(accountId: string): Promise<SessionState>;
  accountRemove(accountId: string, clearLocalCache?: boolean): Promise<SessionState>;

  vaultList(): Promise<Vault[]>;
  vaultCreate(name: string, color?: string, icon?: string): Promise<Vault>;
  vaultRename(id: string, name: string): Promise<Vault>;
  vaultDelete(id: string): Promise<void>;
  vaultSetTravelSafe(id: string, travelSafe: boolean): Promise<Vault>;
  vaultImportPreview(
    format: ExtendedImportFormat,
    data: string,
    isBase64: boolean,
    importPassphrase?: string,
    options?: Omit<VaultImportOptions, 'selectedIndices'>,
  ): Promise<ImportPreviewResult>;
  vaultImport(
    format: ExtendedImportFormat,
    data: string,
    isBase64: boolean,
    targetVaultId?: string | null,
    importPassphrase?: string,
    options?: VaultImportOptions,
  ): Promise<ImportSummary>;
  vaultExport(
    format: ExtendedExportFormat,
    masterPassword: string,
    exportPassphrase?: string,
    options?: VaultExportOptions,
  ): Promise<ExportResult>;
  vaultExportEmergencyKit(): Promise<ExportResult>;

  localVaultInspectHeader(path: string): Promise<LocalVaultHeaderInfo>;
  localVaultCreate(input: LocalVaultCreateInput): Promise<SessionState>;
  localVaultOpen(input: LocalVaultOpenInput): Promise<SessionState>;
  localVaultUnlockBiometric(vaultId?: string, customReason?: string): Promise<SessionState>;
  localVaultChangeCredentials(input: LocalVaultChangeCredentialsInput): Promise<SessionState>;
  localVaultSyncNow(options?: LocalSyncNowOptions): Promise<LocalSyncResult>;
  localVaultListConflictCopies(): Promise<string[]>;
  localVaultMergeConflictCopies(
    paths: string[],
    options?: LocalMergeConflictOptions,
  ): Promise<LocalSyncResult>;
  localVaultSetTarget(path: string): Promise<SessionState>;
  localVaultListProfiles(): Promise<LocalVaultProfile[]>;
  localVaultSwitch(vaultId: string): Promise<SessionState>;
  localVaultRemoveProfile(vaultId: string): Promise<void>;
  localVaultExportEmergencyKit(): Promise<ExportResult>;
  localVaultGetItemHistory(itemId: string): Promise<LocalItemHistoryEntry[]>;
  localVaultTakePendingOpenPath(): Promise<string | null>;
  snapshotList(): Promise<LocalSnapshotInfo[]>;
  snapshotCreate(): Promise<LocalSnapshotInfo>;
  snapshotRestore(snapshotId: string): Promise<ImportSummary>;
  snapshotDelete(snapshotId: string): Promise<void>;
  organizationList(): Promise<OrganizationInfo[]>;
  itemShareToOrganization(
    itemId: string,
    organizationId: string,
    collectionIds: string[],
  ): Promise<ItemDetail>;

  itemList(filter?: ItemFilter): Promise<ItemSummary[]>;
  itemGetAllStats(): Promise<ItemStats>;
  itemGet(id: string): Promise<ItemDetail | null>;
  itemCreate(draft: ItemDraft): Promise<ItemDetail>;
  itemUpdate(id: string, draft: ItemDraft): Promise<ItemDetail>;
  itemUpdateWatchtowerFlags(id: string, flags: Partial<WatchtowerFlags>): Promise<ItemDetail>;
  itemToggleFavorite(id: string, favorite: boolean): Promise<ItemDetail>;
  itemDuplicate(id: string): Promise<ItemDetail>;
  itemSetArchived(id: string, archived: boolean): Promise<ItemDetail>;
  itemMoveVault(ids: string[], targetVaultId: string): Promise<number>;
  itemBatchTrash(ids: string[]): Promise<number>;
  itemBatchAddTag(ids: string[], tag: string): Promise<number>;
  itemTrash(id: string): Promise<void>;
  itemRestore(id: string): Promise<void>;
  itemDeletePermanent(id: string): Promise<void>;
  itemEmptyTrash(): Promise<number>;

  sendList(): Promise<SendItem[]>;
  sendCreateText(input: SendCreateTextInput): Promise<SendItem>;
  sendCreateFile(input: SendCreateFileInput): Promise<SendItem>;
  sendUpdate(id: string, input: SendUpdateInput): Promise<SendItem>;
  sendRemovePassword(id: string): Promise<SendItem>;
  sendDelete(id: string): Promise<void>;

  attachmentUpload(itemId: string, fileName: string, dataBase64: string): Promise<ItemAttachment>;
  attachmentDownload(itemId: string, attachmentId: string): Promise<AttachmentDownloadResult>;
  attachmentDelete(itemId: string, attachmentId: string): Promise<void>;

  syncGetStatus(): Promise<SyncStatus>;
  syncNow(): Promise<SyncStatus>;

  totpCompute(secretOrUri: string): Promise<TotpCode>;
  totpParseQrImage(imageBase64: string): Promise<string>;
  totpScanScreenQr(): Promise<string | null>;
  generatorGenerate(options: GeneratorOptions): Promise<GeneratorResult>;
  generatorGenerateMaskedEmail(domainHint?: string): Promise<string>;
  generatorHistoryList(): Promise<GeneratorHistoryEntry[]>;
  generatorHistoryRecord(
    value: string,
    mode: GeneratorMode | 'masked_email' | string,
    entropyBits: number,
    source?: string,
  ): Promise<GeneratorHistoryEntry>;
  generatorHistoryClear(): Promise<void>;
  watchtowerScan(checkHibp?: boolean): Promise<WatchtowerReport>;
  sshGenerateEd25519(comment?: string): Promise<SshKeyPair>;
  sshAgentSocketPath(): Promise<string>;
  sshAgentGetStatus(): Promise<SshAgentStatus>;
  sshAgentConfigureSshConfig(enable: boolean): Promise<SshAgentStatus>;
  sshAgentFixSshConfigConflict(): Promise<SshConfigFixResult>;
  sshGitGetSigningStatus(): Promise<GitSshSigningStatus>;
  sshGitConfigureSigning(publicKey: string, signTags?: boolean): Promise<GitSshSigningStatus>;
  sshGitClearSigning(): Promise<GitSshSigningStatus>;
  autofillAutoType(
    itemId: string,
    mode?: 'credentials' | 'username' | 'password' | 'totp',
    submit?: boolean,
  ): Promise<void>;
  faviconFetch(host: string): Promise<string | null>;

  clipboardCopySecret(text: string, label: string, isSensitive: boolean): Promise<void>;
  clipboardClearNow(): Promise<void>;
  clipboardReadImageBase64(): Promise<string | null>;

  windowMainReady(): Promise<void>;
  windowSetCompactLock(compact: boolean): Promise<void>;
  windowOpenLargeType(label: string, value: string): Promise<void>;
  windowCloseLargeType(): Promise<void>;
  windowSetLargeTypePin(pinned: boolean): Promise<void>;
  largeTypeGetPayload(): Promise<LargeTypePayload | null>;
  windowToggleQuickAccess(): Promise<void>;
  windowHideQuickAccess(): Promise<void>;
  windowFocusMainItem(itemId: string): Promise<void>;
  windowOpenGenerator(): Promise<void>;
  windowToggleGenerator(): Promise<void>;
  windowCloseGenerator(): Promise<void>;
  systemOpenUrl(url: string): Promise<void>;
  browserIntegrationStatus(): Promise<BrowserIntegrationStatus>;
  browserIntegrationConfigure(extraExtensionId?: string): Promise<BrowserIntegrationStatus>;
  browserOpenExtensionFolder(): Promise<string>;
  appCheckUpdateInfo(): Promise<AppUpdateInfo>;
  appInstallUpdate(version?: string): Promise<void>;
  appSettingsGet(): Promise<AppSettings>;
  appSettingsUpdate(patch: AppSettingsPatch): Promise<AppSettings>;
  debugLogGetStatus(): Promise<DebugLogStatus>;
  debugLogReadTail(maxBytes?: number): Promise<string>;
  debugLogClear(): Promise<DebugLogStatus>;
  debugLogOpenFolder(): Promise<string>;
  platformGetCapabilities(): Promise<PlatformCapabilities>;
  appQuit(): Promise<void>;
}

export async function invokeCore<T>(cmd: string, args?: Record<string, unknown>): Promise<T> {
  try {
    return await invoke<T>(cmd, args);
  } catch (err) {
    if (err instanceof Error) throw err;
    if (typeof err === 'string') throw new KeysmithIpcError(err);
    if (err && typeof err === 'object') {
      const obj = err as {
        code?: string;
        message?: string;
        twoFactorRequired?: boolean;
        twoFactorProviders?: number[];
        twoFactorMeta?: Record<string, unknown>;
      };
      throw new KeysmithIpcError(obj.message || 'Operation failed', {
        code: obj.code,
        twoFactorRequired: obj.twoFactorRequired,
        twoFactorProviders: obj.twoFactorProviders,
        twoFactorMeta: obj.twoFactorMeta,
      });
    }
    throw new KeysmithIpcError(String(err));
  }
}
