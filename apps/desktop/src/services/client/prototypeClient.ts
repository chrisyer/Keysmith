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
  ImportPreviewItem,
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
import { deriveSubtitle, makeId } from '../../utils/format';
import { generateSecret } from '../generator';
import {
  DEMO_ACCOUNT_USER_ID,
  DEMO_RP_ID,
  INITIAL_ITEMS,
  INITIAL_VAULTS,
} from '../mockData';
import { scoreSearchQuery } from '../search';
import { computeTotp } from '../totp';
import { runWatchtowerAudit, sha1PrefixHex } from '../watchtower';

import {
  isLocalMode,
  KeysmithIpcError,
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

function formatByteSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

function inferMimeFromName(fileName: string): string {
  const lower = fileName.toLowerCase();
  if (lower.endsWith('.png')) return 'image/png';
  if (lower.endsWith('.jpg') || lower.endsWith('.jpeg')) return 'image/jpeg';
  if (lower.endsWith('.webp')) return 'image/webp';
  if (lower.endsWith('.svg')) return 'image/svg+xml';
  if (lower.endsWith('.pdf')) return 'application/pdf';
  if (lower.endsWith('.json')) return 'application/json';
  return 'application/octet-stream';
}

function estimateBase64Bytes(b64: string): number {
  const clean = b64.replace(/\s+/g, '');
  const padding = clean.endsWith('==') ? 2 : clean.endsWith('=') ? 1 : 0;
  return Math.max(0, Math.floor((clean.length * 3) / 4) - padding);
}

function encodeBase64Utf8(input: string): string {
  const bytes = new TextEncoder().encode(input);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export class KeysmithPrototypeClient implements KeysmithClient {
  private vaults: Omit<Vault, 'itemCount'>[] = INITIAL_VAULTS.map((v) => ({ ...v }));
  private items: ItemDetail[] = structuredClone(INITIAL_ITEMS).map((item) => ({
    ...item,
    archived: Boolean(item.archived),
    attachments: item.attachments ?? [],
  }));
  private sends: SendItem[] = [
    {
      id: 'send-demo-1',
      accessId: 'demo-send-api-token',
      sendType: 'text',
      name: 'Staging Webhook Temp Key',
      notes: 'For local frontend integration testing only',
      text: 'whsec_demo_9f4b8c2a7d1e6f3a0b5c8d2e',
      hidden: true,
      shareUrl: 'http://localhost:8080/#/send/demo-send-api-token/c2VuZC1kZW1vLXNlZWQxNg',
      maxAccessCount: 3,
      accessCount: 1,
      expirationDate: new Date(Date.now() + 2 * 24 * 3600_000).toISOString(),
      deletionDate: new Date(Date.now() + 7 * 24 * 3600_000).toISOString(),
      revisionDate: new Date(Date.now() - 3600_000).toISOString(),
      disabled: false,
      hideEmail: true,
      hasPassword: false,
    },
    {
      id: 'send-demo-2',
      accessId: 'demo-send-backup-doc',
      sendType: 'file',
      name: 'Recovery Codes Bundle',
      fileName: 'recovery-codes.txt',
      fileSize: 2048,
      fileSizeName: '2.0 KB',
      hidden: false,
      shareUrl: 'http://localhost:8080/#/send/demo-send-backup-doc/ZmlsZS1kZW1vLXNlZWQxNg',
      maxAccessCount: 1,
      accessCount: 0,
      deletionDate: new Date(Date.now() + 3 * 24 * 3600_000).toISOString(),
      revisionDate: new Date(Date.now() - 7200_000).toISOString(),
      disabled: false,
      hideEmail: false,
      hasPassword: true,
    },
  ];
  private generatorHistory: GeneratorHistoryEntry[] = [];
  private attachmentPayloads = new Map<string, AttachmentDownloadResult>();
  private largeTypePayload: LargeTypePayload | null = null;
  private demoMasterPassword = 'keysmith';
  private demoLocalProfiles: LocalVaultProfile[] = [];
  private demoLocalVaultCreds = new Map<
    string,
    {
      masterPassword: string;
      requiresKeyFile: boolean;
      kdfIterations: number;
      kdfMemoryMib: number;
      kdfParallelism: number;
      revision: number;
      conflictCopies: string[];
    }
  >();
  private demoLocalItemHistory = new Map<string, LocalItemHistoryEntry[]>();
  private hibpChecked = false;
  private hibpCheckedAt: string | undefined;
  private demoSshConfigured = false;
  private snapshots: Array<{ info: LocalSnapshotInfo; items: ItemDetail[]; vaults: Omit<Vault, 'itemCount'>[] }> = [];
  private appSettings: AppSettings = {
    language: 'system',
    theme: 'system',
    customShortcuts: {},
    maskedEmail: { provider: 'catch_all', apiKey: '', domain: 'example.com' },
    customEquivalentDomains: [],
    syncedGlobalEquivalentDomains: [],
    disabledAutofillDomains: [],
    autoCopyTotpOnFill: true,
    sshAgentEnabled: false,
    sshApprovalPolicy: '60s',
    snapshotIntervalDays: 1,
    snapshotKeepCount: 5,
    syncMode: 'auto',
    macosLoginKeychainFallback: false,
    debugLogging: false,
  };

  private session: SessionState = {
    status: 'Unlocked',
    accountId: 'demo-account-1',
    mode: 'cloud',
    email: 'cherry@example.com',
    displayName: 'Cherry Wang',
    serverUrl: 'http://localhost:8080',
    biometricEnabled: false,
    autoLockMinutes: 15,
    clipboardClearSeconds: 30,
    lastSyncAt: new Date(Date.now() - 45_000).toISOString(),
    kdfType: 'Argon2id',
    closeToTray: true,
    lockOnSleep: true,
    screenCaptureProtected: false,
    vibrancyEnabled: true,
    faviconEnabled: true,
    quickAccessShortcut: 'CommandOrControl+Shift+Space',
    biometricMaxDays: 7,
    launchAtLogin: false,
    travelMode: false,
    trashAutoPurgeDays: 30,
    sshBiometricConfirm: true,
    pinEnabled: false,
    pinUnlockAvailable: false,
    pinRequireMasterPasswordOnRestart: true,
  };

  private mockPins = new Map<
    string,
    { pin: string; requireMasterPasswordOnRestart: boolean; failedAttempts: number }
  >();

  private currentPinScope(): string {
    const mode = this.session.mode ?? 'cloud';
    const id = mode === 'local' ? (this.session.local?.vaultId ?? this.session.accountId) : this.session.accountId;
    return `${mode}:${id}`;
  }

  private applyMockPinFields(): void {
    const rec = this.mockPins.get(this.currentPinScope());
    this.session.pinEnabled = Boolean(rec);
    this.session.pinUnlockAvailable = Boolean(rec);
    this.session.pinRequireMasterPasswordOnRestart = rec?.requireMasterPasswordOnRestart ?? true;
  }

  private syncStatusState: SyncStatus = {
    state: 'idle',
    pendingCount: 0,
    lastSyncAt: this.session.lastSyncAt,
    signalrConnected: true,
  };

  private listeners = new Map<keyof TauriEventMap, Set<EventListener<never>>>();
  private clipboardTimer: number | null = null;
  private clipboardState: { label: string; remainingSeconds: number; totalSeconds: number } | null = null;

  private markDemoSynced(): void {
    const mode = this.appSettings.syncMode ?? 'auto';
    if (mode === 'auto') {
      const now = new Date().toISOString();
      this.session.lastSyncAt = now;
      this.syncStatusState = {
        ...this.syncStatusState,
        state: 'idle',
        pendingCount: 0,
        lastSyncAt: now,
      };
    } else {
      this.syncStatusState = {
        ...this.syncStatusState,
        pendingCount: this.syncStatusState.pendingCount + 1,
      };
    }
    this.emit('sync:status', { ...this.syncStatusState });
  }

  onEvent<K extends keyof TauriEventMap>(event: K, listener: EventListener<K>): () => void {
    let set = this.listeners.get(event);
    if (!set) {
      set = new Set();
      this.listeners.set(event, set);
    }
    set.add(listener as EventListener<never>);
    return () => {
      set?.delete(listener as EventListener<never>);
    };
  }

  private emit<K extends keyof TauriEventMap>(event: K, payload: TauriEventMap[K]): void {
    const set = this.listeners.get(event);
    if (!set) return;
    for (const fn of set) {
      (fn as EventListener<K>)(payload);
    }
  }

  // --- Auth & Session ---

  async authPrelogin(
    _serverUrl: string,
    _email: string,
    _allowInsecureHttp?: boolean,
  ): Promise<KdfConfig> {
    await new Promise((r) => setTimeout(r, 180));
    return { kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 };
  }

  async authCheckServer(
    serverUrl: string,
    _allowInsecureHttp?: boolean,
  ): Promise<ServerCheckResult> {
    await new Promise((r) => setTimeout(r, 240));
    const valid = /^https?:\/\/.+/.test(serverUrl.trim());
    return { ok: valid, version: 'Vaultwarden 1.32.5 (Local)', disableUserRegistration: false };
  }

  private demoRememberedTwoFactor = false;
  private demoRemovedAccountIds = new Set<string>();

  async authLogin(params: {
    serverUrl: string;
    email: string;
    masterPassword: string;
    twoFactorCode?: string;
    twoFactorProvider?: number;
    twoFactorRemember?: boolean;
    allowInsecureHttp?: boolean;
  }): Promise<SessionState> {
    await new Promise((r) => setTimeout(r, 320));
    if (!params.email.trim() || !params.masterPassword) {
      throw new Error('Please enter email and master password');
    }
    if (params.twoFactorRemember) {
      this.demoRememberedTwoFactor = true;
    }
    this.demoMasterPassword = params.masterPassword;
    this.demoRemovedAccountIds.delete(this.session.accountId);
    this.session = {
      ...this.session,
      status: 'Unlocked',
      email: params.email.trim().toLowerCase(),
      displayName: params.email.split('@')[0] || 'Keysmith User',
      serverUrl: params.serverUrl.trim(),
      lastSyncAt: new Date().toISOString(),
    };
    this.emit('session:state_changed', { status: 'Unlocked', reason: 'login' });
    return { ...this.session };
  }

  async authSendEmailTwoFactor(): Promise<void> {
    await new Promise((r) => setTimeout(r, 200));
  }

  async authRecoverTwoFactor(): Promise<void> {
    await new Promise((r) => setTimeout(r, 240));
    this.demoRememberedTwoFactor = false;
  }

  async authTwoFactorDeviceStatus(): Promise<boolean> {
    return this.demoRememberedTwoFactor;
  }

  async authForgetTwoFactorDevice(): Promise<void> {
    this.demoRememberedTwoFactor = false;
  }

  async authOpenWebauthnWindow(): Promise<void> {
    throw new Error('WebAuthn connector requires desktop Tauri runtime');
  }

  async authOpenWebauthnExternal(): Promise<void> {
    throw new Error('WebAuthn external browser requires desktop Tauri runtime');
  }

  async authRegister(params: {
    serverUrl: string;
    email: string;
    name: string;
    masterPassword: string;
    kdfConfig?: KdfConfig;
    allowInsecureHttp?: boolean;
  }): Promise<SessionState> {
    await new Promise((r) => setTimeout(r, 380));
    if (!params.email.trim() || params.masterPassword.length < 12) {
      throw new Error('Please enter a valid email and master password (min 12 characters)');
    }
    this.demoMasterPassword = params.masterPassword;
    this.demoRemovedAccountIds.delete(this.session.accountId);
    this.session = {
      ...this.session,
      status: 'Unlocked',
      email: params.email.trim().toLowerCase(),
      displayName: params.name.trim() || params.email.split('@')[0],
      serverUrl: params.serverUrl.trim(),
      lastSyncAt: new Date().toISOString(),
    };
    this.emit('session:state_changed', { status: 'Unlocked', reason: 'register' });
    return { ...this.session };
  }

  async authLogout(clearLocalCache = false): Promise<void> {
    if (clearLocalCache) {
      this.hibpChecked = false;
    }
    this.session = { ...this.session, status: 'Unauthenticated' };
    this.emit('session:state_changed', { status: 'Unauthenticated', reason: 'logout' });
  }

  async sessionGetState(): Promise<SessionState> {
    return { ...this.session };
  }

  async sessionUpdatePreferences(patch: SessionPreferencesPatch): Promise<SessionState> {
    this.session = { ...this.session, ...patch };
    return { ...this.session };
  }

  async sessionUnlockPassword(masterPassword: string): Promise<SessionState> {
    await new Promise((r) => setTimeout(r, 140));
    if (masterPassword !== this.demoMasterPassword) {
      throw new Error('Incorrect master password (demo password: keysmith)');
    }
    this.session = { ...this.session, status: 'Unlocked' };
    this.emit('session:state_changed', { status: 'Unlocked', reason: 'password' });
    return { ...this.session };
  }

  async sessionUnlockBiometric(): Promise<SessionState> {
    await new Promise((r) => setTimeout(r, 420));
    this.session = { ...this.session, status: 'Unlocked' };
    this.applyMockPinFields();
    this.emit('session:state_changed', { status: 'Unlocked', reason: 'biometric' });
    return { ...this.session };
  }

  async sessionEnablePin(
    pin: string,
    requireMasterPasswordOnRestart: boolean,
  ): Promise<SessionState> {
    if (pin.trim().length < 4) {
      throw new Error('PIN must be at least 4 characters');
    }
    this.mockPins.set(this.currentPinScope(), {
      pin,
      requireMasterPasswordOnRestart,
      failedAttempts: 0,
    });
    this.applyMockPinFields();
    return { ...this.session };
  }

  async sessionDisablePin(): Promise<SessionState> {
    this.mockPins.delete(this.currentPinScope());
    this.applyMockPinFields();
    return { ...this.session };
  }

  async sessionUnlockPin(pin: string): Promise<SessionState> {
    const scope = this.currentPinScope();
    const rec = this.mockPins.get(scope);
    if (!rec) {
      throw new Error('PIN unlock is not enabled');
    }
    if (pin !== rec.pin) {
      rec.failedAttempts += 1;
      if (rec.failedAttempts >= 5) {
        this.mockPins.delete(scope);
        this.applyMockPinFields();
        throw new Error('Too many incorrect PIN attempts; PIN unlock has been disabled.');
      }
      throw new Error(`Incorrect PIN (${5 - rec.failedAttempts} attempts remaining)`);
    }
    rec.failedAttempts = 0;
    this.session = { ...this.session, status: 'Unlocked' };
    this.applyMockPinFields();
    this.emit('session:state_changed', { status: 'Unlocked', reason: 'pin' });
    return { ...this.session };
  }

  async sessionLock(reason = 'manual'): Promise<void> {
    if (this.session.status !== 'Unlocked') return;
    this.largeTypePayload = null;
    this.session = { ...this.session, status: 'Locked' };
    this.emit('session:state_changed', { status: 'Locked', reason });
  }

  async sessionTouchActivity(): Promise<void> {
    // No-op in prototype; resets Rust core inactivity timer in Tauri v2
  }

  // --- Account Profile ---

  async accountUpdateProfile(displayName: string): Promise<{
    rpId: string;
    userId: string;
    name: string;
    displayName: string;
  }> {
    const clean = displayName.trim() || this.session.displayName;
    this.session = { ...this.session, displayName: clean };
    return {
      rpId: DEMO_RP_ID,
      userId: DEMO_ACCOUNT_USER_ID,
      name: this.session.email,
      displayName: clean,
    };
  }

  async accountList(): Promise<AccountSummary[]> {
    if (this.demoRemovedAccountIds.has(this.session.accountId)) {
      return [];
    }
    return [
      {
        id: this.session.accountId,
        email: this.session.email,
        displayName: this.session.displayName,
        serverUrl: this.session.serverUrl,
        isActive: !isLocalMode(this.session),
        kdfType: this.session.kdfType,
        lastSyncAt: this.session.lastSyncAt,
      },
    ];
  }

  async accountSwitch(accountId: string): Promise<SessionState> {
    const resolvedId = accountId || DEMO_ACCOUNT_USER_ID;
    this.demoRemovedAccountIds.delete(resolvedId);
    this.session = {
      ...this.session,
      accountId: resolvedId,
      mode: 'cloud',
      local: undefined,
      email: this.session.email || 'demo@keysmith.app',
      displayName: this.session.displayName || 'Demo Account',
      serverUrl: this.session.serverUrl || 'https://vault.example.com',
      status: 'Locked',
    };
    this.applyMockPinFields();
    this.emit('session:state_changed', { status: 'Locked', reason: 'account_switch' });
    return structuredClone(this.session);
  }

  async accountRemove(accountId: string, clearLocalCache = true): Promise<SessionState> {
    const trimmed = accountId.trim();
    if (!trimmed) {
      throw new Error('accountId cannot be empty');
    }
    this.demoRemovedAccountIds.add(trimmed);
    const isActiveCloud = !isLocalMode(this.session) && this.session.accountId === trimmed;
    if (isActiveCloud) {
      if (clearLocalCache) {
        this.hibpChecked = false;
      }
      this.session = { ...this.session, status: 'Unauthenticated' };
      this.emit('session:state_changed', {
        status: 'Unauthenticated',
        reason: 'account_remove',
      });
    }
    return structuredClone(this.session);
  }

  // --- Vaults & Import/Export ---

  async vaultList(): Promise<Vault[]> {
    return this.vaults.map((v) => ({
      ...v,
      itemCount: this.items.filter((it) => !it.deletedAt && !it.archived && it.vaultId === v.id).length,
    }));
  }

  async vaultCreate(name: string, color = '#0572EC', icon = 'folder'): Promise<Vault> {
    const trimmed = name.trim();
    if (!trimmed) throw new Error('Vault name cannot be empty');
    const created: Omit<Vault, 'itemCount'> = {
      id: makeId('vault'),
      name: trimmed,
      color,
      icon,
      isDefault: false,
      isOrganization: false,
    };
    this.vaults.push(created);
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: [], deletedItemIds: [] });
    this.markDemoSynced();
    return { ...created, itemCount: 0 };
  }

  async vaultRename(id: string, name: string): Promise<Vault> {
    const v = this.vaults.find((item) => item.id === id);
    if (!v) throw new Error('Vault not found');
    if (v.isDefault) throw new Error('Default vault cannot be renamed');
    v.name = name.trim() || v.name;
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: [], deletedItemIds: [] });
    this.markDemoSynced();
    return {
      ...v,
      itemCount: this.items.filter((it) => !it.deletedAt && !it.archived && it.vaultId === v.id).length,
    };
  }

  async vaultDelete(id: string): Promise<void> {
    const target = this.vaults.find((v) => v.id === id);
    if (!target || target.isDefault) throw new Error('Default vault cannot be deleted');
    const fallback = this.vaults.find((v) => v.isDefault) ?? this.vaults[0];
    this.items = this.items.map((it) => (it.vaultId === id ? { ...it, vaultId: fallback.id } : it));
    this.vaults = this.vaults.filter((v) => v.id !== id);
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: [], deletedItemIds: [] });
    this.markDemoSynced();
  }

  async vaultSetTravelSafe(id: string, travelSafe: boolean): Promise<Vault> {
    const v = this.vaults.find((item) => item.id === id);
    if (!v) throw new Error('Vault not found');
    v.travelSafe = travelSafe;
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: [], deletedItemIds: [] });
    return {
      ...v,
      itemCount: this.items.filter((it) => !it.deletedAt && !it.archived && it.vaultId === v.id).length,
    };
  }

  private parseMockImportEntries(
    format: ExtendedImportFormat,
    data: string,
    importPassphrase?: string,
    options?: Omit<VaultImportOptions, 'selectedIndices'>,
  ): {
    vaults: string[];
    entries: Array<{
      groupName?: string;
      preview: ImportPreviewItem;
      draft: ItemDraft;
    }>;
    warnings: string[];
  } {
    const entries: Array<{
      groupName?: string;
      preview: ImportPreviewItem;
      draft: ItemDraft;
    }> = [];
    const vaults: string[] = [];
    const warnings: string[] = [];

    const addVault = (name?: string) => {
      const clean = name?.trim();
      if (clean && !vaults.includes(clean)) {
        vaults.push(clean);
      }
      return clean || undefined;
    };

    if (format === 'bitwarden_json' || format === 'keysmith_encrypted_json') {
      try {
        const parsed = JSON.parse(data) as {
          folders?: Array<{ id?: string; name?: string }>;
          vaults?: Array<{ id?: string; name?: string }>;
          items?: Array<{
            name?: string;
            title?: string;
            notes?: string;
            folderId?: string | null;
            vaultId?: string | null;
            login?: {
              username?: string;
              password?: string;
              totp?: string;
              uris?: Array<{ uri?: string }>;
            } | null;
          }>;
        };
        const folderMap = new Map<string, string>();
        for (const f of [...(parsed.folders ?? []), ...(parsed.vaults ?? [])]) {
          if (f.id && f.name) {
            folderMap.set(f.id, f.name);
            addVault(f.name);
          }
        }
        for (const entry of parsed.items ?? []) {
          const title = (entry.name ?? entry.title ?? '').trim() || 'Imported Item';
          const username = entry.login?.username?.trim() || undefined;
          const url = entry.login?.uris?.[0]?.uri?.trim() || undefined;
          const groupName = addVault(
            (entry.folderId ? folderMap.get(entry.folderId) : undefined) ??
              (entry.vaultId ? folderMap.get(entry.vaultId) : undefined),
          );
          const hasTotp = Boolean(entry.login?.totp?.trim());
          const index = entries.length;
          entries.push({
            groupName,
            preview: {
              index,
              title,
              username,
              url,
              category: 'login',
              groupName: groupName ?? null,
              hasTotp,
              hasPasskey: false,
              tags: ['imported'],
            },
            draft: {
              vaultId: 'vault-personal',
              title,
              favorite: false,
              category: 'login',
              tags: ['imported'],
              urls: url ? [{ id: makeId('u'), uri: url, matchRule: 'domain' }] : [],
              sections: [
                {
                  id: makeId('sec'),
                  title: '',
                  fields: [
                    ...(username
                      ? [
                          {
                            id: makeId('f'),
                            label: 'Username',
                            fieldType: 'text' as const,
                            value: username,
                            sensitive: false,
                            copyable: true,
                            purpose: 'username' as const,
                          },
                        ]
                      : []),
                    ...(entry.login?.password
                      ? [
                          {
                            id: makeId('f'),
                            label: 'Password',
                            fieldType: 'password' as const,
                            value: entry.login.password,
                            sensitive: true,
                            copyable: true,
                            purpose: 'password' as const,
                          },
                        ]
                      : []),
                  ],
                },
              ],
              passkeys: [],
              notes: entry.notes ?? '',
              passwordHistory: [],
              watchtower: {
                ignoreWeak: false,
                ignoreReused: false,
                ignoreMissing2fa: false,
                ignoreUnsecuredUrl: false,
              },
            },
          });
        }
      } catch {
        warnings.push('Failed to parse JSON. Please verify the file format.');
      }
    } else if (format === 'chrome_csv' || format === 'bitwarden_csv') {
      const lines = data.split(/\r?\n/).filter((l) => l.trim());
      for (const line of lines.slice(1)) {
        const cols = line.split(',');
        if (cols.length < 2) continue;
        const title = cols[0]?.replace(/^"|"$/g, '').trim() || 'Imported Item';
        const uri = cols[1]?.replace(/^"|"$/g, '').trim() || undefined;
        const username = cols[2]?.replace(/^"|"$/g, '').trim() || undefined;
        const password = cols[3]?.replace(/^"|"$/g, '') ?? '';
        const index = entries.length;
        entries.push({
          preview: {
            index,
            title,
            username,
            url: uri,
            category: 'login',
            groupName: null,
            hasTotp: false,
            hasPasskey: false,
            tags: ['imported'],
          },
          draft: {
            vaultId: 'vault-personal',
            title,
            favorite: false,
            category: 'login',
            tags: ['imported'],
            urls: uri ? [{ id: makeId('u'), uri, matchRule: 'domain' }] : [],
            sections: [
              {
                id: makeId('sec'),
                title: '',
                fields: [
                  {
                    id: makeId('f'),
                    label: 'Username',
                    fieldType: 'text',
                    value: username ?? '',
                    sensitive: false,
                    copyable: true,
                    purpose: 'username',
                  },
                  {
                    id: makeId('f'),
                    label: 'Password',
                    fieldType: 'password',
                    value: password,
                    sensitive: true,
                    copyable: true,
                    purpose: 'password',
                  },
                ],
              },
            ],
            passkeys: [],
            notes: '',
            passwordHistory: [],
            watchtower: {
              ignoreWeak: false,
              ignoreReused: false,
              ignoreMissing2fa: false,
              ignoreUnsecuredUrl: false,
            },
          },
        });
      }
    } else if (format === 'kdbx') {
      const hasCreds = Boolean(
        importPassphrase?.length ||
          options?.importKeyFilePath?.trim() ||
          options?.importKeyFileBytesBase64?.trim(),
      );
      if (!hasCreds) {
        throw new Error('Opening .kdbx requires a master password or key file');
      }
      warnings.push('Binary .kdbx parsing uses full native decryption in desktop builds.');
    } else {
      warnings.push(
        'Binary .1pux extraction is not supported in browser preview mode. Please import in the desktop app.',
      );
    }

    return { vaults, entries, warnings };
  }

  async vaultImportPreview(
    format: ExtendedImportFormat,
    data: string,
    _isBase64: boolean,
    importPassphrase?: string,
    options?: Omit<VaultImportOptions, 'selectedIndices'>,
  ): Promise<ImportPreviewResult> {
    const parsed = this.parseMockImportEntries(format, data, importPassphrase, options);
    return {
      vaults: parsed.vaults,
      items: parsed.entries.map((e) => e.preview),
      skippedItems: 0,
      warnings: parsed.warnings,
    };
  }

  async vaultImport(
    format: ExtendedImportFormat,
    data: string,
    _isBase64: boolean,
    targetVaultId?: string | null,
    importPassphrase?: string,
    options?: VaultImportOptions,
  ): Promise<ImportSummary> {
    const parsed = this.parseMockImportEntries(format, data, importPassphrase, options);
    const selectedSet =
      options?.selectedIndices !== undefined ? new Set(options.selectedIndices) : null;
    if (selectedSet && selectedSet.size === 0) {
      throw new Error('Select at least one item to import');
    }

    const filtered = selectedSet
      ? parsed.entries.filter((e) => selectedSet.has(e.preview.index))
      : parsed.entries;

    const fallbackVault =
      targetVaultId ||
      this.vaults.find((v) => v.isDefault)?.id ||
      this.vaults[0]?.id ||
      'vault-personal';
    const vaultMap = new Map(this.vaults.map((v) => [v.name.toLowerCase(), v.id]));
    let importedVaults = 0;

    if (!targetVaultId) {
      for (const entry of filtered) {
        if (!entry.groupName) continue;
        const key = entry.groupName.toLowerCase();
        if (!vaultMap.has(key)) {
          const created = await this.vaultCreate(entry.groupName);
          vaultMap.set(key, created.id);
          importedVaults += 1;
        }
      }
    }

    let importedItems = 0;
    for (const entry of filtered) {
      const targetId = targetVaultId
        ? fallbackVault
        : entry.groupName
          ? (vaultMap.get(entry.groupName.toLowerCase()) ?? fallbackVault)
          : fallbackVault;
      await this.itemCreate({ ...entry.draft, vaultId: targetId });
      importedItems += 1;
    }

    return { importedVaults, importedItems, skippedItems: 0, warnings: parsed.warnings };
  }

  async vaultExport(
    format: ExtendedExportFormat,
    masterPassword: string,
    _exportPassphrase?: string,
    options?: VaultExportOptions,
  ): Promise<ExportResult> {
    if (masterPassword !== this.demoMasterPassword) {
      throw new Error('Master password verification failed');
    }
    const vaultSet =
      options?.vaultIds !== undefined
        ? new Set(options.vaultIds.map((id) => id.trim()).filter(Boolean))
        : null;
    if (vaultSet && vaultSet.size === 0) {
      throw new Error('Select at least one vault or folder to export');
    }
    const exportedVaults = vaultSet
      ? this.vaults.filter((v) => vaultSet.has(v.id))
      : this.vaults;
    const active = this.items.filter(
      (i) => !i.deletedAt && (!vaultSet || vaultSet.has(i.vaultId)),
    );
    const stamp = new Date().toISOString().slice(0, 10);
    if (format === 'csv') {
      const rows = ['name,url,username,password,notes'];
      for (const it of active) {
        const fields = it.sections.flatMap((s) => s.fields);
        const user = fields.find((f) => f.purpose === 'username')?.value ?? '';
        const pw = fields.find((f) => f.purpose === 'password')?.value ?? '';
        const url = it.urls[0]?.uri ?? '';
        rows.push(
          [it.title, url, user, pw, it.notes]
            .map((v) => `"${String(v).replace(/"/g, '""')}"`)
            .join(','),
        );
      }
      return { fileName: `keysmith-export-${stamp}.csv`, content: rows.join('\n') };
    }
    if (format === 'keysmith') {
      return {
        fileName: `keysmith-vault-${stamp}.keysmith`,
        content: encodeBase64Utf8(
          JSON.stringify({ format: 'keysmith-demo', vaults: exportedVaults, items: active }),
        ),
      };
    }
    if (format === 'kdbx') {
      return {
        fileName: `keysmith-export-${stamp}.kdbx`,
        content: encodeBase64Utf8(
          JSON.stringify({ format: 'kdbx-demo', vaults: exportedVaults, items: active }),
        ),
      };
    }
    return {
      fileName:
        format === 'keysmith_encrypted_json'
          ? `keysmith-backup-${stamp}.json`
          : `bitwarden-export-${stamp}.json`,
      content: JSON.stringify(
        { encrypted: format === 'keysmith_encrypted_json', vaults: exportedVaults, items: active },
        null,
        2,
      ),
    };
  }

  async vaultExportEmergencyKit(): Promise<ExportResult> {
    const stamp = new Date().toISOString().slice(0, 10);
    return {
      fileName: `keysmith-emergency-kit-${stamp}.pdf`,
      content: btoa('%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF'),
    };
  }

  async localVaultInspectHeader(path: string): Promise<LocalVaultHeaderInfo> {
    const clean = path.trim();
    if (!clean) throw new KeysmithIpcError('Path is required', { code: 'VALIDATION' });
    if (clean.toLowerCase().endsWith('.kdbx')) {
      throw new KeysmithIpcError('[KdbxDetected] KeePass (.kdbx) file detected. Use Import instead.', {
        code: 'KdbxDetected',
      });
    }
    const existing = this.demoLocalProfiles.find((p) => p.targetPath === clean);
    const cred = existing ? this.demoLocalVaultCreds.get(existing.vaultId) : undefined;
    return {
      vaultId: existing?.vaultId ?? '7f3c2d8a4e114b908c5f22a1b4c8d9e0',
      formatMajor: 1,
      formatMinor: 0,
      compression: 'gzip',
      requiresKeyFile: cred?.requiresKeyFile ?? false,
      kdfParams: {
        algorithm: 'argon2id',
        iterations: cred?.kdfIterations ?? 3,
        memoryMib: cred?.kdfMemoryMib ?? 64,
        parallelism: cred?.kdfParallelism ?? 4,
        withinLimits: true,
      },
    };
  }

  async localVaultCreate(input: LocalVaultCreateInput): Promise<SessionState> {
    const cleanPath = input.targetPath.trim();
    const cleanName = input.name.trim() || 'Local Vault';
    if (!cleanPath || !input.masterPassword) {
      throw new KeysmithIpcError('Path and master password are required', { code: 'VALIDATION' });
    }
    const vaultId = makeId('lv').replace(/[^a-f0-9]/gi, '').padEnd(32, '0').slice(0, 32);
    const now = new Date().toISOString();
    const requiresKeyFile = Boolean(input.keyFilePath?.trim() || input.generateKeyFilePath?.trim());
    this.demoMasterPassword = input.masterPassword;
    this.demoLocalVaultCreds.set(vaultId, {
      masterPassword: input.masterPassword,
      requiresKeyFile,
      kdfIterations: input.kdfIterations ?? 3,
      kdfMemoryMib: input.kdfMemoryMib ?? 64,
      kdfParallelism: input.kdfParallelism ?? 4,
      revision: 1,
      conflictCopies: [],
    });
    const profile: LocalVaultProfile = {
      vaultId,
      displayName: cleanName,
      targetPath: cleanPath,
      lastOpenedAt: now,
      pendingPush: false,
      biometricEnabled: false,
      autoLockMinutes: 15,
      clipboardClearSeconds: 30,
    };
    this.demoLocalProfiles = [profile, ...this.demoLocalProfiles.filter((p) => p.vaultId !== vaultId)];
    this.session = {
      ...this.session,
      status: 'Unlocked',
      accountId: `local:${vaultId}`,
      mode: 'local',
      email: '',
      serverUrl: '',
      displayName: cleanName,
      faviconEnabled: false,
      kdfType: 'Argon2id',
      lastSyncAt: now,
      local: {
        vaultId,
        displayName: cleanName,
        targetPath: cleanPath,
        requiresKeyFile,
        revision: 1,
        syncState: 'synced',
        lastPushedAt: now,
        conflictCopyCount: 0,
        readOnlyHigherMinor: false,
      },
    };
    this.emit('session:state_changed', { status: 'Unlocked', reason: 'local_create' });
    return structuredClone(this.session);
  }

  async localVaultOpen(input: LocalVaultOpenInput): Promise<SessionState> {
    const cleanPath = input.targetPath.trim();
    if (!cleanPath) {
      throw new KeysmithIpcError('Target path is required', { code: 'VALIDATION' });
    }
    if (cleanPath.toLowerCase().endsWith('.kdbx')) {
      throw new KeysmithIpcError('[KdbxDetected] KeePass (.kdbx) file detected. Use Import instead.', {
        code: 'KdbxDetected',
      });
    }
    const existing = this.demoLocalProfiles.find((p) => p.targetPath === cleanPath);
    const cred = existing ? this.demoLocalVaultCreds.get(existing.vaultId) : undefined;
    if (cred?.requiresKeyFile && !input.keyFilePath?.trim() && !input.keyFileBytesBase64?.trim()) {
      throw new KeysmithIpcError('[KeyFileRequired] Key file is required to unlock this vault', {
        code: 'KeyFileRequired',
      });
    }
    const expectedPw = cred?.masterPassword ?? this.demoMasterPassword;
    if (input.masterPassword !== expectedPw) {
      throw new KeysmithIpcError('[InvalidCredentialsOrCorrupted] Invalid master password or key file', {
        code: 'InvalidCredentialsOrCorrupted',
      });
    }
    const now = new Date().toISOString();
    const vaultId = existing?.vaultId ?? '7f3c2d8a4e114b908c5f22a1b4c8d9e0';
    const displayName = existing?.displayName ?? (cleanPath.split(/[/\\]/).pop()?.replace(/\.keysmith$/i, '') || 'Local Vault');
    if (!existing) {
      this.demoLocalProfiles = [
        {
          vaultId,
          displayName,
          targetPath: cleanPath,
          lastOpenedAt: now,
          pendingPush: false,
          biometricEnabled: false,
        },
        ...this.demoLocalProfiles,
      ];
    } else {
      existing.lastOpenedAt = now;
    }
    this.session = {
      ...this.session,
      status: 'Unlocked',
      accountId: `local:${vaultId}`,
      mode: 'local',
      email: '',
      serverUrl: '',
      displayName,
      faviconEnabled: false,
      lastSyncAt: now,
      local: {
        vaultId,
        displayName,
        targetPath: cleanPath,
        requiresKeyFile: cred?.requiresKeyFile ?? false,
        revision: cred?.revision ?? 1,
        syncState: 'synced',
        lastPushedAt: now,
        conflictCopyCount: cred?.conflictCopies.length ?? 0,
        readOnlyHigherMinor: false,
      },
    };
    this.emit('session:state_changed', { status: 'Unlocked', reason: 'local_open' });
    return structuredClone(this.session);
  }

  async localVaultUnlockBiometric(vaultId?: string): Promise<SessionState> {
    if (vaultId && this.session.local && this.session.local.vaultId !== vaultId) {
      const found = this.demoLocalProfiles.find((p) => p.vaultId === vaultId);
      if (found) {
        this.session = {
          ...this.session,
          accountId: `local:${found.vaultId}`,
          mode: 'local',
          displayName: found.displayName,
          email: '',
          serverUrl: '',
          local: {
            vaultId: found.vaultId,
            displayName: found.displayName,
            targetPath: found.targetPath,
            requiresKeyFile: false,
            revision: 1,
            syncState: 'synced',
            conflictCopyCount: 0,
            readOnlyHigherMinor: false,
          },
        };
      }
    }
    this.session = { ...this.session, status: 'Unlocked' };
    this.emit('session:state_changed', { status: 'Unlocked', reason: 'biometric' });
    return structuredClone(this.session);
  }

  async localVaultChangeCredentials(
    input: LocalVaultChangeCredentialsInput,
  ): Promise<SessionState> {
    if (input.oldMasterPassword !== this.demoMasterPassword) {
      throw new KeysmithIpcError('[InvalidCredentialsOrCorrupted] Current master password is incorrect', {
        code: 'InvalidCredentialsOrCorrupted',
      });
    }
    this.demoMasterPassword = input.newMasterPassword;
    if (this.session.local) {
      const cred = this.demoLocalVaultCreds.get(this.session.local.vaultId);
      const nextReqKey = Boolean(input.newKeyFilePath?.trim());
      if (cred) {
        cred.masterPassword = input.newMasterPassword;
        cred.requiresKeyFile = nextReqKey;
        cred.revision += 1;
        if (input.kdfIterations) cred.kdfIterations = input.kdfIterations;
        if (input.kdfMemoryMib) cred.kdfMemoryMib = input.kdfMemoryMib;
        if (input.kdfParallelism) cred.kdfParallelism = input.kdfParallelism;
      }
      this.session.local = {
        ...this.session.local,
        requiresKeyFile: nextReqKey,
        revision: (this.session.local.revision ?? 1) + 1,
      };
    }
    return structuredClone(this.session);
  }

  async localVaultSyncNow(options?: LocalSyncNowOptions): Promise<LocalSyncResult> {
    const now = new Date().toISOString();
    const local = this.session.local;
    const cred = local ? this.demoLocalVaultCreds.get(local.vaultId) : undefined;
    if (local?.syncState === 'needs_password') {
      if (!options?.remotePassword || options.remotePassword !== cred?.masterPassword) {
        throw new KeysmithIpcError('[InvalidCredentialsOrCorrupted] Remote master password is required', {
          code: 'InvalidCredentialsOrCorrupted',
        });
      }
    }
    const copies = cred?.conflictCopies ?? [];
    const syncState = copies.length > 0 ? 'conflict_copies_found' : 'synced';
    if (local) {
      local.revision += 1;
      local.syncState = syncState;
      local.lastPushedAt = now;
      local.conflictCopyCount = copies.length;
    }
    this.session.lastSyncAt = now;
    return {
      merged: false,
      conflictCount: 0,
      conflictCopies: [...copies],
      revision: local?.revision ?? 1,
      syncState,
    };
  }

  async localVaultListConflictCopies(): Promise<string[]> {
    const local = this.session.local;
    const cred = local ? this.demoLocalVaultCreds.get(local.vaultId) : undefined;
    return [...(cred?.conflictCopies ?? [])];
  }

  async localVaultMergeConflictCopies(
    paths: string[],
    _options?: LocalMergeConflictOptions,
  ): Promise<LocalSyncResult> {
    const now = new Date().toISOString();
    const local = this.session.local;
    const cred = local ? this.demoLocalVaultCreds.get(local.vaultId) : undefined;
    if (cred) {
      cred.conflictCopies = cred.conflictCopies.filter((p) => !paths.includes(p));
      cred.revision += 1;
    }
    if (local) {
      local.revision += 1;
      local.syncState = cred && cred.conflictCopies.length > 0 ? 'conflict_copies_found' : 'synced';
      local.lastPushedAt = now;
      local.conflictCopyCount = cred?.conflictCopies.length ?? 0;
    }
    this.emit('sync:data_changed', { vaultChanged: false, updatedItemIds: [], deletedItemIds: [] });
    return {
      merged: paths.length > 0,
      conflictCount: 0,
      conflictCopies: cred ? [...cred.conflictCopies] : [],
      revision: local?.revision ?? 1,
      syncState: local?.syncState ?? 'synced',
    };
  }

  async localVaultSetTarget(path: string): Promise<SessionState> {
    const clean = path.trim();
    if (!clean) throw new KeysmithIpcError('Target path is required', { code: 'VALIDATION' });
    if (this.session.local) {
      this.session.local = {
        ...this.session.local,
        targetPath: clean,
        syncState: 'synced',
        lastPushedAt: new Date().toISOString(),
      };
      const prof = this.demoLocalProfiles.find((p) => p.vaultId === this.session.local?.vaultId);
      if (prof) prof.targetPath = clean;
    }
    return structuredClone(this.session);
  }

  async localVaultListProfiles(): Promise<LocalVaultProfile[]> {
    return structuredClone(this.demoLocalProfiles);
  }

  async localVaultSwitch(vaultId: string): Promise<SessionState> {
    const clean = vaultId.trim().toLowerCase();
    const prof = this.demoLocalProfiles.find((p) => p.vaultId.toLowerCase() === clean);
    if (!prof) {
      throw new KeysmithIpcError(`Local vault profile not found: ${vaultId}`, { code: 'NOT_FOUND' });
    }
    const cred = this.demoLocalVaultCreds.get(prof.vaultId);
    this.session = {
      ...this.session,
      status: 'Locked',
      accountId: prof.vaultId,
      mode: 'local',
      email: '',
      serverUrl: '',
      displayName: prof.displayName,
      biometricEnabled: prof.biometricEnabled,
      faviconEnabled: false,
      local: {
        vaultId: prof.vaultId,
        displayName: prof.displayName,
        targetPath: prof.targetPath,
        requiresKeyFile: cred?.requiresKeyFile ?? false,
        revision: cred?.revision ?? 0,
        syncState: prof.pendingPush ? 'pending' : 'synced',
        conflictCopyCount: cred?.conflictCopies.length ?? 0,
        readOnlyHigherMinor: false,
      },
    };
    this.applyMockPinFields();
    this.emit('session:state_changed', { status: 'Locked', reason: 'local_switch' });
    return structuredClone(this.session);
  }

  async localVaultRemoveProfile(vaultId: string): Promise<void> {
    this.demoLocalProfiles = this.demoLocalProfiles.filter((p) => p.vaultId !== vaultId);
    if (this.session.mode === 'local' && this.session.local?.vaultId === vaultId) {
      this.session = {
        ...this.session,
        status: 'Unauthenticated',
        mode: 'cloud',
        local: undefined,
      };
      this.emit('session:state_changed', { status: 'Unauthenticated', reason: 'profile_removed' });
    }
  }

  async localVaultExportEmergencyKit(): Promise<ExportResult> {
    const stamp = new Date().toISOString().slice(0, 10);
    return {
      fileName: `keysmith-local-emergency-kit-${stamp}.pdf`,
      content: btoa('%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF'),
    };
  }

  async localVaultGetItemHistory(itemId: string): Promise<LocalItemHistoryEntry[]> {
    return structuredClone(this.demoLocalItemHistory.get(itemId) ?? []);
  }

  async localVaultTakePendingOpenPath(): Promise<string | null> {
    return null;
  }

  async snapshotList(): Promise<LocalSnapshotInfo[]> {
    return this.snapshots.map((s) => ({ ...s.info }));
  }

  async snapshotCreate(): Promise<LocalSnapshotInfo> {
    const now = new Date().toISOString();
    const id = makeId('snap');
    const active = this.items.filter((i) => !i.deletedAt);
    const info: LocalSnapshotInfo = {
      id,
      fileName: `keysmith-snapshot-${now.slice(0, 10)}.json`,
      createdAt: now,
      sizeBytes: JSON.stringify(active).length,
      itemCount: active.length,
      vaultCount: this.vaults.length,
    };
    this.snapshots.unshift({
      info,
      items: structuredClone(this.items),
      vaults: structuredClone(this.vaults),
    });
    const keep = this.appSettings.snapshotKeepCount ?? 5;
    if (this.snapshots.length > keep) {
      this.snapshots = this.snapshots.slice(0, keep);
    }
    return { ...info };
  }

  async snapshotRestore(snapshotId: string): Promise<ImportSummary> {
    const found = this.snapshots.find((s) => s.info.id === snapshotId);
    if (!found) throw new Error('Snapshot not found');
    this.items = structuredClone(found.items);
    this.vaults = structuredClone(found.vaults);
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: [], deletedItemIds: [] });
    return {
      importedVaults: found.vaults.length,
      importedItems: found.items.length,
      skippedItems: 0,
      warnings: [],
    };
  }

  async snapshotDelete(snapshotId: string): Promise<void> {
    this.snapshots = this.snapshots.filter((s) => s.info.id !== snapshotId);
  }

  // --- Items ---

  private toSummary(item: ItemDetail, report: WatchtowerReport): ItemSummary {
    const allFields = item.sections.flatMap((s) => s.fields);
    const username = allFields.find((f) => f.purpose === 'username' && f.value.trim())?.value.trim();
    const hasTotp = allFields.some((f) => f.fieldType === 'totp' && f.value.trim().length > 0);
    const hasPassword = allFields.some((f) => f.purpose === 'password' && f.value.trim().length > 0);
    const hasPasskey = (item.passkeys?.length ?? 0) > 0;
    return {
      id: item.id,
      vaultId: item.vaultId,
      title: item.title,
      subtitle: deriveSubtitle(item),
      category: item.category,
      icon: item.icon,
      tags: item.tags,
      favorite: item.favorite,
      archived: Boolean(item.archived),
      reprompt: Boolean(item.reprompt),
      ssoProvider: item.ssoProvider,
      linkedItemCount: item.linkedItemIds?.length ?? 0,
      attachmentCount: item.attachments?.length ?? 0,
      hasTotp,
      hasPasskey,
      primaryUrl: item.urls[0]?.uri,
      username,
      hasPassword,
      deletedAt: item.deletedAt,
      updatedAt: item.updatedAt,
      issues: report.itemIssues[item.id] ?? [],
    };
  }

  async itemList(filter: ItemFilter = {}): Promise<ItemSummary[]> {
    const report = runWatchtowerAudit(this.items, {
      checkHibp: this.hibpChecked,
      hibpCheckedAt: this.hibpCheckedAt,
    });

    const wantArchived = Boolean(filter.archived);

    const query = filter.query?.trim() ?? '';
    const scored: Array<{ item: ItemDetail; score: number }> = [];

    for (const item of this.items) {
      const isTrashed = Boolean(item.deletedAt);
      if (filter.trashed) {
        if (!isTrashed) continue;
      } else {
        if (isTrashed) continue;
        if (Boolean(item.archived) !== wantArchived) continue;
      }

      if (filter.vaultId && item.vaultId !== filter.vaultId) continue;
      if (filter.category && item.category !== filter.category) continue;
      if (filter.favorite && !item.favorite) continue;
      if (filter.passkeyOnly && (item.passkeys?.length ?? 0) === 0 && item.category !== 'passkey') continue;
      if (filter.tag && !item.tags.includes(filter.tag)) continue;
      if (filter.watchtowerIssue) {
        const issues = report.itemIssues[item.id] ?? [];
        if (!issues.includes(filter.watchtowerIssue)) continue;
      }
      let score = 0;
      if (query) {
        const matchedScore = scoreSearchQuery(item, this.vaults as Vault[], query);
        if (matchedScore === null) continue;
        score = matchedScore;
      }
      scored.push({ item, score });
    }

    const sortBy = filter.sortBy ?? 'title_asc';
    scored.sort((left, right) => {
      if (query && right.score !== left.score) {
        return right.score - left.score;
      }
      const a = left.item;
      const b = right.item;
      switch (sortBy) {
        case 'title_desc':
          return b.title.localeCompare(a.title, 'zh-CN');
        case 'updated_desc':
          return Date.parse(b.updatedAt) - Date.parse(a.updatedAt);
        case 'created_desc':
          return Date.parse(b.createdAt) - Date.parse(a.createdAt);
        case 'title_asc':
        default:
          return a.title.localeCompare(b.title, 'zh-CN');
      }
    });

    return scored.map(({ item }) => this.toSummary(item, report));
  }

  async itemGetAllStats(): Promise<ItemStats> {
    const active = this.items.filter((i) => !i.deletedAt && !i.archived);
    const archived = this.items.filter((i) => !i.deletedAt && Boolean(i.archived));
    const trashed = this.items.filter((i) => Boolean(i.deletedAt));
    const categoryCounts: Record<string, number> = {};
    const tagMap = new Map<string, number>();

    for (const item of active) {
      categoryCounts[item.category] = (categoryCounts[item.category] ?? 0) + 1;
      for (const tag of item.tags) {
        tagMap.set(tag, (tagMap.get(tag) ?? 0) + 1);
      }
    }

    const tagCounts = Array.from(tagMap.entries())
      .map(([tag, count]) => ({ tag, count }))
      .sort((a, b) => b.count - a.count || a.tag.localeCompare(b.tag, 'zh-CN'));

    return {
      totalCount: active.length,
      favoriteCount: active.filter((i) => i.favorite).length,
      archivedCount: archived.length,
      passkeyCount: active.filter((i) => (i.passkeys?.length ?? 0) > 0 || i.category === 'passkey').length,
      trashCount: trashed.length,
      categoryCounts,
      tagCounts,
    };
  }

  async itemGet(id: string): Promise<ItemDetail | null> {
    const found = this.items.find((i) => i.id === id);
    return found ? structuredClone(found) : null;
  }

  async itemCreate(draft: ItemDraft): Promise<ItemDetail> {
    const now = new Date().toISOString();
    const created: ItemDetail = {
      id: makeId('item'),
      vaultId: draft.vaultId,
      title: draft.title.trim() || 'Untitled Item',
      favorite: draft.favorite,
      archived: Boolean(draft.archived),
      reprompt: Boolean(draft.reprompt),
      ssoProvider: draft.ssoProvider?.trim() || undefined,
      linkedItemIds: draft.linkedItemIds ? [...draft.linkedItemIds] : [],
      schema: 'keysmith.item.v1',
      category: draft.category,
      subtitle: draft.subtitle,
      icon: draft.icon,
      tags: [...draft.tags],
      urls: structuredClone(draft.urls),
      sections: structuredClone(draft.sections),
      passkeys: structuredClone(draft.passkeys ?? []),
      notes: draft.notes,
      passwordHistory: [...draft.passwordHistory],
      watchtower: { ...draft.watchtower },
      attachments: structuredClone(draft.attachments ?? []),
      createdAt: now,
      updatedAt: now,
    };
    this.items.unshift(created);
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: [created.id], deletedItemIds: [] });
    this.markDemoSynced();
    return structuredClone(created);
  }

  async itemUpdate(id: string, draft: ItemDraft): Promise<ItemDetail> {
    const idx = this.items.findIndex((i) => i.id === id);
    if (idx === -1) throw new Error('Item not found');
    const prev = this.items[idx];
    const now = new Date().toISOString();

    const nextHistory = [...draft.passwordHistory];
    const prevPasswords = prev.sections
      .flatMap((s) => s.fields)
      .filter((f) => f.purpose === 'password' && f.value.trim())
      .map((f) => ({ id: f.id, value: f.value }));

    for (const prevField of prevPasswords) {
      const nextField = draft.sections.flatMap((s) => s.fields).find((f) => f.id === prevField.id);
      if (nextField && nextField.value.trim() && nextField.value !== prevField.value) {
        if (!nextHistory.some((h) => h.value === prevField.value)) {
          nextHistory.unshift({ value: prevField.value, changedAt: now });
        }
      }
    }

    const updated: ItemDetail = {
      ...prev,
      vaultId: draft.vaultId,
      title: draft.title.trim() || prev.title,
      favorite: draft.favorite,
      archived: draft.archived ?? prev.archived ?? false,
      reprompt: draft.reprompt ?? prev.reprompt ?? false,
      ssoProvider:
        draft.ssoProvider !== undefined
          ? draft.ssoProvider.trim() || undefined
          : prev.ssoProvider,
      linkedItemIds:
        draft.linkedItemIds !== undefined ? [...draft.linkedItemIds] : prev.linkedItemIds ?? [],
      category: draft.category,
      subtitle: draft.subtitle,
      icon: draft.icon,
      tags: [...draft.tags],
      urls: structuredClone(draft.urls),
      sections: structuredClone(draft.sections),
      passkeys: structuredClone(draft.passkeys ?? prev.passkeys ?? []),
      notes: draft.notes,
      passwordHistory: nextHistory.slice(0, 20),
      watchtower: { ...draft.watchtower },
      attachments: structuredClone(draft.attachments ?? prev.attachments ?? []),
      updatedAt: now,
    };

    this.items[idx] = updated;
    this.emit('sync:data_changed', { vaultChanged: false, updatedItemIds: [id], deletedItemIds: [] });
    this.markDemoSynced();
    return structuredClone(updated);
  }

  async itemUpdateWatchtowerFlags(id: string, flags: Partial<WatchtowerFlags>): Promise<ItemDetail> {
    const item = this.items.find((i) => i.id === id);
    if (!item) throw new Error('Item not found');
    item.watchtower = { ...item.watchtower, ...flags };
    item.updatedAt = new Date().toISOString();
    this.emit('sync:data_changed', { vaultChanged: false, updatedItemIds: [id], deletedItemIds: [] });
    return structuredClone(item);
  }

  async itemToggleFavorite(id: string, favorite: boolean): Promise<ItemDetail> {
    const item = this.items.find((i) => i.id === id);
    if (!item) throw new Error('Item not found');
    item.favorite = favorite;
    item.updatedAt = new Date().toISOString();
    this.emit('sync:data_changed', { vaultChanged: false, updatedItemIds: [id], deletedItemIds: [] });
    return structuredClone(item);
  }

  async itemDuplicate(id: string): Promise<ItemDetail> {
    const source = this.items.find((i) => i.id === id);
    if (!source) throw new Error('Item not found');
    const now = new Date().toISOString();
    const copy: ItemDetail = {
      ...structuredClone(source),
      id: makeId('item'),
      title: `${source.title} (Copy)`,
      favorite: false,
      archived: false,
      attachments: [],
      deletedAt: undefined,
      createdAt: now,
      updatedAt: now,
    };
    this.items.unshift(copy);
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: [copy.id], deletedItemIds: [] });
    return structuredClone(copy);
  }

  async itemSetArchived(id: string, archived: boolean): Promise<ItemDetail> {
    const item = this.items.find((i) => i.id === id);
    if (!item) throw new Error('Item not found');
    item.archived = archived;
    item.updatedAt = new Date().toISOString();
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: [id], deletedItemIds: [] });
    return structuredClone(item);
  }

  async itemMoveVault(ids: string[], targetVaultId: string): Promise<number> {
    const set = new Set(ids);
    let count = 0;
    const now = new Date().toISOString();
    for (const item of this.items) {
      if (set.has(item.id)) {
        item.vaultId = targetVaultId;
        item.updatedAt = now;
        count += 1;
      }
    }
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: ids, deletedItemIds: [] });
    return count;
  }

  async itemBatchTrash(ids: string[]): Promise<number> {
    const set = new Set(ids);
    let count = 0;
    const now = new Date().toISOString();
    for (const item of this.items) {
      if (set.has(item.id) && !item.deletedAt) {
        item.deletedAt = now;
        count += 1;
      }
    }
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: [], deletedItemIds: ids });
    return count;
  }

  async itemBatchAddTag(ids: string[], tag: string): Promise<number> {
    const clean = tag.trim().replace(/^#/, '');
    if (!clean) return 0;
    const set = new Set(ids);
    let count = 0;
    const now = new Date().toISOString();
    for (const item of this.items) {
      if (set.has(item.id)) {
        if (!item.tags.includes(clean)) {
          item.tags.push(clean);
          item.updatedAt = now;
        }
        count += 1;
      }
    }
    this.emit('sync:data_changed', { vaultChanged: false, updatedItemIds: ids, deletedItemIds: [] });
    return count;
  }

  async itemTrash(id: string): Promise<void> {
    const item = this.items.find((i) => i.id === id);
    if (!item) return;
    item.deletedAt = new Date().toISOString();
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: [], deletedItemIds: [id] });
    this.markDemoSynced();
  }

  async itemRestore(id: string): Promise<void> {
    const item = this.items.find((i) => i.id === id);
    if (!item) return;
    delete item.deletedAt;
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: [id], deletedItemIds: [] });
    this.markDemoSynced();
  }

  async itemDeletePermanent(id: string): Promise<void> {
    this.items = this.items.filter((i) => i.id !== id);
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: [], deletedItemIds: [id] });
    this.markDemoSynced();
  }

  async itemEmptyTrash(): Promise<number> {
    const trashedIds = this.items.filter((i) => Boolean(i.deletedAt)).map((i) => i.id);
    if (trashedIds.length === 0) return 0;
    const set = new Set(trashedIds);
    this.items = this.items.filter((i) => !set.has(i.id));
    this.emit('sync:data_changed', { vaultChanged: true, updatedItemIds: [], deletedItemIds: trashedIds });
    return trashedIds.length;
  }

  // --- Vaultwarden Sends ---

  async sendList(): Promise<SendItem[]> {
    return structuredClone(
      [...this.sends].sort((a, b) => Date.parse(b.revisionDate) - Date.parse(a.revisionDate)),
    );
  }

  async sendCreateText(input: SendCreateTextInput): Promise<SendItem> {
    if (!input.name.trim()) throw new Error('Send name cannot be empty');
    if (!input.text) throw new Error('Send text content cannot be empty');
    const now = new Date().toISOString();
    const id = makeId('send');
    const accessId = makeId('acc').replace(/_/g, '');
    const base = this.session.serverUrl.replace(/\/+$/, '');
    const created: SendItem = {
      id,
      accessId,
      sendType: 'text',
      name: input.name.trim(),
      notes: input.notes?.trim() || undefined,
      text: input.text,
      hidden: Boolean(input.hidden),
      shareUrl: `${base}/#/send/${accessId}/ZGVtb19zZWVkXzE2Ynl0ZXM`,
      maxAccessCount: input.maxAccessCount ?? null,
      accessCount: 0,
      expirationDate: input.expirationDate || undefined,
      deletionDate: input.deletionDate,
      revisionDate: now,
      disabled: Boolean(input.disabled),
      hideEmail: Boolean(input.hideEmail),
      hasPassword: Boolean(input.password?.trim()),
    };
    this.sends.unshift(created);
    return structuredClone(created);
  }

  async sendCreateFile(input: SendCreateFileInput): Promise<SendItem> {
    if (!input.name.trim()) throw new Error('Send name cannot be empty');
    if (!input.fileName.trim()) throw new Error('File name cannot be empty');
    const raw = input.dataBase64.includes('base64,') ? input.dataBase64.split('base64,')[1] : input.dataBase64;
    const size = estimateBase64Bytes(raw);
    if (size > 10 * 1024 * 1024) throw new Error('File exceeds the 10 MB limit');
    const now = new Date().toISOString();
    const id = makeId('send');
    const accessId = makeId('acc').replace(/_/g, '');
    const base = this.session.serverUrl.replace(/\/+$/, '');
    const created: SendItem = {
      id,
      accessId,
      sendType: 'file',
      name: input.name.trim(),
      notes: input.notes?.trim() || undefined,
      fileName: input.fileName.trim(),
      fileSize: size,
      fileSizeName: formatByteSize(size),
      hidden: false,
      shareUrl: `${base}/#/send/${accessId}/ZmlsZV9zZWVkXzE2Ynl0ZXM`,
      maxAccessCount: input.maxAccessCount ?? null,
      accessCount: 0,
      expirationDate: input.expirationDate || undefined,
      deletionDate: input.deletionDate,
      revisionDate: now,
      disabled: Boolean(input.disabled),
      hideEmail: Boolean(input.hideEmail),
      hasPassword: Boolean(input.password?.trim()),
    };
    this.sends.unshift(created);
    return structuredClone(created);
  }

  async sendUpdate(id: string, input: SendUpdateInput): Promise<SendItem> {
    const idx = this.sends.findIndex((s) => s.id === id);
    if (idx === -1) throw new Error('Send not found');
    const prev = this.sends[idx];
    const updated: SendItem = {
      ...prev,
      name: input.name.trim() || prev.name,
      text: prev.sendType === 'text' ? (input.text ?? prev.text) : undefined,
      hidden: prev.sendType === 'text' ? (input.hidden ?? prev.hidden) : false,
      notes: input.notes !== undefined ? (input.notes.trim() || undefined) : prev.notes,
      maxAccessCount: input.maxAccessCount !== undefined ? input.maxAccessCount : prev.maxAccessCount,
      expirationDate: input.expirationDate || undefined,
      deletionDate: input.deletionDate,
      disabled: input.disabled ?? prev.disabled,
      hideEmail: input.hideEmail ?? prev.hideEmail,
      hasPassword: input.password?.trim() ? true : prev.hasPassword,
      revisionDate: new Date().toISOString(),
    };
    this.sends[idx] = updated;
    return structuredClone(updated);
  }

  async sendRemovePassword(id: string): Promise<SendItem> {
    const target = this.sends.find((s) => s.id === id);
    if (!target) throw new Error('Send not found');
    target.hasPassword = false;
    target.revisionDate = new Date().toISOString();
    return structuredClone(target);
  }

  async sendDelete(id: string): Promise<void> {
    this.sends = this.sends.filter((s) => s.id !== id);
  }

  // --- Attachments ---

  async attachmentUpload(itemId: string, fileName: string, dataBase64: string): Promise<ItemAttachment> {
    const item = this.items.find((i) => i.id === itemId);
    if (!item) throw new Error('Item not found');
    const id = makeId('att');
    const size = estimateBase64Bytes(dataBase64);
    const att: ItemAttachment = {
      id,
      fileName,
      size,
      sizeName: formatByteSize(size),
      hasLocalData: true,
    };
    this.attachmentPayloads.set(`${itemId}:${id}`, {
      fileName,
      mimeType: inferMimeFromName(fileName),
      dataBase64,
    });
    item.attachments = [...(item.attachments ?? []), att];
    item.updatedAt = new Date().toISOString();
    this.emit('sync:data_changed', { vaultChanged: false, updatedItemIds: [itemId], deletedItemIds: [] });
    return structuredClone(att);
  }

  async attachmentDownload(itemId: string, attachmentId: string): Promise<AttachmentDownloadResult> {
    const stored = this.attachmentPayloads.get(`${itemId}:${attachmentId}`);
    if (!stored) {
      throw new Error('Local attachment data not found');
    }
    return structuredClone(stored);
  }

  async attachmentDelete(itemId: string, attachmentId: string): Promise<void> {
    const item = this.items.find((i) => i.id === itemId);
    if (!item) return;
    this.attachmentPayloads.delete(`${itemId}:${attachmentId}`);
    item.attachments = (item.attachments ?? []).filter((a) => a.id !== attachmentId);
    item.updatedAt = new Date().toISOString();
    this.emit('sync:data_changed', { vaultChanged: false, updatedItemIds: [itemId], deletedItemIds: [] });
  }

  // --- Sync ---

  async syncGetStatus(): Promise<SyncStatus> {
    return { ...this.syncStatusState };
  }

  async syncNow(): Promise<SyncStatus> {
    this.syncStatusState = { ...this.syncStatusState, state: 'syncing' };
    this.emit('sync:status', { ...this.syncStatusState });
    await new Promise((r) => setTimeout(r, 650));
    const now = new Date().toISOString();
    this.session.lastSyncAt = now;
    this.syncStatusState = {
      state: 'idle',
      pendingCount: 0,
      lastSyncAt: now,
      signalrConnected: true,
    };
    this.emit('sync:status', { ...this.syncStatusState });
    this.emit('sync:data_changed', { vaultChanged: false, updatedItemIds: [], deletedItemIds: [] });
    return { ...this.syncStatusState };
  }

  // --- TOTP / Generator / Watchtower / SSH / Favicon ---

  async totpCompute(secretOrUri: string): Promise<TotpCode> {
    return computeTotp(secretOrUri);
  }

  async totpParseQrImage(_imageBase64: string): Promise<string> {
    throw new Error('Offline QR code recognition is not supported in browser preview mode. Please use the desktop app.');
  }

  async totpScanScreenQr(): Promise<string | null> {
    throw new Error('Screen QR code scanning is not supported in browser preview mode. Please use the desktop app.');
  }

  async generatorGenerate(options: GeneratorOptions): Promise<GeneratorResult> {
    return generateSecret(options);
  }

  async generatorGenerateMaskedEmail(domainHint?: string): Promise<string> {
    const cleanDomain =
      this.appSettings.maskedEmail?.domain?.trim() || 'example.com';
    const prefix =
      domainHint
        ?.trim()
        .replace(/^https?:\/\//i, '')
        .split('/')[0]
        .split('.')[0]
        .replace(/[^a-z0-9]/gi, '')
        .toLowerCase() || 'alias';
    const token = Math.random().toString(36).slice(2, 8);
    return `${prefix}.${token}@${cleanDomain}`;
  }

  async generatorHistoryList(): Promise<GeneratorHistoryEntry[]> {
    return structuredClone(this.generatorHistory);
  }

  async generatorHistoryRecord(
    value: string,
    mode: GeneratorMode | 'masked_email' | string,
    entropyBits: number,
    source?: string,
  ): Promise<GeneratorHistoryEntry> {
    const entry: GeneratorHistoryEntry = {
      id: makeId('genh'),
      value,
      mode,
      entropyBits,
      source,
      createdAt: new Date().toISOString(),
    };
    this.generatorHistory = [entry, ...this.generatorHistory.filter((e) => e.value !== value)].slice(0, 50);
    return structuredClone(entry);
  }

  async generatorHistoryClear(): Promise<void> {
    this.generatorHistory = [];
  }

  async watchtowerScan(checkHibp = false): Promise<WatchtowerReport> {
    if (checkHibp) {
      const samplePw = this.items[0]?.sections[0]?.fields[1]?.value ?? 'Keysmith';
      await sha1PrefixHex(samplePw);
      await new Promise((r) => setTimeout(r, 520));
      this.hibpChecked = true;
      this.hibpCheckedAt = new Date().toISOString();
    }
    return runWatchtowerAudit(this.items, {
      checkHibp: this.hibpChecked,
      hibpCheckedAt: this.hibpCheckedAt,
    });
  }

  async sshGenerateEd25519(comment = 'keysmith@local'): Promise<SshKeyPair> {
    const raw = new Uint8Array(32);
    crypto.getRandomValues(raw);
    const pubB64 = btoa(String.fromCharCode(...raw)).replace(/=+$/, '');
    const privBody = encodeBase64Utf8(`openssh-key-v1-demo:${pubB64}:${comment}`);
    const digest = await crypto.subtle.digest('SHA-256', raw);
    const fpB64 = btoa(String.fromCharCode(...new Uint8Array(digest))).replace(/=+$/, '');
    return {
      publicKey: `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI${pubB64.slice(0, 32)} ${comment}`,
      privateKeyOpenssh: `-----BEGIN OPENSSH PRIVATE KEY-----\n${privBody}\n-----END OPENSSH PRIVATE KEY-----`,
      fingerprintSha256: `SHA256:${fpB64}`,
    };
  }

  async sshAgentSocketPath(): Promise<string> {
    return '~/Library/Application Support/dev.keysmith.desktop/ssh-agent.sock';
  }

  async sshAgentGetStatus(): Promise<SshAgentStatus> {
    const enabled = this.appSettings.sshAgentEnabled === true;
    const loadedKeyCount = enabled
      ? this.items.filter((i) => !i.deletedAt && !i.archived && i.category === 'ssh_key').length
      : 0;
    return {
      enabled,
      biometricConfirm: Boolean(this.session.sshBiometricConfirm),
      socketListening: enabled,
      socketPath: '~/Library/Application Support/dev.keysmith.desktop/ssh-agent.sock',
      sshConfigPath: '~/.ssh/config',
      sshConfigConfigured: this.demoSshConfigured,
      sshConfigConflictAgent: null,
      loadedKeyCount,
    };
  }

  async sshAgentConfigureSshConfig(enable: boolean): Promise<SshAgentStatus> {
    this.demoSshConfigured = enable;
    return this.sshAgentGetStatus();
  }

  async sshAgentFixSshConfigConflict(): Promise<SshConfigFixResult> {
    this.demoSshConfigured = true;
    return {
      status: await this.sshAgentGetStatus(),
      backupPath: '~/.ssh/config.keysmith-backup-demo',
      fixedCount: 0,
    };
  }

  private demoGitSigning: {
    gpgFormat: string | null;
    signingKey: string | null;
    commitGpgsign: boolean;
    tagGpgsign: boolean;
  } = {
    gpgFormat: null,
    signingKey: null,
    commitGpgsign: false,
    tagGpgsign: false,
  };

  async sshGitGetSigningStatus(): Promise<GitSshSigningStatus> {
    const keys = this.items
      .filter((i) => !i.deletedAt && !i.archived && i.category === 'ssh_key')
      .map((i) => {
        const pub =
          i.sections
            .flatMap((s) => s.fields)
            .find((f) => f.fieldType === 'ssh_public_key')?.value ?? '';
        const fp =
          i.sections
            .flatMap((s) => s.fields)
            .find((f) => f.value.startsWith('SHA256:'))?.value ?? 'SHA256:demo';
        return { itemId: i.id, title: i.title, publicKey: pub, fingerprintSha256: fp };
      })
      .filter((k) => Boolean(k.publicKey.trim()));
    const matched = keys.find(
      (k) =>
        this.demoGitSigning.signingKey &&
        this.demoGitSigning.signingKey.includes(k.publicKey.trim().split(/\s+/)[1] ?? ''),
    );
    return {
      gitAvailable: true,
      gpgFormat: this.demoGitSigning.gpgFormat,
      signingKey: this.demoGitSigning.signingKey,
      commitGpgsign: this.demoGitSigning.commitGpgsign,
      tagGpgsign: this.demoGitSigning.tagGpgsign,
      sshProgram: this.demoGitSigning.commitGpgsign ? '~/.ssh/keysmith-git-ssh-sign' : null,
      helperProgramPath: '~/.ssh/keysmith-git-ssh-sign',
      helperInstalled: this.demoGitSigning.commitGpgsign,
      allowedSignersPath: '~/.ssh/allowed_signers',
      configuredWithKeysmith:
        this.demoGitSigning.gpgFormat === 'ssh' && this.demoGitSigning.commitGpgsign,
      matchedKeyId: matched?.itemId ?? null,
      matchedKeyTitle: matched?.title ?? null,
      availableKeys: keys,
    };
  }

  async sshGitConfigureSigning(
    publicKey: string,
    signTags?: boolean,
  ): Promise<GitSshSigningStatus> {
    this.demoGitSigning = {
      gpgFormat: 'ssh',
      signingKey: `key::${publicKey.trim()}`,
      commitGpgsign: true,
      tagGpgsign: Boolean(signTags),
    };
    return this.sshGitGetSigningStatus();
  }

  async sshGitClearSigning(): Promise<GitSshSigningStatus> {
    this.demoGitSigning = {
      gpgFormat: null,
      signingKey: null,
      commitGpgsign: false,
      tagGpgsign: false,
    };
    return this.sshGitGetSigningStatus();
  }

  async autofillAutoType(
    _itemId: string,
    _mode: 'credentials' | 'username' | 'password' | 'totp' = 'credentials',
    _submit = true,
  ): Promise<void> {}

  async faviconFetch(_host: string): Promise<string | null> {
    return null;
  }

  // --- Clipboard Guard ---

  async clipboardCopySecret(text: string, label: string, isSensitive: boolean): Promise<void> {
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      }
    } catch {
      // Fallback for non-focused or permission-restricted webviews
    }

    if (this.clipboardTimer !== null) {
      window.clearInterval(this.clipboardTimer);
      this.clipboardTimer = null;
    }

    if (!isSensitive) {
      this.clipboardState = null;
      this.emit('clipboard:tick', null);
      return;
    }

    const total = this.session.clipboardClearSeconds;
    if (total <= 0) {
      this.clipboardState = null;
      this.emit('clipboard:tick', null);
      return;
    }

    this.clipboardState = { label, remainingSeconds: total, totalSeconds: total };
    this.emit('clipboard:tick', { ...this.clipboardState });

    this.clipboardTimer = window.setInterval(() => {
      if (!this.clipboardState) return;
      this.clipboardState.remainingSeconds -= 1;
      if (this.clipboardState.remainingSeconds <= 0) {
        void this.clipboardClearNow();
      } else {
        this.emit('clipboard:tick', { ...this.clipboardState });
      }
    }, 1000);
  }

  async clipboardClearNow(): Promise<void> {
    const label = this.clipboardState?.label ?? 'Sensitive data';
    if (this.clipboardTimer !== null) {
      window.clearInterval(this.clipboardTimer);
      this.clipboardTimer = null;
    }
    this.clipboardState = null;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText('');
      }
    } catch {
      // ignore
    }
    this.emit('clipboard:tick', null);
    this.emit('clipboard:cleared', { label });
  }

  async clipboardReadImageBase64(): Promise<string | null> {
    return null;
  }

  // --- Window / System Helpers ---

  async windowMainReady(): Promise<void> {}

  async windowSetCompactLock(_compact: boolean): Promise<void> {}

  async windowOpenLargeType(label: string, value: string): Promise<void> {
    this.largeTypePayload = { label, value };
    this.emit('large-type:updated', { label, value });
  }

  async windowCloseLargeType(): Promise<void> {
    this.largeTypePayload = null;
  }

  async windowSetLargeTypePin(_pinned: boolean): Promise<void> {}

  async largeTypeGetPayload(): Promise<LargeTypePayload | null> {
    return this.largeTypePayload ? { ...this.largeTypePayload } : null;
  }

  async windowToggleQuickAccess(): Promise<void> {
    this.emit('ui:toggle_quick_access', {});
  }

  async windowHideQuickAccess(): Promise<void> {}

  async windowFocusMainItem(itemId: string): Promise<void> {
    this.emit('ui:focus_item', { itemId });
  }

  async windowOpenGenerator(): Promise<void> {}

  async windowToggleGenerator(): Promise<void> {}

  async windowCloseGenerator(): Promise<void> {}

  async systemOpenUrl(url: string): Promise<void> {
    window.open(url, '_blank', 'noopener,noreferrer');
  }

  async browserIntegrationStatus(): Promise<BrowserIntegrationStatus> {
    return {
      extensionId: 'ianpdijhflnmmhbmjdhiombdghhpfkmg',
      hostPath: '/Applications/Keysmith.app/Contents/MacOS/keysmith-desktop',
      extensionDir: '~/Library/Application Support/dev.keysmith.desktop/browser-extension',
      extensionVersion: '0.1.6',
      browsers: [
        {
          id: 'chrome',
          label: 'Google Chrome',
          detected: true,
          configured: true,
          manifestPath:
            '~/Library/Application Support/Google/Chrome/NativeMessagingHosts/dev.keysmith.desktop.json',
        },
        {
          id: 'edge',
          label: 'Microsoft Edge',
          detected: false,
          configured: false,
          manifestPath:
            '~/Library/Application Support/Microsoft Edge/NativeMessagingHosts/dev.keysmith.desktop.json',
        },
        {
          id: 'arc',
          label: 'Arc',
          detected: false,
          configured: false,
          manifestPath:
            '~/Library/Application Support/Arc/User Data/NativeMessagingHosts/dev.keysmith.desktop.json',
        },
        {
          id: 'brave',
          label: 'Brave',
          detected: false,
          configured: false,
          manifestPath:
            '~/Library/Application Support/BraveSoftware/Brave-Browser/NativeMessagingHosts/dev.keysmith.desktop.json',
        },
      ],
    };
  }

  async browserIntegrationConfigure(_extraExtensionId?: string): Promise<BrowserIntegrationStatus> {
    return this.browserIntegrationStatus();
  }

  async browserOpenExtensionFolder(): Promise<string> {
    return '~/Library/Application Support/dev.keysmith.desktop/browser-extension';
  }

  async organizationList(): Promise<OrganizationInfo[]> {
    return [];
  }

  async itemShareToOrganization(
    itemId: string,
    _organizationId: string,
    _collectionIds: string[],
  ): Promise<ItemDetail> {
    const existing = await this.itemGet(itemId);
    if (!existing) throw new Error('Item not found');
    return existing;
  }

  async appCheckUpdateInfo(): Promise<AppUpdateInfo> {
    return {
      currentVersion: '0.1.0',
      channel: 'stable',
      signed: false,
      status: 'v0.1.0',
      latestVersion: '0.1.0',
      updateAvailable: false,
      notes: 'v0.1.0',
      checkedAt: new Date().toISOString(),
      canAutoInstall: false,
    };
  }

  async appInstallUpdate(): Promise<void> {
    this.emit('updater:progress', { stage: 'downloading', downloaded: 50, total: 100, percent: 50 });
    await new Promise((r) => setTimeout(r, 80));
    this.emit('updater:progress', { stage: 'installing', downloaded: 100, total: 100, percent: 100 });
    await new Promise((r) => setTimeout(r, 50));
    this.emit('updater:progress', { stage: 'relaunching', downloaded: 100, total: 100, percent: 100 });
  }

  async appSettingsGet(): Promise<AppSettings> {
    return { ...this.appSettings, customShortcuts: { ...this.appSettings.customShortcuts } };
  }

  async appSettingsUpdate(patch: AppSettingsPatch): Promise<AppSettings> {
    this.appSettings = {
      ...this.appSettings,
      ...patch,
      customShortcuts: patch.customShortcuts
        ? { ...patch.customShortcuts }
        : { ...this.appSettings.customShortcuts },
    };
    this.emit('ui:settings_changed', { ...this.appSettings });
    return this.appSettingsGet();
  }

  async debugLogGetStatus(): Promise<DebugLogStatus> {
    const enabled = Boolean(this.appSettings.debugLogging);
    return {
      enabled,
      envOverride: false,
      logDir: '~/Library/Application Support/dev.keysmith.desktop/logs',
      logFilePath: '~/Library/Application Support/dev.keysmith.desktop/logs/keysmith-debug.log',
      totalSizeBytes: enabled ? 256 : 0,
      fileCount: enabled ? 1 : 0,
    };
  }

  async debugLogReadTail(_maxBytes?: number): Promise<string> {
    if (!this.appSettings.debugLogging) return '';
    return `${new Date().toISOString()} [core] debug logging enabled via settings\n`;
  }

  async debugLogClear(): Promise<DebugLogStatus> {
    return {
      enabled: Boolean(this.appSettings.debugLogging),
      envOverride: false,
      logDir: '~/Library/Application Support/dev.keysmith.desktop/logs',
      logFilePath: '~/Library/Application Support/dev.keysmith.desktop/logs/keysmith-debug.log',
      totalSizeBytes: 0,
      fileCount: 0,
    };
  }

  async debugLogOpenFolder(): Promise<string> {
    return '~/Library/Application Support/dev.keysmith.desktop/logs';
  }

  async platformGetCapabilities(): Promise<PlatformCapabilities> {
    return {
      os: 'macos',
      hasTrayHost: true,
      supportsVibrancy: true,
      polkitPolicyInstalled: true,
      customWindowChrome: false,
    };
  }

  async appQuit(): Promise<void> {
    // no-op in web prototype mode
  }
}
