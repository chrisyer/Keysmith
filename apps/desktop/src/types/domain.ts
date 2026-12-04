export type ItemCategory =
  | 'login'
  | 'password'
  | 'secure_note'
  | 'credit_card'
  | 'identity'
  | 'api_credential'
  | 'database'
  | 'server'
  | 'ssh_key'
  | 'software_license'
  | 'passkey'
  | 'bank_account'
  | 'crypto_wallet'
  | 'wifi_router'
  | 'passport'
  | 'driver_license'
  | 'membership'
  | 'medical_record'
  | 'document';

export type FieldType =
  | 'text'
  | 'password'
  | 'email'
  | 'url'
  | 'totp'
  | 'date'
  | 'month_year'
  | 'phone'
  | 'number'
  | 'address'
  | 'multiline'
  | 'ssh_private_key'
  | 'ssh_public_key'
  | 'key_value'
  | 'boolean'
  | 'linked';

export type FieldPurpose =
  | 'username'
  | 'password'
  | 'totp'
  | 'card_number'
  | 'card_cvv'
  | 'card_expiry'
  | 'pin'
  | 'recovery_codes';

export type UrlMatchRule = 'domain' | 'host' | 'starts_with' | 'exact' | 'never';

export type ItemIcon =
  | { kind: 'domain'; host: string }
  | { kind: 'preset'; name: string; color: string };

export interface ItemField {
  id: string;
  label: string;
  fieldType: FieldType;
  value: string;
  sensitive: boolean;
  copyable: boolean;
  purpose?: FieldPurpose;
  linkedId?: number;
}

export interface ItemSection {
  id: string;
  title: string;
  fields: ItemField[];
}

export interface ItemUrl {
  id: string;
  uri: string;
  label?: string;
  matchRule: UrlMatchRule;
}

export interface PasswordHistoryEntry {
  value: string;
  changedAt: string;
}

export interface WatchtowerFlags {
  ignoreWeak: boolean;
  ignoreReused: boolean;
  ignoreMissing2fa: boolean;
  ignoreUnsecuredUrl: boolean;
  ignoreExpiring?: boolean;
  ignorePasskeyAvailable?: boolean;
}

export interface ItemAttachment {
  id: string;
  fileName: string;
  size: number;
  sizeName: string;
  hasLocalData: boolean;
}

export interface PasskeyCredential {
  credentialId: string; // unpadded Base64URL
  rpId: string;
  rpName: string;
  userHandle: string; // unpadded Base64URL
  userName: string;
  userDisplayName: string;
  algorithm: number; // -7 (ES256 P-256) | -8 (EdDSA)
  privateKeyPkcs8: string;
  publicKeySpki: string;
  signCount: number;
  discoverable: boolean;
  aaguid: string;
  transports: string[];
  backedUp: boolean;
  createdAt: string;
  lastUsedAt?: string;
}

export interface AccountPasskey {
  id: string; // unpadded Base64URL credential ID
  passkeyUserId: string; // unpadded Base64URL user ID
  credentialPublicKey: string;
  credentialType: 'public-key';
  credentialDeviceType: 'singleDevice' | 'multiDevice';
  credentialBackedUp: boolean;
  aaguid: string;
  providerIcon?: string;
  name: string;
  transports: string[];
  lastUsedAt?: number;
  registeredAt: number;
  counter: number;
  prfSupported: boolean;
}

export interface PasskeyAssertionReceipt {
  credentialId: string;
  rpId: string;
  userName: string;
  clientDataHash: string;
  authenticatorData: string;
  signature: string;
  signCount: number;
  verifiedAt: string;
}

export interface ItemPayload {
  schema: 'keysmith.item.v1';
  category: ItemCategory;
  subtitle?: string;
  icon?: ItemIcon;
  tags: string[];
  urls: ItemUrl[];
  sections: ItemSection[];
  passkeys: PasskeyCredential[];
  notes: string;
  passwordHistory: PasswordHistoryEntry[];
  watchtower: WatchtowerFlags;
  archived?: boolean;
  reprompt?: boolean;
  ssoProvider?: string;
  linkedItemIds?: string[];
  attachments?: ItemAttachment[];
  createdAt: string;
  updatedAt: string;
}

export interface Vault {
  id: string;
  name: string;
  icon: string;
  color: string;
  isDefault: boolean;
  isOrganization?: boolean;
  travelSafe?: boolean;
  itemCount: number;
}

export type WatchtowerIssueType =
  | 'weak'
  | 'reused'
  | 'missing_2fa'
  | 'unsecured_url'
  | 'expiring'
  | 'breached'
  | 'passkey_available';

export interface ItemSummary {
  id: string;
  vaultId: string;
  title: string;
  subtitle: string;
  category: ItemCategory;
  icon?: ItemIcon;
  tags: string[];
  favorite: boolean;
  archived?: boolean;
  reprompt?: boolean;
  ssoProvider?: string;
  linkedItemCount?: number;
  attachmentCount?: number;
  hasTotp: boolean;
  hasPasskey: boolean;
  primaryUrl?: string;
  username?: string;
  hasPassword: boolean;
  deletedAt?: string;
  updatedAt: string;
  issues: WatchtowerIssueType[];
}

export interface ItemDetail extends ItemPayload {
  id: string;
  vaultId: string;
  title: string;
  favorite: boolean;
  deletedAt?: string;
}

export interface ItemDraft {
  id?: string;
  vaultId: string;
  title: string;
  favorite: boolean;
  archived?: boolean;
  reprompt?: boolean;
  ssoProvider?: string;
  linkedItemIds?: string[];
  category: ItemCategory;
  subtitle?: string;
  icon?: ItemIcon;
  tags: string[];
  urls: ItemUrl[];
  sections: ItemSection[];
  passkeys: PasskeyCredential[];
  notes: string;
  passwordHistory: PasswordHistoryEntry[];
  watchtower: WatchtowerFlags;
  attachments?: ItemAttachment[];
}

export type SortBy = 'title_asc' | 'title_desc' | 'updated_desc' | 'created_desc';

export interface ItemFilter {
  vaultId?: string | null;
  category?: ItemCategory | null;
  tag?: string | null;
  favorite?: boolean;
  archived?: boolean;
  passkeyOnly?: boolean;
  trashed?: boolean;
  watchtowerIssue?: WatchtowerIssueType | null;
  query?: string;
  sortBy?: SortBy;
}

export interface ItemStats {
  totalCount: number;
  favoriteCount: number;
  archivedCount: number;
  passkeyCount: number;
  trashCount: number;
  categoryCounts: Record<string, number>;
  tagCounts: Array<{ tag: string; count: number }>;
}

export type AuthStatus = 'Unauthenticated' | 'Locked' | 'Unlocked';

export type AccountMode = 'cloud' | 'local';

export type LocalSyncState =
  | 'synced'
  | 'pending'
  | 'conflict_copies_found'
  | 'target_unavailable'
  | 'needs_password';

export interface LocalSessionInfo {
  vaultId: string;
  displayName: string;
  targetPath: string;
  requiresKeyFile: boolean;
  revision: number;
  syncState: LocalSyncState;
  lastPushedAt?: string;
  conflictCopyCount: number;
  readOnlyHigherMinor: boolean;
}

export interface LocalVaultKdfInfo {
  algorithm: 'argon2id';
  iterations: number;
  memoryMib: number;
  parallelism: number;
  withinLimits: boolean;
}

export interface LocalVaultHeaderInfo {
  vaultId: string;
  formatMajor: number;
  formatMinor: number;
  compression: 'none' | 'gzip';
  requiresKeyFile: boolean;
  kdfParams: LocalVaultKdfInfo;
}

export type LocalVaultErrorCode =
  | 'KdbxDetected'
  | 'UnsupportedMajorVersion'
  | 'KdfLimitsExceeded'
  | 'KeyFileRequired'
  | 'InvalidCredentialsOrCorrupted'
  | 'VaultIdMismatch';

export interface LocalVaultCreateInput {
  targetPath: string;
  name: string;
  masterPassword: string;
  keyFilePath?: string;
  generateKeyFilePath?: string;
  kdfIterations?: number;
  kdfMemoryMib?: number;
  kdfParallelism?: number;
}

export interface LocalVaultOpenInput {
  targetPath: string;
  masterPassword: string;
  keyFilePath?: string;
  keyFileBytesBase64?: string;
  targetBookmarkBase64?: string;
}

export interface LocalVaultChangeCredentialsInput {
  oldMasterPassword: string;
  oldKeyFilePath?: string;
  newMasterPassword: string;
  newKeyFilePath?: string;
  kdfIterations?: number;
  kdfMemoryMib?: number;
  kdfParallelism?: number;
}

export interface LocalSyncResult {
  merged: boolean;
  conflictCount: number;
  conflictCopies: string[];
  revision: number;
  syncState: LocalSyncState;
}

export interface LocalVaultProfile {
  vaultId: string;
  displayName: string;
  targetPath: string;
  targetBookmarkBase64?: string;
  lastOpenedAt: string;
  lastTargetSha256?: string;
  pendingPush: boolean;
  biometricEnabled: boolean;
  autoLockMinutes?: number;
  clipboardClearSeconds?: number;
}

export interface SessionState {
  status: AuthStatus;
  accountId: string;
  mode?: AccountMode;
  local?: LocalSessionInfo;
  email: string;
  displayName: string;
  serverUrl: string;
  biometricEnabled: boolean;
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  lastSyncAt: string;
  kdfType: 'Argon2id' | 'PBKDF2' | string;
  closeToTray: boolean;
  lockOnSleep: boolean;
  screenCaptureProtected: boolean;
  vibrancyEnabled: boolean;
  faviconEnabled: boolean;
  quickAccessShortcut: string;
  biometricMaxDays: number;
  launchAtLogin: boolean;
  travelMode?: boolean;
  trashAutoPurgeDays?: number;
  sshBiometricConfirm?: boolean;
  pinEnabled?: boolean;
  pinUnlockAvailable?: boolean;
  pinRequireMasterPasswordOnRestart?: boolean;
}

export type SessionPreferencesPatch = Partial<
  Pick<
    SessionState,
    | 'biometricEnabled'
    | 'autoLockMinutes'
    | 'clipboardClearSeconds'
    | 'closeToTray'
    | 'lockOnSleep'
    | 'screenCaptureProtected'
    | 'vibrancyEnabled'
    | 'faviconEnabled'
    | 'quickAccessShortcut'
    | 'biometricMaxDays'
    | 'launchAtLogin'
    | 'travelMode'
    | 'trashAutoPurgeDays'
    | 'sshBiometricConfirm'
  >
>;

export type SyncStateKind = 'idle' | 'syncing' | 'offline' | 'error';

export interface SyncStatus {
  state: SyncStateKind;
  pendingCount: number;
  lastSyncAt: string;
  message?: string;
  signalrConnected: boolean;
}

export type GeneratorMode = 'password' | 'passphrase' | 'pin';

export interface GeneratorOptions {
  mode: GeneratorMode;
  length: number;
  includeDigits: boolean;
  includeSymbols: boolean;
  excludeAmbiguous: boolean;
  wordCount: number;
  separator: '-' | '.' | '_' | ' ';
  capitalize: boolean;
  includeNumberInPhrase: boolean;
  pinLength: number;
}

export interface PasswordStrength {
  score: 0 | 1 | 2 | 3 | 4;
  label: string;
  entropyBits: number;
}

export interface GeneratorResult {
  value: string;
  strength: PasswordStrength;
}

export interface TotpCode {
  code: string;
  formattedCode: string;
  remainingSeconds: number;
  period: number;
}

export interface WatchtowerReport {
  score: number;
  totalAudited: number;
  totalRiskItems: number;
  counts: Record<WatchtowerIssueType, number>;
  itemIdsByIssue: Record<WatchtowerIssueType, string[]>;
  itemIssues: Record<string, WatchtowerIssueType[]>;
  hibpChecked: boolean;
  hibpCheckedAt?: string;
}

export interface KdfConfig {
  kdf: 0 | 1;
  kdfIterations: number;
  kdfMemory?: number;
  kdfParallelism?: number;
}

export interface AccountSummary {
  id: string;
  mode?: AccountMode;
  email: string;
  displayName: string;
  serverUrl: string;
  isActive: boolean;
  kdfType: string;
  lastSyncAt: string;
}

export interface GeneratorHistoryEntry {
  id: string;
  value: string;
  mode: GeneratorMode | 'masked_email' | string;
  entropyBits: number;
  source?: string;
  createdAt: string;
}

export interface SshKeyPair {
  publicKey: string;
  privateKeyOpenssh: string;
  fingerprintSha256: string;
}

export interface AttachmentDownloadResult {
  fileName: string;
  mimeType: string;
  dataBase64: string;
}

export type ImportFormat =
  | 'keysmith_encrypted_json'
  | '1pux'
  | 'bitwarden_json'
  | 'bitwarden_csv'
  | 'chrome_csv';

export interface ImportSummary {
  importedVaults: number;
  importedItems: number;
  skippedItems: number;
  warnings: string[];
}

export interface ImportPreviewItem {
  index: number;
  title: string;
  username?: string | null;
  url?: string | null;
  category: ItemCategory;
  groupName?: string | null;
  hasTotp: boolean;
  hasPasskey: boolean;
  tags: string[];
}

export interface ImportPreviewResult {
  vaults: string[];
  items: ImportPreviewItem[];
  skippedItems: number;
  warnings: string[];
}

export type ExportFormat = 'keysmith_encrypted_json' | 'bitwarden_json' | 'csv';

export interface ExportResult {
  fileName: string;
  content: string;
}

export type MaskedEmailProvider =
  | 'catch_all'
  | 'simple_login'
  | 'addy_io'
  | 'fastmail'
  | 'duck_duck_go';

export interface MaskedEmailConfig {
  provider: MaskedEmailProvider;
  apiKey: string;
  domain: string;
  apiBaseUrl?: string;
}

export interface LocalSnapshotInfo {
  id: string;
  fileName: string;
  createdAt: string;
  sizeBytes: number;
  itemCount: number;
  vaultCount: number;
}

export interface CollectionInfo {
  id: string;
  organizationId: string;
  name: string;
  readOnly: boolean;
}

export interface OrganizationInfo {
  id: string;
  name: string;
  hasKey: boolean;
  collections: CollectionInfo[];
}

export interface AppUpdateInfo {
  currentVersion: string;
  channel?: string;
  signed?: boolean;
  status?: string;
  latestVersion?: string;
  updateAvailable?: boolean;
  releaseUrl?: string;
  notes?: string;
  checkedAt?: string;
  canAutoInstall?: boolean;
}

export interface UpdaterProgressPayload {
  stage: 'downloading' | 'installing' | 'relaunching' | string;
  downloaded: number;
  total?: number;
  percent?: number;
  message?: string;
}

export type LanguageMode =
  | 'system'
  | 'en'
  | 'zh-CN'
  | 'zh-TW'
  | 'ja'
  | 'ko'
  | 'de'
  | 'fr'
  | 'es';

export type SyncMode = 'auto' | 'manual';
export type SshApprovalPolicy = 'always' | '60s' | 'until_lock';

export interface AppSettings {
  language: LanguageMode;
  theme: 'system' | 'light' | 'dark';
  customShortcuts: Record<string, string>;
  lastServerUrl?: string;
  maskedEmail?: MaskedEmailConfig;
  customEquivalentDomains?: string[][];
  syncedGlobalEquivalentDomains?: string[][];
  disabledAutofillDomains?: string[];
  autoCopyTotpOnFill?: boolean;
  sshAgentEnabled?: boolean;
  sshApprovalPolicy?: SshApprovalPolicy;
  snapshotIntervalDays?: number;
  snapshotKeepCount?: number;
  syncMode?: SyncMode;
  macosLoginKeychainFallback?: boolean;
  debugLogging?: boolean;
}

export interface AppSettingsPatch {
  language?: LanguageMode;
  theme?: 'system' | 'light' | 'dark';
  customShortcuts?: Record<string, string>;
  lastServerUrl?: string;
  maskedEmail?: MaskedEmailConfig;
  customEquivalentDomains?: string[][];
  syncedGlobalEquivalentDomains?: string[][];
  disabledAutofillDomains?: string[];
  autoCopyTotpOnFill?: boolean;
  sshAgentEnabled?: boolean;
  sshApprovalPolicy?: SshApprovalPolicy;
  snapshotIntervalDays?: number;
  snapshotKeepCount?: number;
  syncMode?: SyncMode;
  macosLoginKeychainFallback?: boolean;
  debugLogging?: boolean;
}

export interface DebugLogStatus {
  enabled: boolean;
  envOverride: boolean;
  logDir: string;
  logFilePath: string;
  totalSizeBytes: number;
  fileCount: number;
}

export interface SshAgentStatus {
  enabled: boolean;
  biometricConfirm: boolean;
  socketListening: boolean;
  socketPath: string;
  sshConfigPath: string;
  sshConfigConfigured: boolean;
  sshConfigConflictAgent?: string | null;
  loadedKeyCount: number;
}

export interface SshIdentity {
  itemId: string;
  title: string;
  publicKey: string;
  fingerprintSha256: string;
}

export interface SshConfigFixResult {
  status: SshAgentStatus;
  backupPath?: string | null;
  fixedCount: number;
}

export interface GitSshSigningStatus {
  gitAvailable: boolean;
  gpgFormat?: string | null;
  signingKey?: string | null;
  commitGpgsign: boolean;
  tagGpgsign: boolean;
  sshProgram?: string | null;
  helperProgramPath: string;
  helperInstalled: boolean;
  allowedSignersPath: string;
  configuredWithKeysmith: boolean;
  matchedKeyId?: string | null;
  matchedKeyTitle?: string | null;
  availableKeys: SshIdentity[];
}

export type SendType = 'text' | 'file';

export interface SendItem {
  id: string;
  accessId: string;
  sendType: SendType;
  name: string;
  notes?: string;
  text?: string;
  hidden: boolean;
  fileName?: string;
  fileSize?: number;
  fileSizeName?: string;
  shareUrl: string;
  maxAccessCount: number | null;
  accessCount: number;
  expirationDate?: string;
  deletionDate: string;
  revisionDate: string;
  disabled: boolean;
  hideEmail: boolean;
  hasPassword: boolean;
}

export interface SendCreateTextInput {
  name: string;
  text: string;
  hidden?: boolean;
  notes?: string;
  maxAccessCount?: number | null;
  expirationDate?: string;
  deletionDate: string;
  password?: string;
  disabled?: boolean;
  hideEmail?: boolean;
}

export interface SendCreateFileInput {
  name: string;
  fileName: string;
  dataBase64: string;
  notes?: string;
  maxAccessCount?: number | null;
  expirationDate?: string;
  deletionDate: string;
  password?: string;
  disabled?: boolean;
  hideEmail?: boolean;
}

export interface SendUpdateInput {
  name: string;
  text?: string;
  hidden?: boolean;
  notes?: string;
  maxAccessCount?: number | null;
  expirationDate?: string;
  deletionDate: string;
  password?: string;
  disabled?: boolean;
  hideEmail?: boolean;
}

export interface BrowserInstallInfo {
  id: string;
  label: string;
  detected: boolean;
  configured: boolean;
  manifestPath: string;
}

export interface BrowserIntegrationStatus {
  extensionId: string;
  hostPath: string;
  extensionDir?: string | null;
  extensionVersion?: string | null;
  browsers: BrowserInstallInfo[];
}

export interface PlatformCapabilities {
  os: 'macos' | 'windows' | 'linux' | string;
  hasTrayHost: boolean;
  supportsVibrancy: boolean;
  polkitPolicyInstalled: boolean;
  customWindowChrome: boolean;
}
