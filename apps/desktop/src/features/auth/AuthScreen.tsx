import { getCurrentWindow } from '@tauri-apps/api/window';
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cloud,
  Eye,
  EyeOff,
  FileKey2,
  FolderOpen,
  Globe,
  HardDrive,
  KeyRound,
  Loader2,
  Plus,
  Server,
  ShieldCheck,
  Trash2,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { KeyFileInput, type KeyFileSelection } from '../../components/KeyFileInput';
import {
  isCustomWindowChrome,
  useWindowMaximized,
  WindowControls,
  WindowResizeHandles,
} from '../../components/WindowChrome';
import { SUPPORTED_LOCALES, useI18n, type LanguageMode } from '../../i18n';
import { evaluatePasswordStrength } from '../../services/generator';
import {
  extractLocalVaultErrorCode,
  isTauriRuntime,
  KeysmithIpcError,
  tauriClient,
} from '../../services/tauriClient';
import { useSessionStore } from '../../stores/sessionStore';
import { useUiStore } from '../../stores/uiStore';
import { useVaultStore } from '../../stores/vaultStore';
import type { LocalVaultHeaderInfo, LocalVaultProfile } from '../../types/domain';
import { detectKdbxFileHeader, tryNativePickFilePath } from '../../utils/files';
import { formatRelativeTime } from '../../utils/format';
import { formatLocalVaultError } from '../../utils/localErrors';

type AuthModeTab = 'open_local' | 'create_local' | 'cloud';
type KeyFileCreateMode = 'none' | 'existing' | 'generate';

function isNonLoopbackHttpUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!/^http:\/\//i.test(trimmed)) return false;
  try {
    const u = new URL(trimmed);
    const host = u.hostname.toLowerCase();
    return host !== 'localhost' && host !== '127.0.0.1' && host !== '::1' && host !== '[::1]';
  } catch {
    return true;
  }
}

function meetsRegistrationPasswordFloor(pw: string): boolean {
  if (pw.length < 12) return false;
  let classes = 0;
  if (/[a-z]/.test(pw)) classes += 1;
  if (/[A-Z]/.test(pw)) classes += 1;
  if (/\d/.test(pw)) classes += 1;
  if (/[^A-Za-z0-9]/.test(pw)) classes += 1;
  return classes >= 2;
}

function defaultXmlKeyPath(vaultPath: string): string {
  const clean = vaultPath.trim();
  if (!clean) return '';
  if (clean.toLowerCase().endsWith('.keysmith')) {
    return `${clean.slice(0, -'.keysmith'.length)}.key.xml`;
  }
  return `${clean}.key.xml`;
}

export function AuthScreen() {
  const inTauri = isTauriRuntime();
  const customChrome = isCustomWindowChrome();
  const isMaximized = useWindowMaximized();
  const { dict, languageMode, setLanguageMode, fmt } = useI18n();

  const addingAccount = useSessionStore((s) => s.addingAccount);
  const savedAccounts = useSessionStore((s) => s.savedAccounts);
  const localProfiles = useSessionStore((s) => s.localProfiles);
  const appSettings = useSessionStore((s) => s.appSettings);
  const cancelAddingAccount = useSessionStore((s) => s.cancelAddingAccount);
  const switchAccount = useSessionStore((s) => s.switchAccount);
  const login = useSessionStore((s) => s.login);
  const register = useSessionStore((s) => s.register);
  const createLocalVault = useSessionStore((s) => s.createLocalVault);
  const openLocalVault = useSessionStore((s) => s.openLocalVault);
  const removeLocalProfile = useSessionStore((s) => s.removeLocalProfile);

  const getFilter = useUiStore((s) => s.getFilter);
  const pendingLocalAuthTarget = useUiStore((s) => s.pendingLocalAuthTarget);
  const setPendingLocalAuthTarget = useUiStore((s) => s.setPendingLocalAuthTarget);
  const setEmergencyKitPromptOpen = useUiStore((s) => s.setEmergencyKitPromptOpen);
  const setPendingImportFormat = useUiStore((s) => s.setPendingImportFormat);
  const setSettingsOpen = useUiStore((s) => s.setSettingsOpen);
  const showToast = useUiStore((s) => s.showToast);
  const refreshAll = useVaultStore((s) => s.refreshAll);

  const useDevPreviewDefaults = import.meta.env.DEV && !inTauri;

  const [modeTab, setModeTab] = useState<AuthModeTab>(() => {
    if (pendingLocalAuthTarget?.kind === 'create_local') return 'create_local';
    if (pendingLocalAuthTarget?.kind === 'open_local') return 'open_local';
    if (localProfiles.length > 0 && savedAccounts.length === 0) return 'open_local';
    return 'open_local';
  });

  // Cloud state
  const [tab, setTab] = useState<'login' | 'register'>('login');
  const [serverUrl, setServerUrl] = useState(
    inTauri ? appSettings.lastServerUrl ?? '' : useDevPreviewDefaults ? 'http://localhost:8080' : '',
  );
  const [serverOk, setServerOk] = useState<'idle' | 'checking' | 'ok' | 'error'>(
    useDevPreviewDefaults ? 'ok' : 'idle',
  );
  const [serverVersion, setServerVersion] = useState(
    useDevPreviewDefaults ? 'Vaultwarden 1.32.5 (Local)' : '',
  );
  const [registrationDisabled, setRegistrationDisabled] = useState(false);
  const [email, setEmail] = useState(useDevPreviewDefaults ? 'cherry@example.com' : '');
  const [name, setName] = useState(useDevPreviewDefaults ? 'Cherry Wang' : '');
  const [masterPassword, setMasterPassword] = useState(useDevPreviewDefaults ? 'keysmith' : '');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [twoFactorVisible, setTwoFactorVisible] = useState(false);
  const [twoFactorCode, setTwoFactorCode] = useState('');
  const [showPw, setShowPw] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [allowInsecureHttp, setAllowInsecureHttp] = useState(false);
  const [weakKdfMessage, setWeakKdfMessage] = useState<string | null>(null);

  // Open Local Vault state
  const [openPath, setOpenPath] = useState(
    pendingLocalAuthTarget?.kind === 'open_local' && pendingLocalAuthTarget.path
      ? pendingLocalAuthTarget.path
      : localProfiles[0]?.targetPath ?? '',
  );
  const [openPassword, setOpenPassword] = useState('');
  const [openShowPw, setOpenShowPw] = useState(false);
  const [openKeyFile, setOpenKeyFile] = useState<KeyFileSelection>({ path: '' });
  const [openUseOptionalKeyFile, setOpenUseOptionalKeyFile] = useState(false);
  const [inspectedHeader, setInspectedHeader] = useState<LocalVaultHeaderInfo | null>(null);
  const [inspectingHeader, setInspectingHeader] = useState(false);
  const [kdbxDetected, setKdbxDetected] = useState(false);
  const [pendingKdbxImportAfterCreate, setPendingKdbxImportAfterCreate] = useState(
    pendingLocalAuthTarget?.kind === 'kdbx_import',
  );
  const openProbeInputRef = useRef<HTMLInputElement>(null);
  const openPasswordInputRef = useRef<HTMLInputElement>(null);

  // Create Local Vault state
  const [createName, setCreateName] = useState('');
  const [createPath, setCreatePath] = useState('');
  const [createPassword, setCreatePassword] = useState('');
  const [createConfirmPassword, setCreateConfirmPassword] = useState('');
  const [createShowPw, setCreateShowPw] = useState(false);
  const [keyFileCreateMode, setKeyFileCreateMode] = useState<KeyFileCreateMode>('none');
  const [createExistingKeyFile, setCreateExistingKeyFile] = useState<KeyFileSelection>({ path: '' });
  const [generateKeyFilePath, setGenerateKeyFilePath] = useState('');
  const [advancedKdfOpen, setAdvancedKdfOpen] = useState(false);
  const [kdfIterations, setKdfIterations] = useState(3);
  const [kdfMemoryMib, setKdfMemoryMib] = useState(64);
  const [kdfParallelism, setKdfParallelism] = useState(4);

  // Recent profile delete confirm
  const [confirmRemoveProfileId, setConfirmRemoveProfileId] = useState<string | null>(null);

  const nonLoopbackHttp = isNonLoopbackHttpUrl(serverUrl);
  const canCancelBack = addingAccount || savedAccounts.length > 0 || localProfiles.length > 0;

  const inspectOpenTarget = useCallback(
    async (target: string) => {
      const clean = target.trim();
      if (!clean) {
        setInspectedHeader(null);
        setKdbxDetected(false);
        return;
      }
      setInspectingHeader(true);
      setKdbxDetected(false);
      setError(null);
      try {
        const info = await tauriClient.localVaultInspectHeader(clean);
        setInspectedHeader(info);
        if (info.requiresKeyFile) {
          setOpenUseOptionalKeyFile(true);
        }
      } catch (err) {
        setInspectedHeader(null);
        const code = extractLocalVaultErrorCode(err);
        if (code === 'KdbxDetected') {
          setKdbxDetected(true);
        } else {
          setError(formatLocalVaultError(err, dict));
        }
      } finally {
        setInspectingHeader(false);
      }
    },
    [dict],
  );

  useEffect(() => {
    if (pendingLocalAuthTarget) {
      if (pendingLocalAuthTarget.kind === 'create_local') {
        setModeTab('create_local');
      } else if (pendingLocalAuthTarget.kind === 'open_local') {
        setModeTab('open_local');
        if (pendingLocalAuthTarget.path) {
          setOpenPath(pendingLocalAuthTarget.path);
          void inspectOpenTarget(pendingLocalAuthTarget.path);
        }
      } else if (pendingLocalAuthTarget.kind === 'kdbx_import') {
        setPendingKdbxImportAfterCreate(true);
        setModeTab('create_local');
      }
      setPendingLocalAuthTarget(null);
    }
  }, [pendingLocalAuthTarget, setPendingLocalAuthTarget, inspectOpenTarget]);

  useEffect(() => {
    if (inTauri && !serverUrl && appSettings.lastServerUrl) {
      setServerUrl(appSettings.lastServerUrl);
    }
  }, [inTauri, appSettings.lastServerUrl, serverUrl]);

  useEffect(() => {
    if (!addingAccount) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        cancelAddingAccount();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [addingAccount, cancelAddingAccount]);

  const checkServer = useCallback(
    async (targetUrl = serverUrl, allowHttp = allowInsecureHttp) => {
      const cleanUrl = targetUrl.trim();
      if (!cleanUrl) return;
      if (isNonLoopbackHttpUrl(cleanUrl) && !allowHttp) {
        setServerOk('idle');
        setServerVersion('');
        return;
      }
      setServerOk('checking');
      try {
        const res = await tauriClient.authCheckServer(cleanUrl, allowHttp);
        setServerOk(res.ok ? 'ok' : 'error');
        setServerVersion(res.version);
        const disabled = Boolean(res.disableUserRegistration);
        setRegistrationDisabled(disabled);
        if (disabled) {
          setTab('login');
        }
      } catch {
        setServerOk('error');
        setServerVersion('');
      }
    },
    [serverUrl, allowInsecureHttp],
  );

  const evaluateWeakKdf = (cfg: {
    kdf: number;
    kdfIterations: number;
    kdfMemory?: number | null;
  }): string | null => {
    if (cfg.kdf === 0 && cfg.kdfIterations < 600_000) {
      return fmt(dict.auth.weakKdfWarning, { iterations: cfg.kdfIterations });
    }
    if (cfg.kdf === 1) {
      const iters = cfg.kdfIterations ?? 0;
      const mem = cfg.kdfMemory ?? 0;
      if (iters < 3 || mem < 64) {
        return fmt(dict.auth.weakArgon2Warning, { iterations: iters, memory: mem });
      }
    }
    return null;
  };

  const probePrelogin = async () => {
    const cleanServer = serverUrl.trim();
    const cleanEmail = email.trim();
    if (!cleanServer || !cleanEmail || !cleanEmail.includes('@')) return;
    if (isNonLoopbackHttpUrl(cleanServer) && !allowInsecureHttp) return;
    try {
      const cfg = await tauriClient.authPrelogin(cleanServer, cleanEmail, allowInsecureHttp);
      setWeakKdfMessage(evaluateWeakKdf(cfg));
    } catch {
      // Silent on blur; handleSubmit surfaces errors
    }
  };

  const handleCloudSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    if (nonLoopbackHttp && !allowInsecureHttp) {
      setError(dict.auth.insecureHttpRequired);
      return;
    }
    if (tab === 'register') {
      if (!meetsRegistrationPasswordFloor(masterPassword)) {
        setError(dict.auth.masterPasswordTooWeak);
        return;
      }
      if (masterPassword !== confirmPassword) {
        setError(dict.auth.passwordMismatch);
        return;
      }
    }
    setLoading(true);
    try {
      const cfg = await tauriClient.authPrelogin(serverUrl, email, allowInsecureHttp);
      setWeakKdfMessage(evaluateWeakKdf(cfg));
      if (tab === 'login') {
        await login({
          serverUrl,
          email,
          masterPassword,
          twoFactorCode: twoFactorCode.trim() || undefined,
          allowInsecureHttp,
        });
      } else {
        await register({
          serverUrl,
          email,
          name,
          masterPassword,
          allowInsecureHttp,
        });
      }
      await refreshAll(getFilter());
    } catch (err) {
      if (err instanceof KeysmithIpcError && err.twoFactorRequired) {
        setTwoFactorVisible(true);
      }
      setError(err instanceof Error ? err.message : 'Authentication failed');
    } finally {
      setLoading(false);
    }
  };

  const handleOpenLocalSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setKdbxDetected(false);
    const cleanPath = openPath.trim();
    if (!cleanPath) {
      setError(dict.localVault.errTargetPathRequired);
      return;
    }
    if (inspectedHeader?.requiresKeyFile && !openKeyFile.path.trim() && !openKeyFile.bytesBase64) {
      setError(dict.localVault.errKeyFileRequired);
      return;
    }
    setLoading(true);
    try {
      await openLocalVault({
        targetPath: cleanPath,
        masterPassword: openPassword,
        keyFilePath:
          (inspectedHeader?.requiresKeyFile || openUseOptionalKeyFile)
            ? openKeyFile.path.trim() || undefined
            : undefined,
        keyFileBytesBase64:
          (inspectedHeader?.requiresKeyFile || openUseOptionalKeyFile)
            ? openKeyFile.bytesBase64 || undefined
            : undefined,
      });
      await refreshAll(getFilter());
    } catch (err) {
      const code = extractLocalVaultErrorCode(err);
      if (code === 'KdbxDetected') {
        setKdbxDetected(true);
      } else {
        if (code === 'KeyFileRequired') {
          setOpenUseOptionalKeyFile(true);
        }
        setError(formatLocalVaultError(err, dict));
      }
    } finally {
      setLoading(false);
    }
  };

  const handleCreateLocalSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    const cleanPath = createPath.trim();
    const cleanName = createName.trim() || 'Local Vault';
    if (!cleanPath) {
      setError(dict.localVault.errTargetPathRequired);
      return;
    }
    if (createPassword !== createConfirmPassword) {
      setError(dict.auth.passwordMismatch);
      return;
    }
    setLoading(true);
    try {
      await createLocalVault({
        targetPath: cleanPath,
        name: cleanName,
        masterPassword: createPassword,
        keyFilePath:
          keyFileCreateMode === 'existing' ? createExistingKeyFile.path.trim() || undefined : undefined,
        generateKeyFilePath:
          keyFileCreateMode === 'generate'
            ? generateKeyFilePath.trim() || defaultXmlKeyPath(cleanPath)
            : undefined,
        kdfIterations,
        kdfMemoryMib,
        kdfParallelism,
      });
      await refreshAll(getFilter());
      if (pendingKdbxImportAfterCreate) {
        setPendingImportFormat('kdbx');
        setSettingsOpen(true);
        showToast({
          label: dict.localVault.kdbxDetectedTitle,
          text: dict.localVault.kdbxPendingImportToast,
          kind: 'info',
        });
      } else {
        setEmergencyKitPromptOpen(true);
      }
    } catch (err) {
      setError(formatLocalVaultError(err, dict));
    } finally {
      setLoading(false);
    }
  };

  const handlePickOpenVault = async () => {
    setError(null);
    try {
      const picked = await tryNativePickFilePath({
        mode: 'open',
        title: dict.localVault.chooseVaultFile,
        extensions: ['keysmith', 'kdbx'],
      });
      if (picked) {
        setOpenPath(picked);
        await inspectOpenTarget(picked);
        return;
      }
      openProbeInputRef.current?.click();
    } catch (err) {
      setError(formatLocalVaultError(err, dict));
    }
  };

  const handleProbeFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    const isKdbx = await detectKdbxFileHeader(file);
    if (isKdbx) {
      setKdbxDetected(true);
      setInspectedHeader(null);
      setError(null);
      return;
    }
    if (!openPath.trim()) {
      setOpenPath(file.name);
      setError(dict.localVault.errLocalFileDialogHint);
    }
  };

  const handlePickSaveVault = async () => {
    setError(null);
    try {
      const defaultFile = `${(createName.trim() || 'keysmith-vault').replace(/[^\w.-]+/g, '-')}.keysmith`;
      const picked = await tryNativePickFilePath({
        mode: 'save',
        title: dict.localVault.chooseSaveLocation,
        extensions: ['keysmith'],
        defaultName: defaultFile,
      });
      if (picked) {
        setCreatePath(picked);
        if (keyFileCreateMode === 'generate' && !generateKeyFilePath.trim()) {
          setGenerateKeyFilePath(defaultXmlKeyPath(picked));
        }
      } else {
        setError(dict.localVault.errLocalFileDialogHint);
      }
    } catch (err) {
      setError(formatLocalVaultError(err, dict));
    }
  };

  const handlePickGenerateKeyFile = async () => {
    setError(null);
    try {
      const picked = await tryNativePickFilePath({
        mode: 'save',
        title: dict.localVault.chooseGenerateKeyFile,
        extensions: ['xml'],
        defaultName: defaultXmlKeyPath(createPath) || 'keysmith.key.xml',
      });
      if (picked) {
        setGenerateKeyFilePath(picked);
      } else {
        setError(dict.localVault.errLocalFileDialogHint);
      }
    } catch (err) {
      setError(formatLocalVaultError(err, dict));
    }
  };

  const handleSelectRecentProfile = async (prof: LocalVaultProfile) => {
    setModeTab('open_local');
    setOpenPath(prof.targetPath);
    setOpenPassword('');
    setError(null);
    setKdbxDetected(false);
    await inspectOpenTarget(prof.targetPath);
    window.setTimeout(() => openPasswordInputRef.current?.focus(), 40);
  };

  const guideToKdbxImport = () => {
    setKdbxDetected(false);
    setError(null);
    if (addingAccount && canCancelBack) {
      setPendingImportFormat('kdbx');
      cancelAddingAccount();
      setSettingsOpen(true);
      return;
    }
    setPendingKdbxImportAfterCreate(true);
    setModeTab('create_local');
  };

  const cloudStrength = evaluatePasswordStrength(masterPassword);
  const localCreateStrength = evaluatePasswordStrength(createPassword);

  return (
    <div
      className={`h-dvh w-full flex flex-col bg-[var(--bg-sidebar)] ${
        customChrome && !isMaximized ? 'border border-[var(--border-strong)]' : ''
      }`}
    >
      {customChrome ? (
        <div className="relative h-10 w-full flex items-center justify-end pr-2 pt-1.5 shrink-0">
          <div
            data-tauri-drag-region
            onDoubleClick={() => void getCurrentWindow().toggleMaximize()}
            className="absolute inset-0"
          />
          <WindowControls maximized={isMaximized} className="relative z-10" />
        </div>
      ) : (
        inTauri && <div data-tauri-drag-region className="fixed top-0 left-0 right-0 h-9" />
      )}
      <div className="flex-1 min-h-0 overflow-y-auto ks-scroll flex items-center justify-center p-6">
        <div className="w-full max-w-[490px] rounded-xl bg-[var(--bg-elevated)] backdrop-blur-2xl border border-[var(--border-strong)] shadow-xl overflow-hidden my-auto">
          <div className="px-6 pt-5 pb-4 border-b border-[var(--border-subtle)] bg-[var(--bg-card)]/50">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-3 min-w-0">
                {addingAccount ? (
                  <button
                    type="button"
                    onClick={cancelAddingAccount}
                    aria-label={dict.auth.cancelAddAccount}
                    className="p-1.5 -ml-1 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
                  >
                    <ArrowLeft size={16} />
                  </button>
                ) : (
                  <img
                    src="/logo.png"
                    alt="Keysmith"
                    className="w-9 h-9 rounded-lg object-cover shrink-0"
                  />
                )}
                <div className="min-w-0">
                  <h1
                    id="auth-signin-heading"
                    className="text-[17px] font-semibold text-[var(--text-primary)] tracking-tight truncate"
                  >
                    {addingAccount ? dict.auth.addAccountTitle : dict.auth.title}
                  </h1>
                </div>
              </div>

              <label className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-[var(--bg-card)]/70 hover:bg-[var(--bg-hover)] border border-[var(--border-subtle)] text-xs font-medium text-[var(--text-secondary)] cursor-pointer shrink-0">
                <Globe size={12} className="shrink-0" />
                <select
                  aria-label={dict.settings.languageLabel}
                  value={languageMode}
                  onChange={(e) => setLanguageMode(e.target.value as LanguageMode)}
                  className="ks-select-inline text-[var(--text-secondary)]"
                >
                  <option value="system">{dict.settings.languageSystem}</option>
                  {SUPPORTED_LOCALES.map((loc) => (
                    <option key={loc.id} value={loc.id}>
                      {loc.label}
                    </option>
                  ))}
                </select>
              </label>
            </div>

            {/* Recent Local Vaults & Saved Cloud Accounts */}
            {!addingAccount && (localProfiles.length > 0 || savedAccounts.length > 0) && (
              <div className="mt-3.5 flex flex-col gap-2">
                {localProfiles.length > 0 && (
                  <div className="flex flex-col gap-1">
                    <span className="text-[11px] font-medium text-[var(--text-muted)]">
                      {dict.localVault.recentLocalVaults}
                    </span>
                    <div className="flex flex-col gap-1 max-h-32 overflow-y-auto ks-scroll">
                      {localProfiles.map((prof) => (
                        <div
                          key={prof.vaultId}
                          className="flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-[var(--bg-sidebar)] border border-[var(--border-subtle)]"
                        >
                          <button
                            type="button"
                            onClick={() => void handleSelectRecentProfile(prof)}
                            className="flex-1 min-w-0 flex items-center gap-2 text-left cursor-pointer hover:opacity-85"
                          >
                            <HardDrive size={13} className="text-[var(--accent-primary)] shrink-0" />
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1.5">
                                <span className="text-xs font-medium text-[var(--text-primary)] truncate">
                                  {prof.displayName}
                                </span>
                                <span className="px-1.5 py-0.2 rounded bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[9.5px] font-medium shrink-0">
                                  {dict.localVault.localBadge}
                                </span>
                              </div>
                              <div
                                title={prof.targetPath}
                                className="text-[10.5px] font-mono-tabular text-[var(--text-muted)] truncate"
                              >
                                {prof.targetPath}
                              </div>
                            </div>
                            <span className="text-[10px] text-[var(--text-muted)] shrink-0">
                              {formatRelativeTime(prof.lastOpenedAt)}
                            </span>
                          </button>
                          {confirmRemoveProfileId === prof.vaultId ? (
                            <div className="flex items-center gap-1 shrink-0">
                              <button
                                type="button"
                                onClick={() => setConfirmRemoveProfileId(null)}
                                className="px-1.5 py-0.5 rounded text-[10.5px] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] cursor-pointer"
                              >
                                {dict.common.cancel}
                              </button>
                              <button
                                type="button"
                                onClick={() => {
                                  setConfirmRemoveProfileId(null);
                                  void removeLocalProfile(prof.vaultId);
                                }}
                                className="px-1.5 py-0.5 rounded bg-[var(--status-danger)] text-white text-[10.5px] font-medium cursor-pointer"
                              >
                                {dict.common.remove}
                              </button>
                            </div>
                          ) : (
                            <button
                              type="button"
                              onClick={() => setConfirmRemoveProfileId(prof.vaultId)}
                              title={dict.localVault.removeFromListTitle}
                              aria-label={dict.localVault.removeFromListTitle}
                              className="p-1 rounded hover:bg-[var(--status-danger)]/10 text-[var(--text-muted)] hover:text-[var(--status-danger)] cursor-pointer shrink-0"
                            >
                              <Trash2 size={12} />
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  </div>
                )}

                {savedAccounts.length > 0 && (
                  <div className="flex items-center gap-1.5 flex-wrap">
                    <span className="text-xs text-[var(--text-muted)]">
                      {dict.auth.savedAccountsQuickSwitch}:
                    </span>
                    {savedAccounts.map((acc) => (
                      <button
                        key={acc.id}
                        type="button"
                        onClick={() => void switchAccount(acc.id)}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-[var(--bg-sidebar)] hover:bg-[var(--bg-selected)] border border-[var(--border-subtle)] text-xs font-medium text-[var(--accent-primary)] cursor-pointer truncate max-w-[210px]"
                      >
                        <Cloud size={11} className="shrink-0" />
                        <span className="truncate">{acc.email}</span>
                      </button>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* Primary Mode Selector: Open .keysmith | Create Local Vault | Connect to Vaultwarden */}
            <div className="mt-4 grid grid-cols-3 gap-0.5 p-0.5 rounded-lg bg-[var(--bg-sidebar)] border border-[var(--border-subtle)]">
              <button
                type="button"
                onClick={() => {
                  setModeTab('open_local');
                  setError(null);
                  setKdbxDetected(false);
                }}
                className={`py-2 px-1.5 rounded-md text-[12px] font-medium flex items-center justify-center gap-1.5 transition-colors cursor-pointer ${
                  modeTab === 'open_local'
                    ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-2xs'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                }`}
              >
                <FolderOpen size={13} className="shrink-0" />
                <span className="truncate">{dict.localVault.modeOpenFile}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setModeTab('create_local');
                  setError(null);
                  setKdbxDetected(false);
                }}
                className={`py-2 px-1.5 rounded-md text-[12px] font-medium flex items-center justify-center gap-1.5 transition-colors cursor-pointer ${
                  modeTab === 'create_local'
                    ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-2xs'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Plus size={13} className="shrink-0" />
                <span className="truncate">{dict.localVault.modeCreateLocal}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setModeTab('cloud');
                  setError(null);
                  setKdbxDetected(false);
                }}
                className={`py-2 px-1.5 rounded-md text-[12px] font-medium flex items-center justify-center gap-1.5 transition-colors cursor-pointer ${
                  modeTab === 'cloud'
                    ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-2xs'
                    : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                }`}
              >
                <Cloud size={13} className="shrink-0" />
                <span className="truncate">{dict.localVault.modeCloud}</span>
              </button>
            </div>

            {modeTab === 'cloud' &&
              (registrationDisabled ? (
                <div className="mt-2.5 px-3 py-2 rounded-lg bg-[var(--bg-sidebar)] border border-[var(--border-subtle)] flex items-center justify-between text-[13px]">
                  <span className="font-medium text-[var(--text-primary)]">{dict.auth.loginTab}</span>
                  <span className="text-xs text-[var(--text-muted)]">{dict.auth.regDisabledNotice}</span>
                </div>
              ) : (
                <div className="mt-2.5 grid grid-cols-2 p-0.5 rounded-lg bg-[var(--bg-sidebar)] border border-[var(--border-subtle)]">
                  <button
                    type="button"
                    onClick={() => {
                      setTab('login');
                      setError(null);
                    }}
                    className={`py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                      tab === 'login'
                        ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-2xs'
                        : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {dict.auth.loginTab}
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setTab('register');
                      setError(null);
                    }}
                    className={`py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer ${
                      tab === 'register'
                        ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-2xs'
                        : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {dict.auth.registerTab}
                  </button>
                </div>
              ))}
          </div>

          {/* Open .keysmith File Form */}
          {modeTab === 'open_local' && (
            <form onSubmit={(e) => void handleOpenLocalSubmit(e)} className="p-6 flex flex-col gap-3.5">
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label
                    htmlFor="local-open-path"
                    className="text-[13px] font-medium text-[var(--text-secondary)]"
                  >
                    {dict.localVault.targetPathLabel}
                  </label>
                  <button
                    type="button"
                    disabled={!openPath.trim() || inspectingHeader}
                    onClick={() => void inspectOpenTarget(openPath)}
                    className="text-xs text-[var(--accent-primary)] hover:underline disabled:opacity-45 cursor-pointer"
                  >
                    {dict.localVault.inspectHeaderBtn}
                  </button>
                </div>
                <div className="flex items-center gap-1.5">
                  <div className="relative flex-1 flex items-center min-w-0">
                    <HardDrive size={14} className="absolute left-3 text-[var(--text-muted)]" />
                    <input
                      id="local-open-path"
                      type="text"
                      required
                      value={openPath}
                      onChange={(e) => {
                        setOpenPath(e.target.value);
                        setInspectedHeader(null);
                        setKdbxDetected(false);
                      }}
                      onBlur={() => {
                        if (openPath.trim()) void inspectOpenTarget(openPath);
                      }}
                      placeholder={dict.localVault.targetPathPlaceholder}
                      className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={() => void handlePickOpenVault()}
                    className="inline-flex items-center gap-1 px-3 py-2.5 rounded-lg bg-[var(--bg-card)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                  >
                    <FolderOpen size={14} />
                    {dict.localVault.browseBtn}
                  </button>
                  <input
                    ref={openProbeInputRef}
                    type="file"
                    accept=".keysmith,.kdbx"
                    onChange={(e) => void handleProbeFileChange(e)}
                    className="hidden"
                  />
                </div>
              </div>

              {kdbxDetected && (
                <div className="p-3.5 rounded-xl bg-amber-500/10 border border-amber-500/35 flex flex-col gap-2.5 text-xs">
                  <div className="flex items-start gap-2 text-amber-800 dark:text-amber-300">
                    <AlertTriangle size={15} className="shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold">{dict.localVault.kdbxDetectedTitle}</div>
                      <div className="mt-0.5 leading-relaxed">{dict.localVault.kdbxDetectedDesc}</div>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={guideToKdbxImport}
                    className="self-start inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-medium cursor-pointer"
                  >
                    {addingAccount && canCancelBack
                      ? dict.localVault.kdbxGuideGoToImportBtn
                      : dict.localVault.kdbxGuideCreateBtn}
                  </button>
                </div>
              )}

              {inspectedHeader && (
                <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs flex flex-col gap-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
                      <ShieldCheck size={13} className="text-[var(--status-success)]" />
                      {dict.localVault.headerInspectedTitle}
                    </span>
                    <span className="font-mono-tabular text-[11px] text-[var(--text-muted)]">
                      {fmt(dict.localVault.headerVersion, {
                        major: inspectedHeader.formatMajor,
                        minor: inspectedHeader.formatMinor,
                        compression: inspectedHeader.compression,
                      })}
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-2 text-[11px] text-[var(--text-secondary)]">
                    <span className="font-mono-tabular">
                      {fmt(dict.localVault.headerVaultId, {
                        id: `${inspectedHeader.vaultId.slice(0, 8)}…`,
                      })}
                    </span>
                    <span>·</span>
                    <span
                      className={
                        inspectedHeader.requiresKeyFile
                          ? 'text-[var(--accent-primary)] font-medium'
                          : ''
                      }
                    >
                      {inspectedHeader.requiresKeyFile
                        ? dict.localVault.headerKeyFileRequired
                        : dict.localVault.headerKeyFileOptional}
                    </span>
                  </div>
                  <div className="text-[11px] text-[var(--text-muted)]">
                    {fmt(dict.localVault.headerKdfInfo, {
                      iterations: inspectedHeader.kdfParams.iterations,
                      memory: inspectedHeader.kdfParams.memoryMib,
                      parallelism: inspectedHeader.kdfParams.parallelism,
                    })}
                  </div>
                  {!inspectedHeader.kdfParams.withinLimits && (
                    <div className="mt-1 px-2.5 py-1.5 rounded-lg bg-amber-500/12 border border-amber-500/35 text-amber-700 dark:text-amber-300 text-[11px]">
                      {fmt(dict.localVault.kdfLimitsExceededWarning, {
                        memory: inspectedHeader.kdfParams.memoryMib,
                        iterations: inspectedHeader.kdfParams.iterations,
                      })}
                    </div>
                  )}
                </div>
              )}

              <div>
                <label
                  htmlFor="local-open-pw"
                  className="block text-[13px] font-medium text-[var(--text-secondary)] mb-1"
                >
                  {dict.auth.masterPassword}
                </label>
                <div className="relative flex items-center">
                  <input
                    ref={openPasswordInputRef}
                    id="local-open-pw"
                    type={openShowPw ? 'text' : 'password'}
                    required
                    value={openPassword}
                    onChange={(e) => setOpenPassword(e.target.value)}
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="off"
                    spellCheck={false}
                    placeholder="••••••••"
                    className="w-full pl-3 pr-10 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setOpenShowPw((v) => !v)}
                    aria-label={openShowPw ? dict.common.hide : dict.common.show}
                    className="absolute right-2.5 p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    {openShowPw ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
              </div>

              {inspectedHeader?.requiresKeyFile ? (
                <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-[var(--accent-primary)]/30 flex flex-col gap-2">
                  <div className="text-xs font-medium text-[var(--accent-primary)] flex items-center gap-1.5">
                    <FileKey2 size={13} />
                    {dict.localVault.keyFileRequiredPrompt}
                  </div>
                  <KeyFileInput
                    compact
                    value={openKeyFile}
                    onChange={setOpenKeyFile}
                    onHint={(m) => setError(m)}
                  />
                </div>
              ) : (
                <div className="flex flex-col gap-2">
                  <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={openUseOptionalKeyFile}
                      onChange={(e) => setOpenUseOptionalKeyFile(e.target.checked)}
                      className="ks-checkbox"
                    />
                    <span>{dict.localVault.useOptionalKeyFile}</span>
                  </label>
                  {openUseOptionalKeyFile && (
                    <KeyFileInput
                      compact
                      value={openKeyFile}
                      onChange={setOpenKeyFile}
                      onHint={(m) => setError(m)}
                    />
                  )}
                </div>
              )}

              {error && (
                <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/25 text-[13px] text-[var(--status-danger)]">
                  {error}
                </div>
              )}

              <div className="mt-1 flex items-center gap-2">
                {canCancelBack && addingAccount && (
                  <button
                    type="button"
                    onClick={cancelAddingAccount}
                    className="px-4 py-2.5 rounded-lg border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-[13px] font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                  >
                    {dict.common.cancel}
                  </button>
                )}
                <button
                  type="submit"
                  disabled={loading}
                  className="flex-1 py-2.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-60 text-[13.5px] font-semibold text-white flex items-center justify-center gap-2 transition-colors cursor-pointer"
                >
                  {loading && <Loader2 size={15} className="animate-spin" />}
                  {dict.localVault.openVaultBtn}
                </button>
              </div>
            </form>
          )}

          {/* Create Local Vault Form */}
          {modeTab === 'create_local' && (
            <form onSubmit={(e) => void handleCreateLocalSubmit(e)} className="p-6 flex flex-col gap-3.5">
              <div>
                <label
                  htmlFor="local-create-name"
                  className="block text-[13px] font-medium text-[var(--text-secondary)] mb-1"
                >
                  {dict.localVault.vaultNameLabel}
                </label>
                <input
                  id="local-create-name"
                  type="text"
                  required
                  value={createName}
                  onChange={(e) => setCreateName(e.target.value)}
                  placeholder={dict.localVault.vaultNamePlaceholder}
                  className="w-full px-3 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                />
              </div>

              <div>
                <label
                  htmlFor="local-create-path"
                  className="block text-[13px] font-medium text-[var(--text-secondary)] mb-1"
                >
                  {dict.localVault.targetPathLabel}
                </label>
                <div className="flex items-center gap-1.5">
                  <div className="relative flex-1 flex items-center min-w-0">
                    <HardDrive size={14} className="absolute left-3 text-[var(--text-muted)]" />
                    <input
                      id="local-create-path"
                      type="text"
                      required
                      value={createPath}
                      onChange={(e) => setCreatePath(e.target.value)}
                      placeholder={dict.localVault.targetPathPlaceholder}
                      className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                    />
                  </div>
                  <button
                    type="button"
                    onClick={() => void handlePickSaveVault()}
                    className="inline-flex items-center gap-1 px-3 py-2.5 rounded-lg bg-[var(--bg-card)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                  >
                    <FolderOpen size={14} />
                    {dict.localVault.browseBtn}
                  </button>
                </div>
              </div>

              <div>
                <label
                  htmlFor="local-create-pw"
                  className="block text-[13px] font-medium text-[var(--text-secondary)] mb-1"
                >
                  {dict.auth.masterPassword}
                </label>
                <div className="relative flex items-center">
                  <input
                    id="local-create-pw"
                    type={createShowPw ? 'text' : 'password'}
                    required
                    value={createPassword}
                    onChange={(e) => setCreatePassword(e.target.value)}
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="off"
                    spellCheck={false}
                    placeholder="••••••••"
                    className="w-full pl-3 pr-10 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setCreateShowPw((v) => !v)}
                    aria-label={createShowPw ? dict.common.hide : dict.common.show}
                    className="absolute right-2.5 p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    {createShowPw ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
                <div className="mt-2 flex items-center gap-2">
                  <div className="flex-1 h-1.5 rounded-full bg-[var(--border-subtle)] overflow-hidden">
                    <div
                      className="h-full rounded-full transition-all"
                      style={{
                        width: `${Math.max(15, (localCreateStrength.score + 1) * 20)}%`,
                        backgroundColor:
                          localCreateStrength.score >= 3
                            ? 'var(--status-success)'
                            : localCreateStrength.score === 2
                              ? 'var(--status-warning)'
                              : 'var(--status-danger)',
                      }}
                    />
                  </div>
                  <span className="text-xs text-[var(--text-secondary)]">
                    {dict.auth.passwordStrength}:{' '}
                    {(
                      [
                        dict.generator.strength0,
                        dict.generator.strength1,
                        dict.generator.strength2,
                        dict.generator.strength3,
                        dict.generator.strength4,
                      ] as const
                    )[localCreateStrength.score] ?? localCreateStrength.label}
                  </span>
                </div>
              </div>

              <div>
                <label
                  htmlFor="local-create-pw2"
                  className="block text-[13px] font-medium text-[var(--text-secondary)] mb-1"
                >
                  {dict.auth.confirmMasterPassword}
                </label>
                <input
                  id="local-create-pw2"
                  type={createShowPw ? 'text' : 'password'}
                  required
                  value={createConfirmPassword}
                  onChange={(e) => setCreateConfirmPassword(e.target.value)}
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  placeholder="••••••••"
                  className="w-full px-3 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                />
              </div>

              {/* Optional Key File */}
              <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2.5 text-xs">
                <span className="font-medium text-[var(--text-primary)]">
                  {dict.localVault.keyFileSectionLabel}
                </span>
                <select
                  aria-label={dict.localVault.keyFileSectionLabel}
                  value={keyFileCreateMode}
                  onChange={(e) => {
                    const next = e.target.value as KeyFileCreateMode;
                    setKeyFileCreateMode(next);
                    if (next === 'generate' && !generateKeyFilePath.trim() && createPath.trim()) {
                      setGenerateKeyFilePath(defaultXmlKeyPath(createPath));
                    }
                  }}
                  className="ks-select w-full"
                >
                  <option value="none">{dict.localVault.keyFileModeNone}</option>
                  <option value="existing">{dict.localVault.keyFileModeExisting}</option>
                  <option value="generate">{dict.localVault.keyFileModeGenerate}</option>
                </select>

                {keyFileCreateMode === 'existing' && (
                  <KeyFileInput
                    compact
                    allowBytesFallback={false}
                    value={createExistingKeyFile}
                    onChange={setCreateExistingKeyFile}
                    onHint={(m) => setError(m)}
                  />
                )}

                {keyFileCreateMode === 'generate' && (
                  <div className="flex flex-col gap-2">
                    <div className="flex items-center gap-1.5">
                      <input
                        type="text"
                        required
                        value={generateKeyFilePath}
                        onChange={(e) => setGenerateKeyFilePath(e.target.value)}
                        placeholder={dict.localVault.generateKeyFilePathPlaceholder}
                        className="flex-1 px-2.5 py-1.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] font-mono-tabular text-xs text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                      />
                      <button
                        type="button"
                        onClick={() => void handlePickGenerateKeyFile()}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                      >
                        <FolderOpen size={13} />
                        {dict.localVault.browseBtn}
                      </button>
                    </div>
                    <div className="p-2 rounded-lg bg-amber-500/10 border border-amber-500/30 text-[11px] text-amber-700 dark:text-amber-300 leading-relaxed">
                      {dict.localVault.generateKeyFileBackupNotice}
                    </div>
                  </div>
                )}
              </div>

              {/* Advanced KDF Options */}
              <div className="rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden text-xs">
                <button
                  type="button"
                  onClick={() => setAdvancedKdfOpen((v) => !v)}
                  className="w-full px-3 py-2 flex items-center justify-between text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  <span className="font-medium">{dict.localVault.advancedKdfTitle}</span>
                  {advancedKdfOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                </button>
                {advancedKdfOpen && (
                  <div className="p-3 border-t border-[var(--border-subtle)] grid grid-cols-3 gap-2">
                    <label className="flex flex-col gap-1">
                      <span className="text-[11px] text-[var(--text-muted)]">
                        {dict.localVault.kdfIterationsLabel}
                      </span>
                      <input
                        type="number"
                        min={1}
                        max={32}
                        value={kdfIterations}
                        onChange={(e) => setKdfIterations(Math.min(32, Math.max(1, Number(e.target.value) || 3)))}
                        className="ks-input font-mono-tabular border-[var(--border-strong)]"
                      />
                    </label>
                    <label className="flex flex-col gap-1">
                      <span className="text-[11px] text-[var(--text-muted)]">
                        {dict.localVault.kdfMemoryLabel}
                      </span>
                      <input
                        type="number"
                        min={16}
                        max={1024}
                        value={kdfMemoryMib}
                        onChange={(e) =>
                          setKdfMemoryMib(Math.min(1024, Math.max(16, Number(e.target.value) || 64)))
                        }
                        className="ks-input font-mono-tabular border-[var(--border-strong)]"
                      />
                    </label>
                    <label className="flex flex-col gap-1">
                      <span className="text-[11px] text-[var(--text-muted)]">
                        {dict.localVault.kdfParallelismLabel}
                      </span>
                      <input
                        type="number"
                        min={1}
                        max={16}
                        value={kdfParallelism}
                        onChange={(e) =>
                          setKdfParallelism(Math.min(16, Math.max(1, Number(e.target.value) || 4)))
                        }
                        className="ks-input font-mono-tabular border-[var(--border-strong)]"
                      />
                    </label>
                  </div>
                )}
              </div>

              {error && (
                <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/25 text-[13px] text-[var(--status-danger)]">
                  {error}
                </div>
              )}

              <div className="mt-1 flex items-center gap-2">
                {canCancelBack && addingAccount && (
                  <button
                    type="button"
                    onClick={cancelAddingAccount}
                    className="px-4 py-2.5 rounded-lg border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-[13px] font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                  >
                    {dict.common.cancel}
                  </button>
                )}
                <button
                  type="submit"
                  disabled={loading}
                  className="flex-1 py-2.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-60 text-[13.5px] font-semibold text-white flex items-center justify-center gap-2 transition-colors cursor-pointer"
                >
                  {loading && <Loader2 size={15} className="animate-spin" />}
                  {dict.localVault.createVaultBtn}
                </button>
              </div>
            </form>
          )}

          {/* Cloud Vaultwarden Form */}
          {modeTab === 'cloud' && (
            <form onSubmit={(e) => void handleCloudSubmit(e)} className="p-6 flex flex-col gap-3.5">
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label htmlFor="auth-server" className="text-[13px] font-medium text-[var(--text-secondary)]">
                    {dict.auth.serverUrl}
                  </label>
                  <button
                    type="button"
                    onClick={() => void checkServer()}
                    className="inline-flex items-center gap-1 text-xs text-[var(--accent-primary)] hover:underline cursor-pointer"
                  >
                    <span
                      className={`w-1.5 h-1.5 rounded-full ${
                        serverOk === 'ok'
                          ? 'bg-[var(--status-success)]'
                          : serverOk === 'error'
                            ? 'bg-[var(--status-danger)]'
                            : 'bg-[var(--status-warning)]'
                      }`}
                    />
                    {serverOk === 'checking'
                      ? dict.auth.checkingServer
                      : serverOk === 'ok'
                        ? dict.auth.serverOk
                        : serverOk === 'error'
                          ? dict.auth.serverError
                          : dict.auth.checkServer}
                  </button>
                </div>
                <div className="relative flex items-center">
                  <Server size={14} className="absolute left-3 text-[var(--text-muted)]" />
                  <input
                    id="auth-server"
                    type="url"
                    required
                    value={serverUrl}
                    onChange={(e) => {
                      setServerUrl(e.target.value);
                      setServerOk('idle');
                      setAllowInsecureHttp(false);
                      setWeakKdfMessage(null);
                    }}
                    onBlur={() => void checkServer()}
                    placeholder="https://vault.example.com"
                    className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                  />
                </div>
                {serverOk === 'ok' && serverVersion && (
                  <p className="mt-1 text-xs text-[var(--text-muted)] flex items-center gap-1">
                    <CheckCircle2 size={12} className="text-[var(--status-success)]" />
                    {serverVersion}
                  </p>
                )}
                {nonLoopbackHttp && (
                  <div className="mt-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2.5 text-xs text-amber-700 dark:text-amber-300 space-y-2">
                    <div className="flex items-start gap-2">
                      <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                      <span>{dict.auth.insecureHttpWarning}</span>
                    </div>
                    <label className="flex items-start gap-2 cursor-pointer select-none font-medium">
                      <input
                        type="checkbox"
                        checked={allowInsecureHttp}
                        onChange={(e) => {
                          const next = e.target.checked;
                          setAllowInsecureHttp(next);
                          if (next) {
                            void checkServer(serverUrl, true);
                          }
                        }}
                        className="mt-0.5 rounded border-amber-500/50"
                      />
                      <span>{dict.auth.insecureHttpConfirm}</span>
                    </label>
                  </div>
                )}
                {weakKdfMessage !== null && (
                  <div className="mt-2 rounded-lg border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-300 flex items-start gap-2">
                    <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                    <span>{weakKdfMessage}</span>
                  </div>
                )}
              </div>

              {tab === 'register' && (
                <div>
                  <label htmlFor="auth-name" className="block text-[13px] font-medium text-[var(--text-secondary)] mb-1">
                    {dict.auth.displayName}
                  </label>
                  <input
                    id="auth-name"
                    type="text"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="Cherry"
                    className="w-full px-3 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                  />
                </div>
              )}

              <div>
                <label htmlFor="auth-email" className="block text-[13px] font-medium text-[var(--text-secondary)] mb-1">
                  {dict.auth.email}
                </label>
                <input
                  id="auth-email"
                  type="email"
                  required
                  autoComplete={tab === 'login' ? 'username webauthn' : 'username'}
                  aria-describedby="auth-signin-heading"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  onBlur={() => void probePrelogin()}
                  placeholder="name@example.com"
                  className="w-full px-3 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label htmlFor="auth-pw" className="text-[13px] font-medium text-[var(--text-secondary)]">
                    {dict.auth.masterPassword}
                  </label>
                  {tab === 'login' && !twoFactorVisible && (
                    <button
                      type="button"
                      onClick={() => setTwoFactorVisible(true)}
                      className="text-xs text-[var(--text-muted)] hover:text-[var(--accent-primary)] cursor-pointer"
                    >
                      {dict.auth.use2fa}
                    </button>
                  )}
                </div>
                <div className="relative flex items-center">
                  <input
                    id="auth-pw"
                    type={showPw ? 'text' : 'password'}
                    required
                    value={masterPassword}
                    onChange={(e) => setMasterPassword(e.target.value)}
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="off"
                    spellCheck={false}
                    placeholder="••••••••"
                    className="w-full pl-3 pr-10 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPw((v) => !v)}
                    aria-label={showPw ? dict.common.hide : dict.common.show}
                    className="absolute right-2.5 p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    {showPw ? <EyeOff size={15} /> : <Eye size={15} />}
                  </button>
                </div>
                {tab === 'register' && (
                  <div className="mt-2 flex items-center gap-2">
                    <div className="flex-1 h-1.5 rounded-full bg-[var(--border-subtle)] overflow-hidden">
                      <div
                        className="h-full rounded-full transition-all"
                        style={{
                          width: `${Math.max(15, (cloudStrength.score + 1) * 20)}%`,
                          backgroundColor:
                            cloudStrength.score >= 3
                              ? 'var(--status-success)'
                              : cloudStrength.score === 2
                                ? 'var(--status-warning)'
                                : 'var(--status-danger)',
                        }}
                      />
                    </div>
                    <span className="text-xs text-[var(--text-secondary)]">
                      {dict.auth.passwordStrength}:{' '}
                      {(
                        [
                          dict.generator.strength0,
                          dict.generator.strength1,
                          dict.generator.strength2,
                          dict.generator.strength3,
                          dict.generator.strength4,
                        ] as const
                      )[cloudStrength.score] ?? cloudStrength.label}
                    </span>
                  </div>
                )}
              </div>

              {tab === 'login' && twoFactorVisible && (
                <div>
                  <label htmlFor="auth-2fa" className="block text-[13px] font-medium text-[var(--text-secondary)] mb-1">
                    {dict.auth.twoFactorCode}
                  </label>
                  <div className="relative flex items-center">
                    <KeyRound size={14} className="absolute left-3 text-[var(--text-muted)]" />
                    <input
                      id="auth-2fa"
                      type="text"
                      inputMode="numeric"
                      value={twoFactorCode}
                      onChange={(e) => setTwoFactorCode(e.target.value)}
                      autoComplete="one-time-code"
                      placeholder="123456"
                      className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                    />
                  </div>
                </div>
              )}

              {tab === 'register' && (
                <div>
                  <label htmlFor="auth-pw2" className="block text-[13px] font-medium text-[var(--text-secondary)] mb-1">
                    {dict.auth.confirmMasterPassword}
                  </label>
                  <input
                    id="auth-pw2"
                    type={showPw ? 'text' : 'password'}
                    required
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    autoComplete="off"
                    autoCorrect="off"
                    autoCapitalize="off"
                    spellCheck={false}
                    placeholder="••••••••"
                    className="w-full px-3 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                  />
                </div>
              )}

              {error && (
                <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/25 text-[13px] text-[var(--status-danger)]">
                  {error}
                </div>
              )}

              <div className="mt-1 flex items-center gap-2">
                {canCancelBack && addingAccount && (
                  <button
                    type="button"
                    onClick={cancelAddingAccount}
                    className="px-4 py-2.5 rounded-lg border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-[13px] font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                  >
                    {dict.common.cancel}
                  </button>
                )}
                <button
                  type="submit"
                  disabled={loading}
                  className="flex-1 py-2.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-60 text-[13.5px] font-semibold text-white flex items-center justify-center gap-2 transition-colors cursor-pointer"
                >
                  {loading && <Loader2 size={15} className="animate-spin" />}
                  {tab === 'login' ? dict.auth.signInBtn : dict.auth.registerBtn}
                </button>
              </div>

              {!inTauri && (
                <p className="text-xs text-center text-[var(--text-muted)]">
                  {fmt(dict.auth.demoHint, { pw: 'keysmith' })}
                </p>
              )}
            </form>
          )}
        </div>
      </div>
      {customChrome && <WindowResizeHandles disabled={isMaximized} />}
    </div>
  );
}
