import { getCurrentWindow } from '@tauri-apps/api/window';
import {
  AlertTriangle,
  ArrowDownToLine,
  ArrowLeft,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Cloud,
  ExternalLink,
  Eye,
  EyeOff,
  FileKey2,
  Fingerprint,
  FolderOpen,
  Globe,
  HardDrive,
  KeyRound,
  Loader2,
  Mail,
  Plus,
  Server,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useRef, useState } from 'react';
import { KeyFileInput, type KeyFileSelection } from '../../components/KeyFileInput';
import { ImportPreviewPanel } from '../../components/ImportPreviewPanel';
import {
  isCustomWindowChrome,
  useWindowMaximized,
  WindowControls,
  WindowResizeHandles,
} from '../../components/WindowChrome';
import { SUPPORTED_LOCALES, useI18n, type LanguageMode } from '../../i18n';
import { evaluatePasswordStrength } from '../../services/generator';
import {
  type ExtendedImportFormat,
  extractLocalVaultErrorCode,
  isTauriRuntime,
  KeysmithIpcError,
  tauriClient,
} from '../../services/tauriClient';
import { useSessionStore } from '../../stores/sessionStore';
import { useUiStore } from '../../stores/uiStore';
import { useVaultStore } from '../../stores/vaultStore';
import type {
  ImportPreviewResult,
  LocalVaultHeaderInfo,
  LocalVaultProfile,
} from '../../types/domain';
import {
  detectKdbxFileHeader,
  readFileAsBase64,
  readFileAsText,
  tryNativePickFilePath,
} from '../../utils/files';
import { formatRelativeTime } from '../../utils/format';
import { formatLocalVaultError } from '../../utils/localErrors';

type TopAuthMode = 'local' | 'cloud';
type LocalAuthTab = 'open' | 'create';
type KeyFileCreateMode = 'none' | 'existing' | 'generate';
type ServerRegionPreset = 'us' | 'eu' | 'self_hosted';

const BITWARDEN_US_URL = 'https://vault.bitwarden.com';
const BITWARDEN_EU_URL = 'https://vault.bitwarden.eu';

function detectServerPreset(rawUrl: string): ServerRegionPreset {
  const trimmed = rawUrl.trim();
  if (!trimmed) return 'self_hosted';
  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'bitwarden.com' ||
      host === 'vault.bitwarden.com' ||
      host === 'api.bitwarden.com' ||
      host === 'identity.bitwarden.com'
    ) {
      return 'us';
    }
    if (
      host === 'bitwarden.eu' ||
      host === 'vault.bitwarden.eu' ||
      host === 'api.bitwarden.eu' ||
      host === 'identity.bitwarden.eu'
    ) {
      return 'eu';
    }
  } catch {
    // ignore partial URLs while typing
  }
  return 'self_hosted';
}

function inferImportFormatFromName(fileName: string): ExtendedImportFormat | null {
  const lower = fileName.trim().toLowerCase();
  if (lower.endsWith('.kdbx')) return 'kdbx';
  if (lower.endsWith('.1pux')) return '1pux';
  if (lower.endsWith('.csv')) return 'bitwarden_csv';
  if (lower.endsWith('.json')) return 'bitwarden_json';
  return null;
}

function vaultNameFromPathOrFile(rawPathOrName: string): string {
  const base = rawPathOrName.split(/[/\\]/).pop() ?? '';
  return base.replace(/\.kdbx$/i, '').replace(/\.keysmith$/i, '').trim();
}

function parseWebauthnManualResponse(raw: string): { token?: string; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return {};
  if (/^(keysmith|bitwarden|https?):\/\//i.test(trimmed)) {
    try {
      const normalized = trimmed.replace(/^(keysmith|bitwarden):\/\//i, 'https://');
      const u = new URL(normalized);
      const errParam = u.searchParams.get('error')?.trim();
      if (errParam) return { error: errParam };
      const dataParam = u.searchParams.get('data')?.trim();
      if (dataParam) return { token: dataParam };
    } catch {
      // Fall through to raw query match
    }
  }
  const qMatch = /[?&]data=([^&#]+)/i.exec(trimmed);
  if (qMatch?.[1]) {
    try {
      return { token: decodeURIComponent(qMatch[1].replace(/\+/g, ' ')).trim() };
    } catch {
      return { token: qMatch[1].trim() };
    }
  }
  return { token: trimmed };
}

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

function formatServerHost(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return '';
  try {
    return new URL(trimmed).host || trimmed;
  } catch {
    return trimmed;
  }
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
  const removeAccount = useSessionStore((s) => s.removeAccount);
  const login = useSessionStore((s) => s.login);
  const register = useSessionStore((s) => s.register);
  const createLocalVault = useSessionStore((s) => s.createLocalVault);
  const openLocalVault = useSessionStore((s) => s.openLocalVault);
  const removeLocalProfile = useSessionStore((s) => s.removeLocalProfile);
  const refreshSavedAccounts = useSessionStore((s) => s.refreshSavedAccounts);
  const refreshSessionState = useSessionStore((s) => s.refreshSessionState);

  const getFilter = useUiStore((s) => s.getFilter);
  const pendingLocalAuthTarget = useUiStore((s) => s.pendingLocalAuthTarget);
  const setPendingLocalAuthTarget = useUiStore((s) => s.setPendingLocalAuthTarget);
  const setEmergencyKitPromptOpen = useUiStore((s) => s.setEmergencyKitPromptOpen);
  const setPendingImportFormat = useUiStore((s) => s.setPendingImportFormat);
  const setSettingsOpen = useUiStore((s) => s.setSettingsOpen);
  const showToast = useUiStore((s) => s.showToast);
  const refreshAll = useVaultStore((s) => s.refreshAll);

  const useDevPreviewDefaults = import.meta.env.DEV && !inTauri;

  const [topMode, setTopMode] = useState<TopAuthMode>('local');
  const [localTab, setLocalTab] = useState<LocalAuthTab>(() => {
    if (
      pendingLocalAuthTarget?.kind === 'create_local' ||
      pendingLocalAuthTarget?.kind === 'kdbx_import'
    ) {
      return 'create';
    }
    if (pendingLocalAuthTarget?.kind === 'open_local') {
      return 'open';
    }
    return localProfiles.length > 0 ? 'open' : 'create';
  });

  // Cloud state
  const initialServerUrl = inTauri
    ? appSettings.lastServerUrl ?? BITWARDEN_US_URL
    : useDevPreviewDefaults
      ? 'http://localhost:8080'
      : BITWARDEN_US_URL;
  const [tab, setTab] = useState<'login' | 'register'>('login');
  const [serverPreset, setServerPreset] = useState<ServerRegionPreset>(() =>
    detectServerPreset(initialServerUrl),
  );
  const [customServerUrl, setCustomServerUrl] = useState(() =>
    detectServerPreset(initialServerUrl) === 'self_hosted' ? initialServerUrl : '',
  );
  const serverPresetTouchedRef = useRef(false);
  const [serverUrl, setServerUrl] = useState(initialServerUrl);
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
  const [twoFactorProviders, setTwoFactorProviders] = useState<number[]>([0]);
  const [twoFactorMeta, setTwoFactorMeta] = useState<Record<string, unknown> | null>(null);
  const [selected2faProvider, setSelected2faProvider] = useState<number>(0);
  const [twoFactorRemember, setTwoFactorRemember] = useState(false);
  const [recoveryMode, setRecoveryMode] = useState(false);
  const [recoveryCode, setRecoveryCode] = useState('');
  const [emailCooldownSecs, setEmailCooldownSecs] = useState(0);
  const [emailSending, setEmailSending] = useState(false);
  const [emailSentOnce, setEmailSentOnce] = useState(false);
  const [webauthnBusy, setWebauthnBusy] = useState(false);
  const [webauthnManualOpen, setWebauthnManualOpen] = useState(false);
  const [webauthnManualInput, setWebauthnManualInput] = useState('');
  const twoFactorInputRef = useRef<HTMLInputElement>(null);
  const recoveryInputRef = useRef<HTMLInputElement>(null);
  const autoSubmittedTotpRef = useRef<string | null>(null);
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
  const [detectedKdbxPath, setDetectedKdbxPath] = useState('');
  const [detectedKdbxFile, setDetectedKdbxFile] = useState<File | null>(null);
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

  // Integrated optional import state inside Create Local Vault
  const [createImportOpen, setCreateImportOpen] = useState(
    pendingLocalAuthTarget?.kind === 'kdbx_import',
  );
  const [createImportFormat, setCreateImportFormat] = useState<ExtendedImportFormat>('kdbx');
  const [createImportFile, setCreateImportFile] = useState<File | null>(
    pendingLocalAuthTarget?.kind === 'kdbx_import' ? pendingLocalAuthTarget.file ?? null : null,
  );
  const [createImportKdbxPath, setCreateImportKdbxPath] = useState(
    pendingLocalAuthTarget?.kind === 'kdbx_import' ? pendingLocalAuthTarget.path ?? '' : '',
  );
  const [createImportPassphrase, setCreateImportPassphrase] = useState('');
  const [createImportShowPw, setCreateImportShowPw] = useState(false);
  const [createImportKdbxKeyFile, setCreateImportKdbxKeyFile] = useState<KeyFileSelection>({ path: '' });
  const [createImportPreviewing, setCreateImportPreviewing] = useState(false);
  const [createImportPreview, setCreateImportPreview] = useState<ImportPreviewResult | null>(null);
  const [createImportSelectedIndices, setCreateImportSelectedIndices] = useState<Set<number>>(
    () => new Set(),
  );
  const [createImportPreviewError, setCreateImportPreviewError] = useState<string | null>(null);
  const createImportFileInputRef = useRef<HTMLInputElement>(null);

  // Recent profile delete confirm
  const [confirmRemoveProfileId, setConfirmRemoveProfileId] = useState<string | null>(null);
  const [confirmRemoveCloudAccountId, setConfirmRemoveCloudAccountId] = useState<string | null>(null);
  const [biometricQuickBusyId, setBiometricQuickBusyId] = useState<string | null>(null);

  const nonLoopbackHttp = isNonLoopbackHttpUrl(serverUrl);
  const inTwoFactorStep = topMode === 'cloud' && tab === 'login' && twoFactorVisible;
  const canCancelBack = addingAccount || savedAccounts.length > 0 || localProfiles.length > 0;
  const hasPendingCreateImport = Boolean(
    createImportFile || (createImportFormat === 'kdbx' && createImportKdbxPath.trim()),
  );

  const exitTwoFactorStep = useCallback(() => {
    setTwoFactorVisible(false);
    setTwoFactorCode('');
    setRecoveryMode(false);
    setRecoveryCode('');
    setWebauthnBusy(false);
    setWebauthnManualOpen(false);
    setWebauthnManualInput('');
    setError(null);
    autoSubmittedTotpRef.current = null;
  }, []);

  const inspectOpenTarget = useCallback(
    async (target: string) => {
      const clean = target.trim();
      if (!clean) {
        setInspectedHeader(null);
        setKdbxDetected(false);
        setDetectedKdbxPath('');
        return;
      }
      setInspectingHeader(true);
      setKdbxDetected(false);
      setDetectedKdbxPath('');
      setDetectedKdbxFile(null);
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
          setDetectedKdbxPath(clean);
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
      setTopMode('local');
      if (pendingLocalAuthTarget.kind === 'create_local') {
        setLocalTab('create');
      } else if (pendingLocalAuthTarget.kind === 'open_local') {
        setLocalTab('open');
        if (pendingLocalAuthTarget.path) {
          setOpenPath(pendingLocalAuthTarget.path);
          void inspectOpenTarget(pendingLocalAuthTarget.path);
        }
      } else if (pendingLocalAuthTarget.kind === 'kdbx_import') {
        setLocalTab('create');
        setCreateImportOpen(true);
        setCreateImportFormat('kdbx');
        if (pendingLocalAuthTarget.path) {
          setCreateImportKdbxPath(pendingLocalAuthTarget.path);
        }
        if (pendingLocalAuthTarget.file) {
          setCreateImportFile(pendingLocalAuthTarget.file);
        }
      }
      setPendingLocalAuthTarget(null);
    }
  }, [pendingLocalAuthTarget, setPendingLocalAuthTarget, inspectOpenTarget]);

  useEffect(() => {
    if (inTauri && !serverPresetTouchedRef.current && appSettings.lastServerUrl) {
      const nextUrl = appSettings.lastServerUrl;
      const nextPreset = detectServerPreset(nextUrl);
      setServerUrl(nextUrl);
      setServerPreset(nextPreset);
      if (nextPreset === 'self_hosted') {
        setCustomServerUrl(nextUrl);
      }
    }
  }, [inTauri, appSettings.lastServerUrl]);

  useEffect(() => {
    if (!inTwoFactorStep && !addingAccount) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        if (inTwoFactorStep) {
          exitTwoFactorStep();
        } else if (addingAccount) {
          cancelAddingAccount();
        }
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [addingAccount, cancelAddingAccount, exitTwoFactorStep, inTwoFactorStep]);

  useEffect(() => {
    if (!inTwoFactorStep) return;
    const raf = requestAnimationFrame(() => {
      if (recoveryMode) {
        recoveryInputRef.current?.focus();
      } else if ([0, 1, 3, 250].includes(selected2faProvider)) {
        twoFactorInputRef.current?.focus();
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [inTwoFactorStep, recoveryMode, selected2faProvider]);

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

  const handleSendEmailTwoFactor = useCallback(async () => {
    if (emailSending || emailCooldownSecs > 0) return;
    setError(null);
    setEmailSending(true);
    try {
      await tauriClient.authSendEmailTwoFactor({
        serverUrl,
        email,
        masterPassword,
        allowInsecureHttp,
      });
      setEmailSentOnce(true);
      setEmailCooldownSecs(60);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to send verification code');
    } finally {
      setEmailSending(false);
    }
  }, [allowInsecureHttp, email, emailCooldownSecs, emailSending, masterPassword, serverUrl]);

  const handleOpenWebauthn = useCallback(
    async (useExternal: boolean, challengeOverride?: Record<string, unknown>) => {
      const challengeObj = challengeOverride ?? twoFactorMeta?.webauthn;
      if (!challengeObj || typeof challengeObj !== 'object') {
        setError(dict.auth.twoFactorUnsupportedNotice);
        return;
      }
      setError(null);
      setWebauthnBusy(true);
      const challengeJson = JSON.stringify(challengeObj);
      const payload = {
        serverUrl,
        challengeJson,
        headerText: dict.auth.twoFactorMethodWebauthn,
        btnText: dict.auth.twoFactorWebauthnBtn,
        btnReturnText: dict.auth.twoFactorWebauthnReturnBtn,
        allowInsecureHttp,
      };
      try {
        if (useExternal) {
          await tauriClient.authOpenWebauthnExternal(payload);
        } else {
          await tauriClient.authOpenWebauthnWindow(payload);
        }
      } catch (err) {
        setWebauthnBusy(false);
        setError(err instanceof Error ? err.message : 'WebAuthn failed');
      }
    },
    [allowInsecureHttp, dict.auth, serverUrl, twoFactorMeta],
  );

  useEffect(() => {
    if (emailCooldownSecs <= 0) return;
    const t = setInterval(() => {
      setEmailCooldownSecs((s) => (s > 1 ? s - 1 : 0));
    }, 1000);
    return () => clearInterval(t);
  }, [emailCooldownSecs]);

  const latestCloudCredsRef = useRef({
    serverUrl,
    email,
    masterPassword,
    twoFactorRemember,
    allowInsecureHttp,
  });
  latestCloudCredsRef.current = {
    serverUrl,
    email,
    masterPassword,
    twoFactorRemember,
    allowInsecureHttp,
  };

  const submitTwoFactorCode = useCallback(
    async (rawCode: string, providerOverride?: number) => {
      const clean = rawCode.trim();
      if (!clean) return;
      const creds = latestCloudCredsRef.current;
      if (!creds.serverUrl || !creds.email || !creds.masterPassword) return;
      const provider = providerOverride ?? selected2faProvider;
      setLoading(true);
      setError(null);
      try {
        await login({
          serverUrl: creds.serverUrl,
          email: creds.email,
          masterPassword: creds.masterPassword,
          twoFactorCode: clean,
          twoFactorProvider: provider,
          twoFactorRemember: provider === 250 ? false : creds.twoFactorRemember,
          allowInsecureHttp: creds.allowInsecureHttp,
        });
        await refreshAll(getFilter());
      } catch (err) {
        if (err instanceof KeysmithIpcError && err.twoFactorRequired) {
          if (err.twoFactorProviders?.length) {
            setTwoFactorProviders(Array.from(new Set(err.twoFactorProviders)));
          }
          if (err.twoFactorMeta) {
            setTwoFactorMeta(err.twoFactorMeta);
          }
        }
        setError(err instanceof Error ? err.message : 'Authentication failed');
      } finally {
        setLoading(false);
      }
    },
    [getFilter, login, refreshAll, selected2faProvider],
  );

  const submitWebauthnToken = useCallback(
    async (rawToken: string) => {
      const token = rawToken.trim();
      if (!token) return;
      await submitTwoFactorCode(token, 7);
    },
    [submitTwoFactorCode],
  );

  useEffect(() => {
    const unsub = tauriClient.onEvent('auth:webauthn_callback', (payload) => {
      setWebauthnBusy(false);
      if (payload.cancelled) return;
      if (payload.error) {
        setError(payload.error);
        return;
      }
      const token = payload.token?.trim();
      if (!token) return;
      void submitWebauthnToken(token);
    });
    return unsub;
  }, [submitWebauthnToken]);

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
    if (inTwoFactorStep && !recoveryMode && selected2faProvider === 7) {
      await handleOpenWebauthn(true);
      return;
    }
    if (inTwoFactorStep && !recoveryMode) {
      await submitTwoFactorCode(twoFactorCode);
      return;
    }
    setLoading(true);
    try {
      const cfg = await tauriClient.authPrelogin(serverUrl, email, allowInsecureHttp);
      setWeakKdfMessage(evaluateWeakKdf(cfg));
      if (tab === 'login') {
        if (inTwoFactorStep && recoveryMode) {
          await tauriClient.authRecoverTwoFactor({
            serverUrl,
            email,
            masterPassword,
            recoveryCode,
            allowInsecureHttp,
          });
          setRecoveryMode(false);
          setRecoveryCode('');
          setTwoFactorCode('');
          setTwoFactorVisible(false);
          autoSubmittedTotpRef.current = null;
          await login({
            serverUrl,
            email,
            masterPassword,
            allowInsecureHttp,
          });
        } else {
          await login({
            serverUrl,
            email,
            masterPassword,
            allowInsecureHttp,
          });
        }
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
        const rawProviders = err.twoFactorProviders?.length ? err.twoFactorProviders : [0];
        const uniqueProviders = Array.from(new Set(rawProviders));
        const preferred =
          [250, 7, 0, 3, 1].find((p) => uniqueProviders.includes(p)) ?? uniqueProviders[0];
        const webauthnChallenge = err.twoFactorMeta?.webauthn;
        setTwoFactorProviders(uniqueProviders);
        setTwoFactorMeta(err.twoFactorMeta ?? null);
        setSelected2faProvider(preferred);
        setRecoveryMode(false);
        setRecoveryCode('');
        setTwoFactorCode('');
        setTwoFactorVisible(true);
        setWebauthnBusy(false);
        setWebauthnManualOpen(false);
        setWebauthnManualInput('');
        autoSubmittedTotpRef.current = null;
        setError(null);
        if (
          preferred === 7 &&
          inTauri &&
          webauthnChallenge &&
          typeof webauthnChallenge === 'object'
        ) {
          void handleOpenWebauthn(true, webauthnChallenge as Record<string, unknown>);
        } else if (preferred === 1 && inTauri) {
          void tauriClient
            .authSendEmailTwoFactor({
              serverUrl,
              email,
              masterPassword,
              allowInsecureHttp,
            })
            .then(() => {
              setEmailSentOnce(true);
              setEmailCooldownSecs(60);
            })
            .catch(() => {});
        }
      } else {
        setError(err instanceof Error ? err.message : 'Authentication failed');
      }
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
        setDetectedKdbxPath(cleanPath);
        setDetectedKdbxFile(null);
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
    if (hasPendingCreateImport && createImportPreview && createImportSelectedIndices.size === 0) {
      setError(dict.settings.importPreviewEmpty);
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

      let importHandledWithSettingsFallback = false;
      if (hasPendingCreateImport) {
        try {
          const isBinary = createImportFormat === '1pux' || createImportFormat === 'kdbx';
          let payloadData = '';
          let sourceFilePath: string | undefined;

          if (createImportFile) {
            payloadData = isBinary
              ? await readFileAsBase64(createImportFile)
              : await readFileAsText(createImportFile);
          } else if (createImportFormat === 'kdbx' && createImportKdbxPath.trim()) {
            sourceFilePath = createImportKdbxPath.trim();
          }

          const passphrase =
            createImportFormat === 'kdbx' || createImportFormat === 'keysmith_encrypted_json'
              ? createImportPassphrase
              : undefined;

          const importOptions = {
            ...(createImportFormat === 'kdbx'
              ? {
                  sourceFilePath,
                  importKeyFilePath: createImportKdbxKeyFile.path.trim() || undefined,
                  importKeyFileBytesBase64: createImportKdbxKeyFile.bytesBase64 || undefined,
                }
              : {}),
            ...(createImportPreview
              ? { selectedIndices: Array.from(createImportSelectedIndices) }
              : {}),
          };

          const summary = await tauriClient.vaultImport(
            createImportFormat,
            payloadData,
            isBinary,
            null,
            passphrase,
            Object.keys(importOptions).length > 0 ? importOptions : undefined,
          );
          await refreshAll(getFilter());
          showToast({
            label: cleanName,
            text: fmt(dict.localVault.importSuccessToast, {
              vaults: summary.importedVaults,
              items: summary.importedItems,
            }),
            kind: 'info',
          });
        } catch (importErr) {
          importHandledWithSettingsFallback = true;
          await refreshAll(getFilter());
          setPendingImportFormat(createImportFormat);
          setSettingsOpen(true);
          showToast({
            label: dict.settings.tabs.import_export,
            text: fmt(dict.localVault.importAfterCreateFailedToast, {
              error: importErr instanceof Error ? importErr.message : String(importErr),
            }),
            kind: 'warning',
          });
        }
      } else {
        await refreshAll(getFilter());
      }

      if (!importHandledWithSettingsFallback) {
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
      setDetectedKdbxFile(file);
      setDetectedKdbxPath('');
      setInspectedHeader(null);
      setError(null);
      return;
    }
    if (!openPath.trim()) {
      setOpenPath(file.name);
      setError(dict.localVault.errLocalFileDialogHint);
    }
  };

  const resetCreateImportPreview = () => {
    setCreateImportPreview(null);
    setCreateImportSelectedIndices(new Set());
    setCreateImportPreviewError(null);
  };

  const handlePickCreateImportFile = () => {
    setError(null);
    createImportFileInputRef.current?.click();
  };

  const handleCreateImportFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    setError(null);
    setCreateImportFile(file);
    setCreateImportKdbxPath('');
    setCreateImportPassphrase('');
    setCreateImportKdbxKeyFile({ path: '' });
    resetCreateImportPreview();

    const lower = file.name.trim().toLowerCase();
    if (lower.endsWith('.kdbx') || (await detectKdbxFileHeader(file))) {
      setCreateImportFormat('kdbx');
    } else if (lower.endsWith('.1pux')) {
      setCreateImportFormat('1pux');
    } else if (lower.endsWith('.json')) {
      try {
        const text = await readFileAsText(file);
        const parsed = JSON.parse(text) as { schema?: unknown } | null;
        setCreateImportFormat(
          parsed?.schema === 'keysmith.export.v1'
            ? 'keysmith_encrypted_json'
            : 'bitwarden_json',
        );
      } catch {
        setCreateImportFormat('bitwarden_json');
      }
    } else if (lower.endsWith('.csv')) {
      try {
        const text = await readFileAsText(file);
        const firstLine = (text.split(/\r?\n/, 1)[0] ?? '').trim().toLowerCase();
        setCreateImportFormat(
          firstLine.startsWith('folder,favorite,type,name')
            ? 'bitwarden_csv'
            : 'chrome_csv',
        );
      } catch {
        setCreateImportFormat('chrome_csv');
      }
    } else {
      const inferred = inferImportFormatFromName(file.name);
      if (inferred) setCreateImportFormat(inferred);
    }

    if (!createName.trim()) {
      const derived = vaultNameFromPathOrFile(file.name);
      if (derived) setCreateName(derived);
    }
  };

  const clearCreateImportSource = () => {
    setCreateImportFile(null);
    setCreateImportKdbxPath('');
    setCreateImportPassphrase('');
    setCreateImportKdbxKeyFile({ path: '' });
    resetCreateImportPreview();
  };

  const handlePreviewCreateImport = async () => {
    if (!hasPendingCreateImport) return;
    setCreateImportPreviewing(true);
    setCreateImportPreviewError(null);
    setError(null);
    try {
      const isBinary = createImportFormat === '1pux' || createImportFormat === 'kdbx';
      let payloadData = '';
      let sourceFilePath: string | undefined;

      if (createImportFile) {
        payloadData = isBinary
          ? await readFileAsBase64(createImportFile)
          : await readFileAsText(createImportFile);
      } else if (createImportFormat === 'kdbx' && createImportKdbxPath.trim()) {
        sourceFilePath = createImportKdbxPath.trim();
      }

      const passphrase =
        createImportFormat === 'kdbx' || createImportFormat === 'keysmith_encrypted_json'
          ? createImportPassphrase
          : undefined;

      const preview = await tauriClient.vaultImportPreview(
        createImportFormat,
        payloadData,
        isBinary,
        passphrase,
        createImportFormat === 'kdbx'
          ? {
              sourceFilePath,
              importKeyFilePath: createImportKdbxKeyFile.path.trim() || undefined,
              importKeyFileBytesBase64: createImportKdbxKeyFile.bytesBase64 || undefined,
            }
          : undefined,
      );
      setCreateImportPreview(preview);
      setCreateImportSelectedIndices(new Set(preview.items.map((i) => i.index)));
    } catch (err) {
      const msg = formatLocalVaultError(err, dict);
      setCreateImportPreviewError(msg);
      showToast({ label: dict.localVault.createImportTitle, text: msg, kind: 'warning' });
    } finally {
      setCreateImportPreviewing(false);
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
    setTopMode('local');
    setLocalTab('open');
    setOpenPath(prof.targetPath);
    setOpenPassword('');
    setError(null);
    setKdbxDetected(false);
    await inspectOpenTarget(prof.targetPath);
    window.setTimeout(() => openPasswordInputRef.current?.focus(), 40);
  };

  const handleBiometricQuickUnlock = async (vaultId: string) => {
    setBiometricQuickBusyId(vaultId);
    setError(null);
    try {
      await tauriClient.localVaultUnlockBiometric(vaultId);
      await Promise.all([refreshSavedAccounts(), refreshSessionState()]);
      await refreshAll(getFilter());
    } catch (err) {
      setError(formatLocalVaultError(err, dict));
    } finally {
      setBiometricQuickBusyId(null);
    }
  };

  const guideToKdbxCreateAndImport = () => {
    const sourcePath =
      detectedKdbxPath ||
      (openPath.trim().toLowerCase().endsWith('.kdbx') ? openPath.trim() : '');
    const sourceFile = detectedKdbxFile;
    setKdbxDetected(false);
    setDetectedKdbxPath('');
    setDetectedKdbxFile(null);
    setError(null);
    setTopMode('local');
    setLocalTab('create');
    setCreateImportOpen(true);
    setCreateImportFormat('kdbx');
    setCreateImportPassphrase('');
    setCreateImportKdbxKeyFile({ path: '' });
    if (sourceFile) {
      setCreateImportFile(sourceFile);
      setCreateImportKdbxPath('');
    } else if (sourcePath) {
      setCreateImportKdbxPath(sourcePath);
      setCreateImportFile(null);
    }
    if (!createName.trim()) {
      const derived = vaultNameFromPathOrFile(sourceFile?.name || sourcePath);
      if (derived) setCreateName(derived);
    }
  };

  const guideToKdbxImportCurrent = () => {
    setKdbxDetected(false);
    setError(null);
    setPendingImportFormat('kdbx');
    cancelAddingAccount();
    setSettingsOpen(true);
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
      <div className="flex-1 min-h-0 overflow-hidden flex items-center justify-center p-4 sm:p-6">
        <div className="w-full max-w-[490px] max-h-[calc(100dvh-32px)] rounded-xl bg-[var(--bg-elevated)] backdrop-blur-2xl border border-[var(--border-strong)] shadow-xl overflow-hidden flex flex-col">
          <div className="px-6 pt-4 pb-3.5 border-b border-[var(--border-subtle)] bg-[var(--bg-card)]/50 shrink-0">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-3 min-w-0">
                {inTwoFactorStep ? (
                  <button
                    type="button"
                    onClick={exitTwoFactorStep}
                    aria-label={dict.auth.twoFactorBackToSignIn}
                    className="p-1.5 -ml-1 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
                  >
                    <ArrowLeft size={16} />
                  </button>
                ) : addingAccount ? (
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
                    {inTwoFactorStep
                      ? recoveryMode
                        ? dict.auth.twoFactorRecoveryCodeLabel
                        : selected2faProvider === 250
                          ? dict.auth.newDeviceOtpLabel
                          : dict.auth.twoFactorTitle
                      : addingAccount
                        ? dict.auth.addAccountTitle
                        : dict.auth.title}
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
            {!inTwoFactorStep && !addingAccount && (localProfiles.length > 0 || savedAccounts.length > 0) && (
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
                          {prof.biometricEnabled && (
                            <button
                              type="button"
                              disabled={biometricQuickBusyId === prof.vaultId}
                              onClick={() => void handleBiometricQuickUnlock(prof.vaultId)}
                              title={dict.localVault.biometricQuickUnlockTitle}
                              aria-label={dict.localVault.biometricQuickUnlockTitle}
                              className="p-1 rounded hover:bg-[var(--bg-selected)] text-[var(--accent-primary)] cursor-pointer shrink-0 disabled:opacity-50"
                            >
                              {biometricQuickBusyId === prof.vaultId ? (
                                <Loader2 size={12} className="animate-spin" />
                              ) : (
                                <Fingerprint size={13} />
                              )}
                            </button>
                          )}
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
                      <div
                        key={acc.id}
                        className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-[var(--bg-sidebar)] border border-[var(--border-subtle)] max-w-full"
                      >
                        <button
                          type="button"
                          onClick={async () => {
                            setError(null);
                            try {
                              await switchAccount(acc.id);
                            } catch (err) {
                              setError(err instanceof Error ? err.message : String(err));
                            }
                          }}
                          className="inline-flex items-center gap-1 text-xs font-medium text-[var(--accent-primary)] hover:underline cursor-pointer truncate max-w-[190px]"
                        >
                          <Cloud size={11} className="shrink-0" />
                          <span className="truncate">{acc.email}</span>
                        </button>
                        {confirmRemoveCloudAccountId === acc.id ? (
                          <div className="flex items-center gap-1 shrink-0 pl-1 border-l border-[var(--border-subtle)]">
                            <button
                              type="button"
                              onClick={() => setConfirmRemoveCloudAccountId(null)}
                              className="px-1.5 py-0.5 rounded text-[10.5px] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] cursor-pointer"
                            >
                              {dict.common.cancel}
                            </button>
                            <button
                              type="button"
                              onClick={() => {
                                setConfirmRemoveCloudAccountId(null);
                                void removeAccount(acc.id, true).catch((err) => {
                                  setError(err instanceof Error ? err.message : String(err));
                                });
                              }}
                              className="px-1.5 py-0.5 rounded bg-[var(--status-danger)] text-white text-[10.5px] font-medium cursor-pointer"
                            >
                              {dict.common.remove}
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => setConfirmRemoveCloudAccountId(acc.id)}
                            title={dict.settings.removeAccountBtn}
                            aria-label={dict.settings.removeAccountBtn}
                            className="p-0.5 rounded hover:bg-[var(--status-danger)]/10 text-[var(--text-muted)] hover:text-[var(--status-danger)] cursor-pointer shrink-0"
                          >
                            <Trash2 size={11} />
                          </button>
                        )}
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}

            {/* Primary 2-Tab Mode Selector: Local Vault | Vaultwarden Cloud */}
            {!inTwoFactorStep && (
              <div
                role="tablist"
                aria-label={dict.localVault.modeLocal}
                className="mt-4 grid grid-cols-2 gap-1 p-1 rounded-xl bg-[var(--bg-sidebar)] border border-[var(--border-subtle)]"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={topMode === 'local'}
                  onClick={() => {
                    setTopMode('local');
                    setError(null);
                    setKdbxDetected(false);
                  }}
                  className={`py-2 px-2.5 rounded-lg text-[12.5px] flex items-center justify-center gap-1.5 border transition-colors cursor-pointer ${
                    topMode === 'local'
                      ? 'bg-[var(--bg-selected)] text-[var(--accent-primary)] border-[var(--accent-primary)]/35 font-semibold'
                      : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] font-medium'
                  }`}
                >
                  <HardDrive size={13} className="shrink-0" />
                  <span className="truncate">{dict.localVault.modeLocal}</span>
                </button>
                <button
                  type="button"
                  role="tab"
                  aria-selected={topMode === 'cloud'}
                  onClick={() => {
                    setTopMode('cloud');
                    setError(null);
                    setKdbxDetected(false);
                  }}
                  className={`py-2 px-2.5 rounded-lg text-[12.5px] flex items-center justify-center gap-1.5 border transition-colors cursor-pointer ${
                    topMode === 'cloud'
                      ? 'bg-[var(--bg-selected)] text-[var(--accent-primary)] border-[var(--accent-primary)]/35 font-semibold'
                      : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] font-medium'
                  }`}
                >
                  <Cloud size={13} className="shrink-0" />
                  <span className="truncate">{dict.localVault.modeCloud}</span>
                </button>
              </div>
            )}
          </div>

          <div className="flex-1 min-h-0 overflow-y-auto ks-scroll">
          {/* Open Existing .keysmith File Form */}
          {topMode === 'local' && localTab === 'open' && (
            <form onSubmit={(e) => void handleOpenLocalSubmit(e)} className="p-6 flex flex-col gap-3.5">
              <div className="flex items-center justify-between gap-2 pb-1">
                <h2 className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                  {dict.localVault.subOpenLocal}
                </h2>
                <button
                  type="button"
                  onClick={() => {
                    setLocalTab('create');
                    setError(null);
                    setKdbxDetected(false);
                  }}
                  className="inline-flex items-center gap-1 text-xs font-medium text-[var(--accent-primary)] hover:underline cursor-pointer shrink-0"
                >
                  <Plus size={13} />
                  <span>{dict.localVault.subCreateLocal}</span>
                </button>
              </div>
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
                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={guideToKdbxCreateAndImport}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-700 text-white font-medium cursor-pointer"
                    >
                      {dict.localVault.kdbxGuideCreateBtn}
                    </button>
                    {addingAccount && canCancelBack && (
                      <button
                        type="button"
                        onClick={guideToKdbxImportCurrent}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-amber-500/40 bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] text-amber-800 dark:text-amber-300 font-medium cursor-pointer"
                      >
                        {dict.localVault.kdbxGuideImportCurrentBtn}
                      </button>
                    )}
                  </div>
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
                    placeholder={dict.auth.masterPassword}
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
          {topMode === 'local' && localTab === 'create' && (
            <form onSubmit={(e) => void handleCreateLocalSubmit(e)} className="px-6 pt-4 pb-5 flex flex-col gap-2.5">
              <div className="flex items-center justify-between gap-2 pb-1">
                <h2 className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                  {dict.localVault.subCreateLocal}
                </h2>
                <button
                  type="button"
                  onClick={() => {
                    setLocalTab('open');
                    setError(null);
                  }}
                  className="inline-flex items-center gap-1 text-xs font-medium text-[var(--accent-primary)] hover:underline cursor-pointer shrink-0"
                >
                  <FolderOpen size={13} />
                  <span>{dict.localVault.subOpenLocal}</span>
                </button>
              </div>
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
                    placeholder={dict.auth.masterPassword}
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
                        width:
                          createPassword.length === 0
                            ? '0%'
                            : `${Math.max(20, (localCreateStrength.score + 1) * 20)}%`,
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
                  placeholder={dict.auth.confirmMasterPassword}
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

              {/* Optional Import from Existing Vault */}
              <div className="rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden text-xs">
                <button
                  type="button"
                  onClick={() => setCreateImportOpen((v) => !v)}
                  className="w-full px-3 py-2 flex items-center justify-between text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                >
                  <span className="flex items-center gap-1.5 font-medium">
                    <ArrowDownToLine size={13} className="text-[var(--accent-primary)]" />
                    <span>{dict.localVault.createImportTitle}</span>
                    {hasPendingCreateImport && (
                      <span className="px-1.5 py-0.2 rounded bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[10px] font-medium">
                        {dict.localVault.createImportSelectedBadge}
                      </span>
                    )}
                  </span>
                  {createImportOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                </button>
                {createImportOpen && (
                  <div className="p-3 border-t border-[var(--border-subtle)] flex flex-col gap-2.5">
                    <div>
                      <span className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1">
                        {dict.localVault.createImportFileLabel}
                      </span>
                      <div className="flex items-center gap-1.5">
                        <button
                          type="button"
                          onClick={handlePickCreateImportFile}
                          className="flex-1 min-w-0 flex items-center gap-2 px-3 py-2 rounded-lg bg-[var(--bg-input)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-left cursor-pointer"
                        >
                          <FolderOpen size={13} className="text-[var(--accent-primary)] shrink-0" />
                          <span
                            title={createImportFile?.name || createImportKdbxPath}
                            className={`truncate ${
                              createImportFile || createImportKdbxPath
                                ? 'font-mono-tabular text-[var(--text-primary)]'
                                : 'text-[var(--text-muted)]'
                            }`}
                          >
                            {createImportFile?.name ||
                              createImportKdbxPath ||
                              dict.localVault.createImportChooseFile}
                          </span>
                        </button>
                        {hasPendingCreateImport && (
                          <button
                            type="button"
                            onClick={clearCreateImportSource}
                            aria-label={dict.localVault.keyFileClearBtn}
                            title={dict.localVault.keyFileClearBtn}
                            className="p-2 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
                          >
                            <X size={13} />
                          </button>
                        )}
                      </div>
                      <input
                        ref={createImportFileInputRef}
                        type="file"
                        accept=".kdbx,.1pux,.json,.csv"
                        onChange={(e) => void handleCreateImportFileChange(e)}
                        className="hidden"
                      />
                    </div>

                    {hasPendingCreateImport && (
                      <>
                        <div>
                          <label
                            htmlFor="local-create-import-format"
                            className="block text-[11px] font-medium text-[var(--text-secondary)] mb-1"
                          >
                            {dict.localVault.createImportFormatLabel}
                          </label>
                          <select
                            id="local-create-import-format"
                            value={createImportFormat}
                            onChange={(e) => {
                              const nextFmt = e.target.value as ExtendedImportFormat;
                              setCreateImportFormat(nextFmt);
                              resetCreateImportPreview();
                              if (nextFmt !== 'kdbx') {
                                setCreateImportKdbxPath('');
                                setCreateImportKdbxKeyFile({ path: '' });
                              }
                            }}
                            className="ks-select w-full"
                          >
                            <option value="kdbx">KeePass (.kdbx)</option>
                            <option value="1pux">1Password (.1pux)</option>
                            <option value="bitwarden_json">Bitwarden / Vaultwarden JSON</option>
                            <option value="bitwarden_csv">Bitwarden CSV</option>
                            <option value="keysmith_encrypted_json">{dict.settings.encryptedJson}</option>
                            <option value="chrome_csv">Chrome / Safari CSV</option>
                          </select>
                        </div>

                        {(createImportFormat === 'kdbx' ||
                          createImportFormat === 'keysmith_encrypted_json') && (
                          <div className="flex flex-col gap-1.5">
                            {createImportFormat === 'kdbx' && (
                              <p className="text-[11px] text-[var(--text-secondary)] leading-relaxed">
                                {dict.settings.importKdbxCredsHint}
                              </p>
                            )}
                            <label
                              htmlFor="local-create-import-pw"
                              className="block text-[11px] font-medium text-[var(--text-secondary)]"
                            >
                              {createImportFormat === 'kdbx'
                                ? dict.settings.importKdbxPasswordLabel
                                : dict.localVault.createImportBackupPwLabel}
                            </label>
                            <div className="relative flex items-center">
                              <input
                                id="local-create-import-pw"
                                type={createImportShowPw ? 'text' : 'password'}
                                value={createImportPassphrase}
                                onChange={(e) => {
                                  setCreateImportPassphrase(e.target.value);
                                  resetCreateImportPreview();
                                }}
                                autoComplete="off"
                                autoCorrect="off"
                                autoCapitalize="off"
                                spellCheck={false}
                                placeholder={
                                  createImportFormat === 'kdbx'
                                    ? dict.settings.importKdbxPasswordPlaceholder
                                    : '••••••••'
                                }
                                className="w-full pl-3 pr-9 py-2 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-xs font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                              />
                              <button
                                type="button"
                                onClick={() => setCreateImportShowPw((v) => !v)}
                                aria-label={createImportShowPw ? dict.common.hide : dict.common.show}
                                className="absolute right-2 p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                              >
                                {createImportShowPw ? <EyeOff size={14} /> : <Eye size={14} />}
                              </button>
                            </div>
                          </div>
                        )}

                        {createImportFormat === 'kdbx' && (
                          <KeyFileInput
                            compact
                            label={dict.settings.importKdbxKeyFileLabel}
                            value={createImportKdbxKeyFile}
                            onChange={(next) => {
                              setCreateImportKdbxKeyFile(next);
                              resetCreateImportPreview();
                            }}
                            onHint={(m) => {
                              setCreateImportPreviewError(m);
                              setError(m);
                            }}
                          />
                        )}
                      </>
                    )}

                    {hasPendingCreateImport && (
                      <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                        {createImportPreview ? (
                          <button
                            type="button"
                            onClick={resetCreateImportPreview}
                            className="px-2.5 py-1.5 rounded-lg border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-[11px] font-medium text-[var(--text-secondary)] cursor-pointer"
                          >
                            {dict.settings.importCancelPreviewBtn}
                          </button>
                        ) : (
                          <span />
                        )}
                        <button
                          type="button"
                          disabled={
                            createImportPreviewing ||
                            (createImportFormat === 'kdbx' &&
                              !createImportPassphrase &&
                              !createImportKdbxKeyFile.path.trim() &&
                              !createImportKdbxKeyFile.bytesBase64?.trim())
                          }
                          onClick={() => void handlePreviewCreateImport()}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] disabled:opacity-45 border border-[var(--border-strong)] text-[11px] font-medium text-[var(--text-primary)] cursor-pointer"
                        >
                          {createImportPreviewing ? (
                            <Loader2 size={12} className="animate-spin" />
                          ) : (
                            <ArrowDownToLine size={12} />
                          )}
                          {createImportPreviewing
                            ? dict.settings.importParsingBtn
                            : dict.settings.importParseSelectBtn}
                        </button>
                      </div>
                    )}

                    {createImportPreviewError && (
                      <div className="px-2.5 py-1.5 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/30 text-[11px] text-[var(--status-danger)] flex items-start gap-1.5">
                        <AlertTriangle size={12} className="shrink-0 mt-0.5" />
                        <span className="break-words">{createImportPreviewError}</span>
                      </div>
                    )}

                    {createImportPreview && (
                      <ImportPreviewPanel
                        compact
                        preview={createImportPreview}
                        selectedIndices={createImportSelectedIndices}
                        onChangeSelected={setCreateImportSelectedIndices}
                      />
                    )}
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

              <div className="sticky bottom-0 z-10 -mx-6 px-6 pt-2.5 pb-1 bg-[var(--bg-elevated)] border-t border-[var(--border-subtle)]/70 flex items-center gap-2">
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
                  {hasPendingCreateImport
                    ? dict.localVault.createAndImportBtn
                    : dict.localVault.createVaultBtn}
                </button>
              </div>
            </form>
          )}

          {/* Cloud Vaultwarden Form (Step 1: Credentials) */}
          {topMode === 'cloud' && !inTwoFactorStep && (
            <form onSubmit={(e) => void handleCloudSubmit(e)} className="p-6 flex flex-col gap-3.5">
              <div className="flex items-center justify-between gap-2 pb-1">
                <h2 className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                  {tab === 'login' ? dict.auth.loginTab : dict.auth.registerTab}
                </h2>
                {registrationDisabled ? (
                  <span className="text-xs text-[var(--text-muted)]">{dict.auth.regDisabledNotice}</span>
                ) : (
                  <button
                    type="button"
                    onClick={() => {
                      setTab(tab === 'login' ? 'register' : 'login');
                      setError(null);
                    }}
                    className="text-xs font-medium text-[var(--accent-primary)] hover:underline cursor-pointer shrink-0"
                  >
                    {tab === 'login' ? dict.auth.registerTab : dict.auth.loginTab}
                  </button>
                )}
              </div>
              <div>
                <div className="mb-2">
                  <div className="text-[13px] font-medium text-[var(--text-secondary)] mb-1.5">
                    {dict.auth.serverRegionLabel}
                  </div>
                  <div className="grid grid-cols-3 gap-1 p-1 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[11.5px] font-medium">
                    {(
                      [
                        { id: 'us', label: dict.auth.regionUs },
                        { id: 'eu', label: dict.auth.regionEu },
                        { id: 'self_hosted', label: dict.auth.regionSelfHosted },
                      ] as const
                    ).map((opt) => {
                      const active = serverPreset === opt.id;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          onClick={() => {
                            serverPresetTouchedRef.current = true;
                            setServerPreset(opt.id);
                            setError(null);
                            setWeakKdfMessage(null);
                            setAllowInsecureHttp(false);
                            setTwoFactorVisible(false);
                            setTwoFactorCode('');
                            setRecoveryMode(false);
                            if (opt.id === 'us' || opt.id === 'eu') {
                              const nextUrl = opt.id === 'us' ? BITWARDEN_US_URL : BITWARDEN_EU_URL;
                              setServerUrl(nextUrl);
                              setServerOk('idle');
                              setServerVersion('');
                              void checkServer(nextUrl, false);
                            } else {
                              setServerUrl(customServerUrl);
                              setServerOk('idle');
                              setServerVersion('');
                            }
                          }}
                          className={`px-2 py-1.5 rounded-md truncate transition-colors cursor-pointer ${
                            active
                              ? 'bg-[var(--bg-elevated)] text-[var(--text-primary)] shadow-xs border border-[var(--border-subtle)]'
                              : 'text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                          }`}
                        >
                          {opt.label}
                        </button>
                      );
                    })}
                  </div>
                </div>

                {serverPreset === 'self_hosted' ? (
                  <>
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
                          const val = e.target.value;
                          setServerUrl(val);
                          setCustomServerUrl(val);
                          setServerOk('idle');
                          setAllowInsecureHttp(false);
                          setWeakKdfMessage(null);
                        }}
                        onBlur={() => void checkServer()}
                        placeholder="https://vault.example.com"
                        className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                      />
                    </div>
                  </>
                ) : (
                  <div className="rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] px-3 py-2 flex items-center justify-between gap-2">
                    <div className="min-w-0 flex items-center gap-1.5 text-[12.5px] font-mono-tabular text-[var(--text-primary)]">
                      <Globe size={13} className="shrink-0 text-[var(--accent-primary)]" />
                      <span className="truncate">{serverUrl}</span>
                    </div>
                    <button
                      type="button"
                      onClick={() => void checkServer()}
                      className="inline-flex items-center gap-1 text-xs text-[var(--accent-primary)] hover:underline cursor-pointer shrink-0"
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
                )}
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
                <label htmlFor="auth-pw" className="block text-[13px] font-medium text-[var(--text-secondary)] mb-1">
                  {dict.auth.masterPassword}
                </label>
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
                    placeholder={dict.auth.masterPassword}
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
                          width:
                            masterPassword.length === 0
                              ? '0%'
                              : `${Math.max(20, (cloudStrength.score + 1) * 20)}%`,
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
                    placeholder={dict.auth.confirmMasterPassword}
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

          {/* Cloud Vaultwarden Form (Step 2: Dedicated 2FA Challenge View) */}
          {inTwoFactorStep && (() => {
            const providerLabel = (p: number) => {
              switch (p) {
                case 0:
                  return dict.auth.twoFactorMethodTotp;
                case 1:
                  return dict.auth.twoFactorMethodEmail;
                case 3:
                  return dict.auth.twoFactorMethodYubikey;
                case 7:
                  return dict.auth.twoFactorMethodWebauthn;
                case 250:
                  return dict.auth.newDeviceOtpLabel;
                case 2:
                case 6:
                  return dict.auth.twoFactorMethodDuo;
                default:
                  return `#${p}`;
              }
            };
            const maskedEmail =
              typeof twoFactorMeta?.email === 'string' ? twoFactorMeta.email : null;
            const webauthnAvailable = Boolean(
              twoFactorMeta?.webauthn && typeof twoFactorMeta.webauthn === 'object',
            );
            const visibleMethods = twoFactorProviders.filter((p) =>
              [0, 1, 3, 7, 2, 6, 250].includes(p),
            );
            const isNewDeviceOtp = selected2faProvider === 250;
            const isNumericOtp = selected2faProvider !== 3;
            const serverHost = formatServerHost(serverUrl);

            return (
              <form onSubmit={(e) => void handleCloudSubmit(e)} className="p-6 flex flex-col gap-4">
                {/* Account identity pill */}
                <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs">
                  <span className="inline-flex items-center gap-1.5 min-w-0 font-medium text-[var(--text-primary)]">
                    <Cloud size={13} className="text-[var(--accent-primary)] shrink-0" />
                    <span className="truncate">{email.trim()}</span>
                  </span>
                  {serverHost && (
                    <span className="text-[11px] font-mono-tabular text-[var(--text-muted)] shrink-0 truncate max-w-[180px]">
                      {serverHost}
                    </span>
                  )}
                </div>

                {recoveryMode ? (
                  <div className="flex flex-col gap-3">
                    <div className="relative flex items-center">
                      <KeyRound size={14} className="absolute left-3 text-[var(--text-muted)]" />
                      <input
                        ref={recoveryInputRef}
                        id="auth-2fa-recovery"
                        type="text"
                        required
                        value={recoveryCode}
                        onChange={(e) => setRecoveryCode(e.target.value)}
                        autoComplete="off"
                        spellCheck={false}
                        placeholder={dict.auth.twoFactorRecoveryCodePlaceholder}
                        className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                      />
                    </div>
                    <p className="text-[11.5px] text-[var(--status-warning)] leading-relaxed">
                      {dict.auth.twoFactorRecoveryWarn}
                    </p>
                    <button
                      type="submit"
                      disabled={loading || !recoveryCode.trim()}
                      className="w-full py-2.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-60 text-[13.5px] font-semibold text-white flex items-center justify-center gap-2 transition-colors cursor-pointer"
                    >
                      {loading && <Loader2 size={15} className="animate-spin" />}
                      {dict.auth.twoFactorRecoverAndSignInBtn}
                    </button>
                  </div>
                ) : selected2faProvider === 7 ? (
                  <div className="flex flex-col gap-3">
                    <div className="p-4 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col items-center text-center gap-2.5">
                      <div className="w-11 h-11 rounded-full bg-[var(--accent-soft)] flex items-center justify-center text-[var(--accent-primary)]">
                        {webauthnBusy || loading ? (
                          <Loader2 size={22} className="animate-spin" />
                        ) : (
                          <Fingerprint size={22} />
                        )}
                      </div>
                      <div className="text-[13.5px] font-semibold text-[var(--text-primary)]">
                        {dict.auth.twoFactorMethodWebauthn}
                      </div>
                      <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
                        {dict.auth.twoFactorWebauthnHint}
                      </p>
                    </div>

                    <button
                      type="button"
                      disabled={loading || !webauthnAvailable}
                      onClick={() => void handleOpenWebauthn(true)}
                      className="w-full py-2.5 px-3 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-60 text-[13.5px] font-semibold text-white flex items-center justify-center gap-2 transition-colors cursor-pointer"
                    >
                      {webauthnBusy || loading ? (
                        <Loader2 size={15} className="animate-spin shrink-0" />
                      ) : (
                        <Fingerprint size={15} className="shrink-0" />
                      )}
                      <span>
                        {webauthnBusy
                          ? dict.auth.twoFactorWebauthnReopenBtn
                          : dict.auth.twoFactorWebauthnBtn}
                      </span>
                      <ExternalLink size={13} className="opacity-80 shrink-0" />
                    </button>

                    {webauthnBusy && (
                      <div className="flex items-center justify-between gap-2 text-[11.5px] text-[var(--text-secondary)] px-1">
                        <span className="truncate">{dict.auth.twoFactorWebauthnBusy}</span>
                        <button
                          type="button"
                          onClick={() => setWebauthnBusy(false)}
                          className="font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
                        >
                          {dict.auth.twoFactorWebauthnCancelBtn}
                        </button>
                      </div>
                    )}

                    {webauthnAvailable && (
                      <div className="flex flex-col gap-1.5 pt-0.5">
                        <button
                          type="button"
                          onClick={() => setWebauthnManualOpen((v) => !v)}
                          className="self-start text-[11px] text-[var(--text-muted)] hover:text-[var(--accent-primary)] cursor-pointer"
                        >
                          {dict.auth.twoFactorWebauthnManualToggle}
                        </button>
                        {webauthnManualOpen && (
                          <div className="flex flex-col gap-1.5">
                            <textarea
                              rows={2}
                              value={webauthnManualInput}
                              onChange={(e) => setWebauthnManualInput(e.target.value)}
                              placeholder={dict.auth.twoFactorWebauthnManualPlaceholder}
                              spellCheck={false}
                              className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[11.5px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none resize-none"
                            />
                            <button
                              type="button"
                              disabled={loading || !webauthnManualInput.trim()}
                              onClick={() => {
                                setError(null);
                                const parsed = parseWebauthnManualResponse(webauthnManualInput);
                                if (parsed.error) {
                                  setError(parsed.error);
                                  return;
                                }
                                if (parsed.token) {
                                  setWebauthnBusy(false);
                                  void submitWebauthnToken(parsed.token);
                                }
                              }}
                              className="self-end px-3 py-1.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-55 text-[11.5px] font-medium text-white cursor-pointer"
                            >
                              {dict.auth.twoFactorWebauthnManualSubmit}
                            </button>
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                ) : selected2faProvider === 2 || selected2faProvider === 6 ? (
                  <div className="p-3.5 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[12px] text-[var(--text-secondary)] leading-relaxed">
                    {dict.auth.twoFactorUnsupportedNotice}
                  </div>
                ) : (
                  <div className="flex flex-col gap-3">
                    {selected2faProvider === 0 && (
                      <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
                        {dict.auth.twoFactorTotpHint}
                      </p>
                    )}
                    {isNewDeviceOtp && (
                      <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
                        {dict.auth.newDeviceOtpHint}
                      </p>
                    )}
                    {selected2faProvider === 1 && (
                      <div className="flex items-center justify-between gap-2 text-[11.5px]">
                        <span className="text-[var(--text-secondary)] flex items-center gap-1.5 min-w-0 truncate">
                          <Mail size={13} className="shrink-0 text-[var(--accent-primary)]" />
                          <span className="truncate">
                            {emailSentOnce
                              ? dict.auth.twoFactorEmailSentHint
                              : maskedEmail
                                ? fmt(dict.auth.twoFactorEmailMaskedHint, { email: maskedEmail })
                                : dict.auth.twoFactorMethodEmail}
                          </span>
                        </span>
                        <button
                          type="button"
                          disabled={emailSending || emailCooldownSecs > 0}
                          onClick={() => void handleSendEmailTwoFactor()}
                          className="px-2.5 py-1 rounded-md bg-[var(--bg-card)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[11px] font-medium text-[var(--accent-primary)] disabled:opacity-50 cursor-pointer shrink-0 whitespace-nowrap"
                        >
                          {emailCooldownSecs > 0
                            ? fmt(dict.auth.twoFactorResendEmailBtn, { secs: emailCooldownSecs })
                            : dict.auth.twoFactorSendEmailBtn}
                        </button>
                      </div>
                    )}
                    {selected2faProvider === 3 && (
                      <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
                        {dict.auth.twoFactorYubikeyHint}
                      </p>
                    )}

                    <div className="relative flex items-center">
                      {!isNumericOtp && (
                        <KeyRound size={14} className="absolute left-3 text-[var(--text-muted)]" />
                      )}
                      <input
                        ref={twoFactorInputRef}
                        id="auth-2fa"
                        type="text"
                        inputMode={isNumericOtp ? 'numeric' : 'text'}
                        required
                        value={twoFactorCode}
                        onChange={(e) => {
                          const val = e.target.value;
                          setTwoFactorCode(val);
                          const trimmed = val.trim();
                          if (selected2faProvider === 0) {
                            if (!/^\d{6}$/.test(trimmed)) {
                              autoSubmittedTotpRef.current = null;
                            } else if (!loading && autoSubmittedTotpRef.current !== trimmed) {
                              autoSubmittedTotpRef.current = trimmed;
                              void submitTwoFactorCode(trimmed, 0);
                            }
                          }
                        }}
                        autoComplete="one-time-code"
                        placeholder={
                          selected2faProvider === 3
                            ? dict.auth.twoFactorYubikeyPlaceholder
                            : isNewDeviceOtp
                              ? '12345678'
                              : '123456'
                        }
                        className={`w-full py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none ${
                          isNumericOtp
                            ? 'px-3 text-center tracking-[0.25em] text-[15px] font-semibold'
                            : 'pl-9 pr-3 text-[13px]'
                        }`}
                      />
                    </div>

                    <button
                      type="submit"
                      disabled={loading || !twoFactorCode.trim()}
                      className="w-full py-2.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-60 text-[13.5px] font-semibold text-white flex items-center justify-center gap-2 transition-colors cursor-pointer"
                    >
                      {loading && <Loader2 size={15} className="animate-spin" />}
                      {dict.auth.twoFactorVerifyBtn}
                    </button>
                  </div>
                )}

                {!recoveryMode && !isNewDeviceOtp && (
                  <label className="flex items-start gap-2 text-[11.5px] text-[var(--text-secondary)] cursor-pointer select-none">
                    <input
                      type="checkbox"
                      checked={twoFactorRemember}
                      onChange={(e) => setTwoFactorRemember(e.target.checked)}
                      className="ks-checkbox mt-0.5 shrink-0"
                    />
                    <span className="leading-snug">
                      <span className="font-medium text-[var(--text-primary)]">
                        {dict.auth.twoFactorRememberLabel}
                      </span>
                      <span className="block text-[10.5px] text-[var(--text-muted)]">
                        {dict.auth.twoFactorRememberHint}
                      </span>
                    </span>
                  </label>
                )}

                {error && (
                  <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/25 text-[13px] text-[var(--status-danger)]">
                    {error}
                  </div>
                )}

                {((!recoveryMode && visibleMethods.length > 1) || !isNewDeviceOtp) && (
                  <div className="pt-3 border-t border-[var(--border-subtle)] flex flex-col gap-2">
                    {!recoveryMode && visibleMethods.length > 1 && (
                      <div className="flex flex-col gap-1.5">
                        <span className="text-[11px] font-medium text-[var(--text-muted)]">
                          {dict.auth.twoFactorOtherMethods}
                        </span>
                        <div className="flex flex-wrap gap-1.5">
                          {visibleMethods.map((p) => (
                            <button
                              key={p}
                              type="button"
                              onClick={() => {
                                setSelected2faProvider(p);
                                setTwoFactorCode('');
                                setWebauthnBusy(false);
                                setError(null);
                                autoSubmittedTotpRef.current = null;
                              }}
                              className={`px-2.5 py-1 rounded-md text-[11px] font-medium border transition-colors cursor-pointer ${
                                selected2faProvider === p
                                  ? 'bg-[var(--bg-selected)] text-[var(--accent-primary)] border-[var(--accent-primary)]/40'
                                  : 'bg-[var(--bg-card)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:bg-[var(--bg-hover)]'
                              }`}
                            >
                              {providerLabel(p)}
                            </button>
                          ))}
                        </div>
                      </div>
                    )}

                    {!isNewDeviceOtp && (
                      <button
                        type="button"
                        onClick={() => {
                          setRecoveryMode((v) => !v);
                          setError(null);
                        }}
                        className="self-start text-[11.5px] font-medium text-[var(--accent-primary)] hover:underline cursor-pointer"
                      >
                        {recoveryMode
                          ? dict.auth.twoFactorBackToCodeBtn
                          : dict.auth.twoFactorUseRecoveryBtn}
                      </button>
                    )}
                  </div>
                )}
              </form>
            );
          })()}
          </div>
        </div>
      </div>
      {customChrome && <WindowResizeHandles disabled={isMaximized} />}
    </div>
  );
}
