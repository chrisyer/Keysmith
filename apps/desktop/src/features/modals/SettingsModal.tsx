import {
  AlertTriangle,
  ArrowDownToLine,
  ArrowLeft,
  ArrowUpFromLine,
  Check,
  ChevronDown,
  ChevronRight,
  Cloud,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  FileText,
  Fingerprint,
  FolderOpen,
  GitCommitHorizontal,
  Globe,
  HardDrive,
  History,
  Info,
  Keyboard,
  KeyRound,
  Loader2,
  LogOut,
  Mail,
  Monitor,
  Moon,
  Palette,
  Plane,
  Plus,
  RefreshCw,
  RotateCcw,
  Shield,
  Sun,
  Trash2,
  UserPlus,
  X,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { KeyFileInput, type KeyFileSelection } from '../../components/KeyFileInput';
import { ImportPreviewPanel } from '../../components/ImportPreviewPanel';
import { ModalDialog } from '../../components/ModalDialog';
import { SUPPORTED_LOCALES, useI18n, type LanguageMode } from '../../i18n';
import { AboutContent } from './AboutModal';
import { syncCurrentUserDetails } from '../../services/passkey';
import {
  type ExtendedExportFormat,
  type ExtendedImportFormat,
  isLocalMode,
  tauriClient,
} from '../../services/tauriClient';
import { useSessionStore } from '../../stores/sessionStore';
import { useUiStore } from '../../stores/uiStore';
import { useVaultStore } from '../../stores/vaultStore';
import type {
  BrowserIntegrationStatus,
  ImportPreviewResult,
  ImportSummary,
  LocalSnapshotInfo,
  MaskedEmailProvider,
  PlatformCapabilities,
  SshAgentStatus,
  SshApprovalPolicy,
  GitSshSigningStatus,
  SyncMode,
} from '../../types/domain';
import {
  saveExportResult,
  readFileAsBase64,
  readFileAsText,
  tryNativePickFilePath,
} from '../../utils/files';
import { formatDateTime } from '../../utils/format';
import { formatLocalVaultError } from '../../utils/localErrors';
import { openExternalUrl } from '../../utils/opener';
import {
  DEFAULT_GLOBAL_QUICK_ACCESS_SHORTCUT,
  DEFAULT_SHORTCUTS,
  formatShortcut,
  formatShortcutMac,
  keyboardEventToCombo,
  SHORTCUT_ACTION_ORDER,
  type ShortcutActionId,
} from '../../utils/shortcuts';
import type { ThemeMode } from '../../utils/theme';

const QUICK_ACCESS_SHORTCUT_PRESETS = [
  'CommandOrControl+Shift+Space',
  'Alt+Space',
  'CommandOrControl+Alt+K',
  'CommandOrControl+Shift+K',
];

export function SettingsModal() {
  const { dict, languageMode, setLanguageMode, fmt } = useI18n();
  const open = useUiStore((s) => s.settingsOpen);
  const setSettingsOpen = useUiStore((s) => s.setSettingsOpen);
  const setConflictCopiesModalOpen = useUiStore((s) => s.setConflictCopiesModalOpen);
  const setNeedsPasswordModalOpen = useUiStore((s) => s.setNeedsPasswordModalOpen);
  const setPendingLocalAuthTarget = useUiStore((s) => s.setPendingLocalAuthTarget);
  const pendingImportFormat = useUiStore((s) => s.pendingImportFormat);
  const setPendingImportFormat = useUiStore((s) => s.setPendingImportFormat);
  const themeMode = useUiStore((s) => s.themeMode);
  const systemPrefersDark = useUiStore((s) => s.systemPrefersDark);
  const setThemeMode = useUiStore((s) => s.setThemeMode);
  const shortcuts = useUiStore((s) => s.shortcuts);
  const setShortcutAction = useUiStore((s) => s.setShortcutAction);
  const resetAllShortcuts = useUiStore((s) => s.resetAllShortcuts);
  const getFilter = useUiStore((s) => s.getFilter);
  const showToast = useUiStore((s) => s.showToast);

  const mode = useSessionStore((s) => s.mode);
  const local = useSessionStore((s) => s.local);
  const localProfiles = useSessionStore((s) => s.localProfiles);
  const savedAccounts = useSessionStore((s) => s.savedAccounts);
  const localMode = isLocalMode(mode);
  const email = useSessionStore((s) => s.email);
  const displayName = useSessionStore((s) => s.displayName);
  const serverUrl = useSessionStore((s) => s.serverUrl);
  const biometricEnabled = useSessionStore((s) => s.biometricEnabled);
  const autoLockMinutes = useSessionStore((s) => s.autoLockMinutes);
  const clipboardClearSeconds = useSessionStore((s) => s.clipboardClearSeconds);
  const kdfType = useSessionStore((s) => s.kdfType);
  const closeToTray = useSessionStore((s) => s.closeToTray);
  const lockOnSleep = useSessionStore((s) => s.lockOnSleep);
  const screenCaptureProtected = useSessionStore((s) => s.screenCaptureProtected);
  const vibrancyEnabled = useSessionStore((s) => s.vibrancyEnabled);
  const faviconEnabled = useSessionStore((s) => s.faviconEnabled);
  const quickAccessShortcut = useSessionStore((s) => s.quickAccessShortcut);
  const biometricMaxDays = useSessionStore((s) => s.biometricMaxDays);
  const launchAtLogin = useSessionStore((s) => s.launchAtLogin);
  const travelMode = useSessionStore((s) => Boolean(s.travelMode));
  const trashAutoPurgeDays = useSessionStore((s) => s.trashAutoPurgeDays ?? 30);
  const sshBiometricConfirm = useSessionStore((s) => Boolean(s.sshBiometricConfirm));
  const pinEnabled = useSessionStore((s) => Boolean(s.pinEnabled));
  const pinRequireMasterPasswordOnRestart = useSessionStore(
    (s) => s.pinRequireMasterPasswordOnRestart ?? true,
  );
  const appSettings = useSessionStore((s) => s.appSettings);

  const updatePreferences = useSessionStore((s) => s.updatePreferences);
  const enablePin = useSessionStore((s) => s.enablePin);
  const disablePin = useSessionStore((s) => s.disablePin);
  const updateAppSettings = useSessionStore((s) => s.updateAppSettings);
  const refreshSessionState = useSessionStore((s) => s.refreshSessionState);
  const updateProfile = useSessionStore((s) => s.updateProfile);
  const switchAccount = useSessionStore((s) => s.switchAccount);
  const switchLocalVault = useSessionStore((s) => s.switchLocalVault);
  const removeAccount = useSessionStore((s) => s.removeAccount);
  const refreshSavedAccounts = useSessionStore((s) => s.refreshSavedAccounts);
  const startAddingAccount = useSessionStore((s) => s.startAddingAccount);
  const logout = useSessionStore((s) => s.logout);
  const setLocalTarget = useSessionStore((s) => s.setLocalTarget);
  const changeLocalCredentials = useSessionStore((s) => s.changeLocalCredentials);
  const removeLocalProfile = useSessionStore((s) => s.removeLocalProfile);

  const vaults = useVaultStore((s) => s.vaults);
  const syncStatus = useVaultStore((s) => s.syncStatus);
  const syncNow = useVaultStore((s) => s.syncNow);
  const refreshAll = useVaultStore((s) => s.refreshAll);
  const setVaultTravelSafe = useVaultStore((s) => s.setVaultTravelSafe);

  const [tab, setTab] = useState<
    'appearance' | 'security' | 'ssh' | 'browser' | 'import_export' | 'sync' | 'shortcuts' | 'about'
  >('appearance');
  const [browserStatus, setBrowserStatus] = useState<BrowserIntegrationStatus | null>(null);
  const [browserBusy, setBrowserBusy] = useState(false);
  const [extraExtId, setExtraExtId] = useState('');
  const [copiedExtId, setCopiedExtId] = useState(false);
  const [copiedExtDir, setCopiedExtDir] = useState(false);
  const [sshStatus, setSshStatus] = useState<SshAgentStatus | null>(null);
  const [sshBusy, setSshBusy] = useState(false);
  const [sshFixBusy, setSshFixBusy] = useState(false);
  const [copiedSshSocket, setCopiedSshSocket] = useState(false);
  const [copiedSshSnippet, setCopiedSshSnippet] = useState(false);
  const [gitSigningStatus, setGitSigningStatus] = useState<GitSshSigningStatus | null>(null);
  const [selectedGitKeyId, setSelectedGitKeyId] = useState('');
  const [gitSignTags, setGitSignTags] = useState(false);
  const [gitSigningBusy, setGitSigningBusy] = useState(false);
  const [copiedGitCmd, setCopiedGitCmd] = useState(false);
  const [copiedGitPubKey, setCopiedGitPubKey] = useState(false);
  const [platformCaps, setPlatformCaps] = useState<PlatformCapabilities | null>(null);
  const [copiedPolkitCmd, setCopiedPolkitCmd] = useState(false);
  const [showAdhocFallbackOption, setShowAdhocFallbackOption] = useState(false);
  const [profileNameDraft, setProfileNameDraft] = useState(displayName);
  const contentScrollRef = useRef<HTMLDivElement>(null);

  // 'global' | ShortcutActionId | null
  const [recordingTarget, setRecordingTarget] = useState<'global' | ShortcutActionId | null>(null);
  const [shortcutFeedback, setShortcutFeedback] = useState<string | null>(null);

  const [ioMode, setIoMode] = useState<'import' | 'export'>('import');
  const [importDragActive, setImportDragActive] = useState(false);
  const [importFormat, setImportFormat] = useState<ExtendedImportFormat>('kdbx');
  const [importTargetVaultId, setImportTargetVaultId] = useState('');
  const [importFile, setImportFile] = useState<File | null>(null);
  const importFileInputRef = useRef<HTMLInputElement>(null);
  const importPassphraseRef = useRef<HTMLInputElement>(null);
  const [importPassphrase, setImportPassphrase] = useState('');
  const [importPassphraseShow, setImportPassphraseShow] = useState(false);
  const [importKdbxKeyFile, setImportKdbxKeyFile] = useState<KeyFileSelection>({ path: '' });
  const [previewingImport, setPreviewingImport] = useState(false);
  const [importPreview, setImportPreview] = useState<ImportPreviewResult | null>(null);
  const [selectedImportIndices, setSelectedImportIndices] = useState<Set<number>>(() => new Set());
  const [importError, setImportError] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);
  const [importResult, setImportResult] = useState<ImportSummary | null>(null);

  const [exportStep, setExportStep] = useState<'config' | 'verify'>('config');
  const [exportFormat, setExportFormat] = useState<ExtendedExportFormat>('keysmith');
  const [selectedExportVaultIds, setSelectedExportVaultIds] = useState<Set<string>>(() => new Set());
  const [exportVaultSelectionTouched, setExportVaultSelectionTouched] = useState(false);
  const [exportMasterPw, setExportMasterPw] = useState('');
  const [exportMasterPwShow, setExportMasterPwShow] = useState(false);
  const exportMasterPwRef = useRef<HTMLInputElement>(null);
  const [verifyKeyFile, setVerifyKeyFile] = useState<KeyFileSelection>({ path: '' });
  const [exportPassphrase, setExportPassphrase] = useState('');
  const [exportPassphraseShow, setExportPassphraseShow] = useState(false);
  const [exportKdbxKeyFile, setExportKdbxKeyFile] = useState<KeyFileSelection>({ path: '' });
  const [exportError, setExportError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  const [faviconPrivacyConfirmOpen, setFaviconPrivacyConfirmOpen] = useState(false);
  const [localTargetDraft, setLocalTargetDraft] = useState(local?.targetPath ?? '');
  const [localTargetBusy, setLocalTargetBusy] = useState(false);
  const [copiedLocalTarget, setCopiedLocalTarget] = useState(false);
  const [changeCredsOpen, setChangeCredsOpen] = useState(false);
  const [changeCredsShowPw, setChangeCredsShowPw] = useState(false);
  const [changeCredsAdvancedKdfOpen, setChangeCredsAdvancedKdfOpen] = useState(false);
  const [oldMasterPw, setOldMasterPw] = useState('');
  const [oldKeyFile, setOldKeyFile] = useState<KeyFileSelection>({ path: '' });
  const [newMasterPw, setNewMasterPw] = useState('');
  const [confirmNewMasterPw, setConfirmNewMasterPw] = useState('');
  const [newKeyFileMode, setNewKeyFileMode] = useState<'none' | 'existing'>('none');
  const [newKeyFile, setNewKeyFile] = useState<KeyFileSelection>({ path: '' });
  const [credKdfIters, setCredKdfIters] = useState(3);
  const [credKdfMemory, setCredKdfMemory] = useState(64);
  const [credKdfParallel, setCredKdfParallel] = useState(4);
  const [changeCredsBusy, setChangeCredsBusy] = useState(false);
  const [changeCredsError, setChangeCredsError] = useState<string | null>(null);

  const [snapshots, setSnapshots] = useState<LocalSnapshotInfo[]>([]);
  const [snapshotBusy, setSnapshotBusy] = useState(false);
  const [confirmRestoreSnapId, setConfirmRestoreSnapId] = useState<string | null>(null);
  const [confirmLogout, setConfirmLogout] = useState(false);
  const [confirmRemoveLocalId, setConfirmRemoveLocalId] = useState<string | null>(null);
  const [confirmRemoveCloudId, setConfirmRemoveCloudId] = useState<string | null>(null);
  const [removingCloudId, setRemovingCloudId] = useState<string | null>(null);
  const [emergencyBusy, setEmergencyBusy] = useState(false);
  const [twoFactorDeviceRemembered, setTwoFactorDeviceRemembered] = useState(false);
  const [forgetting2faDevice, setForgetting2faDevice] = useState(false);

  const [pinSetupOpen, setPinSetupOpen] = useState(false);
  const [pinDraft, setPinDraft] = useState('');
  const [pinConfirmDraft, setPinConfirmDraft] = useState('');
  const [pinShow, setPinShow] = useState(false);
  const [pinRequireRestartDraft, setPinRequireRestartDraft] = useState(true);
  const [pinBusy, setPinBusy] = useState(false);
  const [pinError, setPinError] = useState<string | null>(null);

  useEffect(() => {
    setPinSetupOpen(false);
    setPinDraft('');
    setPinConfirmDraft('');
    setPinError(null);
    setConfirmLogout(false);
    setConfirmRemoveLocalId(null);
    setConfirmRemoveCloudId(null);
    setRemovingCloudId(null);
  }, [open, tab, mode, local?.vaultId, email, serverUrl]);

  useEffect(() => {
    if (!confirmLogout) return;
    const raf = requestAnimationFrame(() => {
      const el = contentScrollRef.current;
      if (el) {
        el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' });
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [confirmLogout]);

  const [maskedProvider, setMaskedProvider] = useState<MaskedEmailProvider>('catch_all');
  const [maskedDomain, setMaskedDomain] = useState('');
  const [maskedApiKey, setMaskedApiKey] = useState('');
  const [maskedBusy, setMaskedBusy] = useState(false);
  const [equivDomainsDraft, setEquivDomainsDraft] = useState('');
  const [disabledDomainsDraft, setDisabledDomainsDraft] = useState('');

  useEffect(() => {
    setMaskedProvider(appSettings.maskedEmail?.provider ?? 'catch_all');
    setMaskedDomain(appSettings.maskedEmail?.domain ?? '');
    setMaskedApiKey(appSettings.maskedEmail?.apiKey ?? '');
    setEquivDomainsDraft(
      (appSettings.customEquivalentDomains ?? []).map((g) => g.join(', ')).join('\n'),
    );
    setDisabledDomainsDraft((appSettings.disabledAutofillDomains ?? []).join('\n'));
  }, [open, appSettings]);

  useEffect(() => {
    if (!open || tab !== 'import_export') return;
    let active = true;
    void tauriClient
      .snapshotList()
      .then((list) => {
        if (active) setSnapshots(list);
      })
      .catch(() => {
        if (active) setSnapshots([]);
      });
    return () => {
      active = false;
    };
  }, [open, tab]);

  useEffect(() => {
    if (!open || tab !== 'sync' || localMode) {
      if (!open || localMode) setTwoFactorDeviceRemembered(false);
      return;
    }
    let active = true;
    void tauriClient
      .authTwoFactorDeviceStatus()
      .then((remembered) => {
        if (active) setTwoFactorDeviceRemembered(remembered);
      })
      .catch(() => {
        if (active) setTwoFactorDeviceRemembered(false);
      });
    return () => {
      active = false;
    };
  }, [open, tab, localMode, email, serverUrl]);

  useEffect(() => {
    setProfileNameDraft(displayName);
  }, [displayName]);

  useEffect(() => {
    setLocalTargetDraft(local?.targetPath ?? '');
  }, [local?.targetPath, open]);

  useEffect(() => {
    if (open && pendingImportFormat) {
      setTab('import_export');
      setIoMode('import');
      setImportFormat(pendingImportFormat);
      setPendingImportFormat(null);
    }
  }, [open, pendingImportFormat, setPendingImportFormat]);

  useEffect(() => {
    if (
      open &&
      tab === 'import_export' &&
      ioMode === 'import' &&
      importFile &&
      !importPreview &&
      (importFormat === 'kdbx' || importFormat === 'keysmith_encrypted_json')
    ) {
      const raf = requestAnimationFrame(() => importPassphraseRef.current?.focus());
      return () => cancelAnimationFrame(raf);
    }
  }, [open, tab, ioMode, importFile, importPreview, importFormat]);

  useEffect(() => {
    if (open && tab === 'import_export' && ioMode === 'export' && exportStep === 'verify') {
      const raf = requestAnimationFrame(() => exportMasterPwRef.current?.focus());
      return () => cancelAnimationFrame(raf);
    }
  }, [open, tab, ioMode, exportStep]);

  const resetTransientImportExportState = () => {
    setImportDragActive(false);
    setImportResult(null);
    setImportPreview(null);
    setSelectedImportIndices(new Set());
    setImportFile(null);
    if (importFileInputRef.current) {
      importFileInputRef.current.value = '';
    }
    setImportPassphrase('');
    setImportPassphraseShow(false);
    setImportKdbxKeyFile({ path: '' });
    setImportError(null);
    setExportStep('config');
    setExportMasterPw('');
    setExportMasterPwShow(false);
    setVerifyKeyFile({ path: '' });
    setExportPassphrase('');
    setExportPassphraseShow(false);
    setExportKdbxKeyFile({ path: '' });
    setExportError(null);
    setExportVaultSelectionTouched(false);
    setChangeCredsShowPw(false);
    setChangeCredsAdvancedKdfOpen(false);
  };

  useEffect(() => {
    if (!open) {
      setRecordingTarget(null);
      setShortcutFeedback(null);
      setShowAdhocFallbackOption(false);
      setConfirmRestoreSnapId(null);
      setConfirmLogout(false);
      setConfirmRemoveLocalId(null);
      setFaviconPrivacyConfirmOpen(false);
      setChangeCredsOpen(false);
      setChangeCredsError(null);
      resetTransientImportExportState();
      return;
    }
    let active = true;
    void tauriClient
      .platformGetCapabilities()
      .then((caps) => {
        if (active) setPlatformCaps(caps);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [open]);

  useEffect(() => {
    resetTransientImportExportState();
    setConfirmRestoreSnapId(null);
    setConfirmLogout(false);
    setConfirmRemoveLocalId(null);
  }, [mode, local?.vaultId, email, serverUrl]);

  useEffect(() => {
    if (!open) return;
    setSelectedExportVaultIds((prev) => {
      if (!exportVaultSelectionTouched) {
        return new Set(vaults.map((v) => v.id));
      }
      const validIds = new Set(vaults.map((v) => v.id));
      const next = new Set<string>();
      for (const id of prev) {
        if (validIds.has(id)) next.add(id);
      }
      return next;
    });
  }, [open, vaults, exportVaultSelectionTouched]);

  useEffect(() => {
    setConfirmRestoreSnapId(null);
    setConfirmLogout(false);
    if (open) {
      contentScrollRef.current?.scrollTo({ top: 0 });
    }
  }, [tab, open]);

  const fallbackPlat = typeof navigator !== 'undefined' ? navigator.platform || navigator.userAgent : '';
  const resolvedOs =
    platformCaps?.os ??
    (/Win/i.test(fallbackPlat) ? 'windows' : /Linux/i.test(fallbackPlat) ? 'linux' : 'macos');
  const isMacOs = resolvedOs === 'macos';
  const isWindowsOs = resolvedOs === 'windows';
  const isLinuxOs = resolvedOs === 'linux';
  const supportsVibrancy = platformCaps?.supportsVibrancy ?? isMacOs;
  const defaultSshSocketPath = isLinuxOs
    ? '$HOME/.local/share/dev.keysmith.desktop/ssh-agent.sock'
    : isWindowsOs
      ? '\\\\.\\pipe\\keysmith-ssh-agent'
      : '~/Library/Application Support/dev.keysmith.desktop/ssh-agent.sock';
  const effectiveSshSocketPath = sshStatus?.socketPath ?? defaultSshSocketPath;
  const sshBioTitle = isWindowsOs
    ? dict.settings.sshSection.bioTitleWindows
    : isLinuxOs
      ? dict.settings.sshSection.bioTitleLinux
      : dict.settings.sshSection.bioTitleMac;
  const sshBioDesc = isWindowsOs
    ? dict.settings.sshSection.bioDescWindows
    : isLinuxOs
      ? dict.settings.sshSection.bioDescLinux
      : dict.settings.sshSection.bioDescMac;
  const polkitInstallCommand =
    'sudo install -Dm644 apps/desktop/src-tauri/resources/linux/dev.keysmith.desktop.policy /usr/share/polkit-1/actions/dev.keysmith.desktop.policy';

  useEffect(() => {
    if (!open || tab !== 'ssh') return;
    let active = true;
    void tauriClient
      .sshAgentGetStatus()
      .then((res) => {
        if (active) setSshStatus(res);
      })
      .catch(() => {
        if (active) setSshStatus(null);
      });
    void tauriClient
      .sshGitGetSigningStatus()
      .then((res) => {
        if (!active) return;
        setGitSigningStatus(res);
        setGitSignTags(res.tagGpgsign);
        setSelectedGitKeyId((prev) => {
          if (res.matchedKeyId && res.availableKeys.some((k) => k.itemId === res.matchedKeyId)) {
            return res.matchedKeyId;
          }
          if (prev && res.availableKeys.some((k) => k.itemId === prev)) {
            return prev;
          }
          return res.availableKeys[0]?.itemId ?? '';
        });
      })
      .catch(() => {
        if (active) setGitSigningStatus(null);
      });
    return () => {
      active = false;
    };
  }, [open, tab, appSettings.sshAgentEnabled, sshBiometricConfirm]);

  useEffect(() => {
    if (!open || tab !== 'browser') return;
    let active = true;
    void tauriClient
      .browserIntegrationStatus()
      .then((res) => {
        if (active) setBrowserStatus(res);
      })
      .catch(() => {
        if (active) setBrowserStatus(null);
      });
    return () => {
      active = false;
    };
  }, [open, tab]);

  useEffect(() => {
    if (!open || tab !== 'sync') return;
    void refreshSavedAccounts();
  }, [open, tab, refreshSavedAccounts]);

  const handleProfileSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await updateProfile(profileNameDraft);
    await syncCurrentUserDetails(res.rpId, res.userId, res.name, res.displayName);
    showToast({ label: dict.auth.displayName, text: res.displayName, kind: 'info' });
  };

  const applyGlobalShortcut = async (combo: string) => {
    setShortcutFeedback(null);
    try {
      await updatePreferences({ quickAccessShortcut: combo });
      showToast({
        label: dict.settings.shortcutsGlobalTitle,
        text: `${dict.settings.shortcutsUpdated}: ${formatShortcutMac(combo)}`,
        kind: 'info',
      });
    } catch (err) {
      setShortcutFeedback(err instanceof Error ? err.message : 'Failed to register shortcut');
    }
  };

  const handleShortcutKeyDown = (e: React.KeyboardEvent) => {
    if (!recordingTarget) return;
    e.preventDefault();
    e.stopPropagation();
    if (e.key === 'Escape') {
      setRecordingTarget(null);
      return;
    }

    const combo = keyboardEventToCombo(e);
    if (!combo) return;

    const target = recordingTarget;
    setRecordingTarget(null);
    setShortcutFeedback(null);

    if (target === 'global') {
      void applyGlobalShortcut(combo);
      return;
    }

    const conflictAction = SHORTCUT_ACTION_ORDER.find(
      (act) => act !== target && shortcuts[act].toLowerCase() === combo.toLowerCase(),
    );
    if (conflictAction) {
      setShortcutFeedback(
        fmt(dict.settings.shortcutsConflict, {
          other: dict.settings.shortcutsActions[conflictAction],
        }),
      );
      return;
    }

    setShortcutAction(target, combo);
    showToast({
      label: dict.settings.tabs.shortcuts,
      text: `${dict.settings.shortcutsActions[target]}: ${formatShortcutMac(combo)}`,
      kind: 'info',
    });
  };

  const hasImportKdbxKeyFile = Boolean(
    importKdbxKeyFile.path.trim() || importKdbxKeyFile.bytesBase64?.trim(),
  );

  const runPreviewImport = async (
    targetFile: File,
    targetFormat: ExtendedImportFormat,
    passphrase: string,
    keyFile: KeyFileSelection,
  ) => {
    setPreviewingImport(true);
    setImportError(null);
    setImportResult(null);
    try {
      const isBinary = targetFormat === '1pux' || targetFormat === 'kdbx';
      const data = isBinary
        ? await readFileAsBase64(targetFile)
        : await readFileAsText(targetFile);
      const hasKf = Boolean(keyFile.path.trim() || keyFile.bytesBase64?.trim());
      const preview = await tauriClient.vaultImportPreview(
        targetFormat,
        data,
        isBinary,
        targetFormat === 'keysmith_encrypted_json' || targetFormat === 'kdbx'
          ? passphrase
          : undefined,
        targetFormat === 'kdbx' && hasKf
          ? {
              importKeyFilePath: keyFile.path.trim() || undefined,
              importKeyFileBytesBase64: keyFile.bytesBase64 || undefined,
            }
          : undefined,
      );
      setImportPreview(preview);
      setSelectedImportIndices(new Set(preview.items.map((i) => i.index)));
    } catch (err) {
      const msg = formatLocalVaultError(err, dict);
      setImportError(msg);
      showToast({
        label: dict.settings.tabs.import_export,
        text: msg,
        kind: 'warning',
      });
    } finally {
      setPreviewingImport(false);
    }
  };

  const processSelectedImportFile = async (file: File) => {
    setImportFile(file);
    setImportPreview(null);
    setSelectedImportIndices(new Set());
    setImportError(null);
    setImportResult(null);
    setImportPassphrase('');
    setImportPassphraseShow(false);
    setImportKdbxKeyFile({ path: '' });

    const lower = file.name.toLowerCase();
    let detectedFormat: ExtendedImportFormat = importFormat;
    if (lower.endsWith('.kdbx')) {
      detectedFormat = 'kdbx';
    } else if (lower.endsWith('.1pux')) {
      detectedFormat = '1pux';
    } else if (lower.endsWith('.json')) {
      try {
        const text = await readFileAsText(file);
        const parsed = JSON.parse(text) as { schema?: unknown } | null;
        detectedFormat =
          parsed?.schema === 'keysmith.export.v1'
            ? 'keysmith_encrypted_json'
            : 'bitwarden_json';
      } catch {
        detectedFormat = 'bitwarden_json';
      }
    } else if (lower.endsWith('.csv')) {
      try {
        const text = await readFileAsText(file);
        const firstLine = (text.split(/\r?\n/, 1)[0] ?? '').trim().toLowerCase();
        detectedFormat = firstLine.startsWith('folder,favorite,type,name')
          ? 'bitwarden_csv'
          : 'chrome_csv';
      } catch {
        detectedFormat = 'chrome_csv';
      }
    }

    setImportFormat(detectedFormat);
    if (detectedFormat !== 'kdbx' && detectedFormat !== 'keysmith_encrypted_json') {
      await runPreviewImport(file, detectedFormat, '', { path: '' });
    }
  };

  const handleSelectImportSource = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    void processSelectedImportFile(file);
  };

  const handlePreviewImport = async () => {
    if (!importFile) return;
    await runPreviewImport(importFile, importFormat, importPassphrase, importKdbxKeyFile);
  };

  const handleExecuteImport = async (useSelectedIndices: boolean) => {
    if (!importFile) return;
    setImporting(true);
    setImportError(null);
    setImportResult(null);
    try {
      const isBinary = importFormat === '1pux' || importFormat === 'kdbx';
      const data = isBinary ? await readFileAsBase64(importFile) : await readFileAsText(importFile);
      const summary = await tauriClient.vaultImport(
        importFormat,
        data,
        isBinary,
        importTargetVaultId || null,
        importFormat === 'keysmith_encrypted_json' || importFormat === 'kdbx'
          ? importPassphrase
          : undefined,
        {
          ...(importFormat === 'kdbx' && hasImportKdbxKeyFile
            ? {
                importKeyFilePath: importKdbxKeyFile.path.trim() || undefined,
                importKeyFileBytesBase64: importKdbxKeyFile.bytesBase64 || undefined,
              }
            : {}),
          ...(useSelectedIndices ? { selectedIndices: Array.from(selectedImportIndices) } : {}),
        },
      );
      setImportResult(summary);
      setImportFile(null);
      setImportPreview(null);
      setSelectedImportIndices(new Set());
      setImportPassphrase('');
      setImportKdbxKeyFile({ path: '' });
      await refreshAll(getFilter());
      showToast({
        label: dict.settings.tabs.import_export,
        text: fmt(dict.settings.importSummary, {
          vaults: summary.importedVaults,
          items: summary.importedItems,
          skipped: summary.skippedItems,
        }),
        kind: 'info',
      });
    } catch (err) {
      const msg = formatLocalVaultError(err, dict);
      setImportError(msg);
      showToast({
        label: dict.settings.tabs.import_export,
        text: msg,
        kind: 'warning',
      });
    } finally {
      setImporting(false);
    }
  };

  const handleExportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setExportError(null);
    if (selectedExportVaultIds.size === 0) {
      const msg = dict.settings.exportNoVaultSelectedErr;
      setExportError(msg);
      showToast({ label: dict.settings.tabs.import_export, text: msg, kind: 'warning' });
      return;
    }
    if (!exportMasterPw) return;
    setExporting(true);
    try {
      const vaultIds =
        selectedExportVaultIds.size === vaults.length
          ? undefined
          : Array.from(selectedExportVaultIds);
      const result = await tauriClient.vaultExport(
        exportFormat,
        exportMasterPw,
        exportFormat === 'keysmith' ||
        exportFormat === 'keysmith_encrypted_json' ||
        exportFormat === 'kdbx'
          ? exportPassphrase || undefined
          : undefined,
        {
          vaultIds,
          verifyKeyFilePath:
            localMode && local?.requiresKeyFile ? verifyKeyFile.path.trim() || undefined : undefined,
          verifyKeyFileBytesBase64:
            localMode && local?.requiresKeyFile ? verifyKeyFile.bytesBase64 || undefined : undefined,
          exportKeyFilePath:
            exportFormat === 'kdbx' || exportFormat === 'keysmith'
              ? exportKdbxKeyFile.path.trim() || undefined
              : undefined,
          exportKeyFileBytesBase64:
            exportFormat === 'kdbx' || exportFormat === 'keysmith'
              ? exportKdbxKeyFile.bytesBase64 || undefined
              : undefined,
        },
      );
      const isBinaryExport = exportFormat === 'kdbx' || exportFormat === 'keysmith';
      const saved = await saveExportResult(result, {
        mimeType:
          exportFormat === 'csv'
            ? 'text/csv;charset=utf-8'
            : isBinaryExport
              ? 'application/octet-stream'
              : 'application/json;charset=utf-8',
        isBase64: isBinaryExport,
        title: dict.settings.exportBtn,
        extensions:
          exportFormat === 'keysmith'
            ? ['keysmith']
            : exportFormat === 'kdbx'
              ? ['kdbx']
              : exportFormat === 'csv'
                ? ['csv']
                : ['json'],
      });
      if (!saved.saved) return;
      setExportStep('config');
      setExportMasterPw('');
      setVerifyKeyFile({ path: '' });
      setExportPassphrase('');
      setExportKdbxKeyFile({ path: '' });
      showToast({
        label: dict.settings.tabs.import_export,
        text: saved.path ?? result.fileName,
        kind: 'info',
      });
    } catch (err) {
      const msg = formatLocalVaultError(err, dict);
      setExportError(msg);
      showToast({
        label: dict.settings.tabs.import_export,
        text: msg,
        kind: 'warning',
      });
    } finally {
      setExporting(false);
    }
  };

  const themeOptions: Array<{ id: ThemeMode; label: string; icon: typeof Monitor }> = [
    {
      id: 'system',
      label: fmt(dict.settings.themeSystem, {
        mode: systemPrefersDark ? dict.settings.themeSystemDark : dict.settings.themeSystemLight,
      }),
      icon: Monitor,
    },
    { id: 'light', label: dict.settings.themeLight, icon: Sun },
    { id: 'dark', label: dict.settings.themeDark, icon: Moon },
  ];

  const langOptions: Array<{ id: LanguageMode; label: string }> = [
    { id: 'system', label: dict.settings.languageSystem },
    ...SUPPORTED_LOCALES.map((loc) => ({ id: loc.id, label: loc.label })),
  ];

  return (
    <ModalDialog
      open={open}
      onClose={() => setSettingsOpen(false)}
      onEscapeIntercept={() => {
        if (confirmRestoreSnapId !== null) {
          setConfirmRestoreSnapId(null);
          return true;
        }
        if (confirmRemoveLocalId !== null) {
          setConfirmRemoveLocalId(null);
          return true;
        }
        if (confirmRemoveCloudId !== null) {
          setConfirmRemoveCloudId(null);
          return true;
        }
        if (confirmLogout) {
          setConfirmLogout(false);
          return true;
        }
        if (faviconPrivacyConfirmOpen) {
          setFaviconPrivacyConfirmOpen(false);
          return true;
        }
        if (changeCredsOpen) {
          setChangeCredsOpen(false);
          return true;
        }
        return false;
      }}
      ariaLabelledBy="settings-title"
      closedBy="any"
      className="rounded-xl w-[min(740px,94vw)] shadow-2xl"
    >
      <div className="flex flex-col h-[min(660px,calc(100dvh-48px))] max-h-[calc(100dvh-48px)] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[var(--border-subtle)] flex items-center justify-between shrink-0">
          <h1 id="settings-title" className="text-base font-semibold text-[var(--text-primary)]">
            {dict.settings.title}
          </h1>
          <button
            type="button"
            onClick={() => setSettingsOpen(false)}
            aria-label={dict.common.close}
            className="p-2 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <X size={17} />
          </button>
        </div>

        <div className="flex flex-1 min-h-0 overflow-hidden">
          <nav className="w-48 shrink-0 border-r border-[var(--border-subtle)] bg-[var(--bg-sidebar)] p-2.5 flex flex-col gap-0.5 overflow-y-auto ks-scroll">
            {(
              [
                { id: 'appearance', label: dict.settings.tabs.appearance, icon: Palette },
                { id: 'security', label: dict.settings.tabs.security, icon: Shield },
                { id: 'ssh', label: dict.settings.tabs.ssh, icon: KeyRound },
                { id: 'browser', label: dict.settings.tabs.browser, icon: Globe },
                { id: 'import_export', label: dict.settings.tabs.import_export, icon: ArrowDownToLine },
                { id: 'sync', label: dict.settings.tabs.sync, icon: RefreshCw },
                { id: 'shortcuts', label: dict.settings.tabs.shortcuts, icon: Keyboard },
                { id: 'about', label: dict.settings.tabs.about, icon: Info },
              ] as const
            ).map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setTab(item.id)}
                  className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-[13px] font-medium text-left cursor-pointer ${
                    tab === item.id
                      ? 'bg-[var(--bg-selected)] text-[var(--accent-primary)]'
                      : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  <Icon size={15} />
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div ref={contentScrollRef} className="flex-1 min-h-0 overflow-y-auto ks-scroll p-5 pb-8">
            {tab === 'appearance' && (
              <div className="flex flex-col gap-5 text-[13px]">
                <div>
                  <h2 className="text-sm font-semibold text-[var(--text-primary)] mb-2">
                    {dict.settings.languageLabel}
                  </h2>
                  <div className="relative flex items-center">
                    <Globe size={15} className="absolute left-3 text-[var(--text-muted)] pointer-events-none z-10" />
                    <select
                      aria-label={dict.settings.languageLabel}
                      value={languageMode}
                      onChange={(e) => setLanguageMode(e.target.value as LanguageMode)}
                      className="ks-select w-full !pl-9 font-medium"
                    >
                      {langOptions.map((opt) => (
                        <option key={opt.id} value={opt.id}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                <div>
                  <h2 className="text-sm font-semibold text-[var(--text-primary)] mb-2">
                    {dict.settings.themeTitle}
                  </h2>
                  <div className="grid grid-cols-3 gap-2">
                    {themeOptions.map((opt) => {
                      const Icon = opt.icon;
                      const active = themeMode === opt.id;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          onClick={() => setThemeMode(opt.id)}
                          className={`p-3 rounded-lg border text-center flex flex-col items-center gap-1.5 cursor-pointer transition-colors ${
                            active
                              ? 'bg-[var(--bg-selected)] border-[var(--accent-primary)] text-[var(--accent-primary)]'
                              : 'bg-[var(--bg-card)] border-[var(--border-subtle)] text-[var(--text-secondary)] hover:border-[var(--border-strong)]'
                          }`}
                        >
                          <Icon size={17} />
                          <span className="text-[13px] font-medium text-[var(--text-primary)] truncate max-w-full">
                            {opt.label}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="pt-3 border-t border-[var(--border-subtle)] flex flex-col gap-2.5">
                  {supportsVibrancy && (
                    <label className="flex items-center justify-between gap-4 p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] cursor-pointer">
                      <div>
                        <div className="font-medium text-[var(--text-primary)]">{dict.settings.vibrancy}</div>
                        <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.vibrancyDesc}</div>
                      </div>
                      <input
                        type="checkbox"
                        checked={vibrancyEnabled}
                        onChange={(e) => void updatePreferences({ vibrancyEnabled: e.target.checked })}
                        className="ks-checkbox"
                      />
                    </label>
                  )}

                  <div className="rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
                    <label className="flex items-center justify-between gap-4 p-3.5 cursor-pointer">
                      <div>
                        <div className="font-medium text-[var(--text-primary)]">{dict.settings.favicon}</div>
                        <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.faviconDesc}</div>
                      </div>
                      <input
                        type="checkbox"
                        checked={faviconEnabled}
                        onChange={(e) => {
                          const next = e.target.checked;
                          if (localMode && next && !faviconEnabled) {
                            setFaviconPrivacyConfirmOpen(true);
                            return;
                          }
                          setFaviconPrivacyConfirmOpen(false);
                          void updatePreferences({ faviconEnabled: next });
                        }}
                        className="ks-checkbox"
                      />
                    </label>
                    {localMode && faviconPrivacyConfirmOpen && !faviconEnabled && (
                      <div className="p-3.5 border-t border-amber-500/30 bg-amber-500/10 flex flex-col gap-2.5 text-xs text-amber-800 dark:text-amber-300">
                        <div className="flex items-start gap-2">
                          <AlertTriangle size={15} className="shrink-0 mt-0.5" />
                          <div>
                            <div className="font-semibold">{dict.localVault.faviconPrivacyWarningTitle}</div>
                            <div className="mt-0.5 leading-relaxed">{dict.localVault.faviconPrivacyWarningDesc}</div>
                          </div>
                        </div>
                        <div className="flex items-center justify-end gap-2">
                          <button
                            type="button"
                            onClick={() => setFaviconPrivacyConfirmOpen(false)}
                            className="px-2.5 py-1 rounded-md border border-amber-500/35 hover:bg-amber-500/15 font-medium cursor-pointer"
                          >
                            {dict.common.cancel}
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setFaviconPrivacyConfirmOpen(false);
                              void updatePreferences({ faviconEnabled: true });
                            }}
                            className="px-3 py-1 rounded-md bg-amber-600 hover:bg-amber-700 text-white font-medium cursor-pointer"
                          >
                            {dict.localVault.faviconPrivacyConfirmBtn}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            )}

            {tab === 'security' && (() => {
              const bioTitle = isWindowsOs
                ? dict.settings.windowsHello
                : isLinuxOs
                  ? dict.settings.linuxBio
                  : dict.settings.touchId;
              const bioDesc = isWindowsOs
                ? dict.settings.windowsHelloDesc
                : isLinuxOs
                  ? dict.settings.linuxBioDesc
                  : dict.settings.touchIdDesc;
              return (
              <div className="flex flex-col gap-2.5 text-[13px]">
                <div className="rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
                  <label className="flex items-center justify-between gap-4 p-3.5 cursor-pointer">
                    <div>
                      <div className="font-medium text-[var(--text-primary)]">{bioTitle}</div>
                      <div className="text-xs text-[var(--text-secondary)] mt-0.5">{bioDesc}</div>
                    </div>
                    <input
                      type="checkbox"
                      checked={biometricEnabled}
                      onChange={async (e) => {
                        const next = e.target.checked;
                        try {
                          await updatePreferences({ biometricEnabled: next });
                          setShowAdhocFallbackOption(false);
                        } catch (err) {
                          const msg = err instanceof Error ? err.message : String(err);
                          if (next && (msg.includes('-34018') || msg.includes('Login Keychain'))) {
                            setShowAdhocFallbackOption(true);
                          }
                          showToast({
                            label: bioTitle,
                            text: msg,
                            kind: 'warning',
                          });
                        }
                      }}
                      className="ks-checkbox shrink-0"
                      aria-label={bioTitle}
                    />
                  </label>

                  {isMacOs && (biometricEnabled || showAdhocFallbackOption) && (
                    <label className="flex items-center justify-between gap-4 pl-6 pr-3.5 py-3 border-t border-[var(--border-subtle)] bg-[var(--bg-detail)]/40 cursor-pointer">
                      <div>
                        <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
                          {dict.settings.macosLoginKeychainFallback}
                        </div>
                        <div className="text-xs text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                          {dict.settings.macosLoginKeychainFallbackDesc}
                        </div>
                      </div>
                      <input
                        type="checkbox"
                        checked={Boolean(appSettings.macosLoginKeychainFallback)}
                        onChange={async (e) => {
                          const enabled = e.target.checked;
                          try {
                            await updateAppSettings({ macosLoginKeychainFallback: enabled });
                            if (enabled) {
                              if (!biometricEnabled) {
                                await updatePreferences({ biometricEnabled: true });
                              }
                              setShowAdhocFallbackOption(false);
                            } else {
                              await refreshSessionState();
                              setShowAdhocFallbackOption(false);
                            }
                          } catch (err) {
                            showToast({
                              label: dict.settings.macosLoginKeychainFallback,
                              text: err instanceof Error ? err.message : String(err),
                              kind: 'warning',
                            });
                          }
                        }}
                        className="ks-checkbox shrink-0"
                        aria-label={dict.settings.macosLoginKeychainFallback}
                      />
                    </label>
                  )}

                  {biometricEnabled && (
                    <label className="flex items-center justify-between gap-4 pl-6 pr-3.5 py-3 border-t border-[var(--border-subtle)] bg-[var(--bg-detail)]/40">
                      <div>
                        <div className="text-[12.5px] font-medium text-[var(--text-primary)]">
                          {dict.settings.biometricMaxDays}
                        </div>
                        <div className="text-xs text-[var(--text-secondary)] mt-0.5">
                          {dict.settings.biometricMaxDaysDesc}
                        </div>
                      </div>
                      <select
                        value={biometricMaxDays}
                        onChange={(e) => void updatePreferences({ biometricMaxDays: Number(e.target.value) })}
                        className="ks-select min-w-[128px] shrink-0"
                      >
                        <option value={0}>{dict.settings.daysNever}</option>
                        <option value={1}>{dict.settings.days1}</option>
                        <option value={7}>{dict.settings.days7}</option>
                        <option value={30}>{dict.settings.days30}</option>
                      </select>
                    </label>
                  )}
                </div>

                {isLinuxOs && platformCaps && !platformCaps.polkitPolicyInstalled && (
                  <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-[var(--text-primary)] flex flex-col gap-2">
                    <p className="text-amber-700 dark:text-amber-300 leading-relaxed">
                      {dict.settings.polkitPolicyMissingHint}
                    </p>
                    <div className="flex items-center gap-2">
                      <code
                        title={polkitInstallCommand}
                        className="flex-1 min-w-0 font-mono-tabular text-[11px] px-2.5 py-1.5 rounded bg-[var(--bg-detail)] border border-[var(--border-subtle)] whitespace-pre-wrap break-normal overflow-x-auto ks-scroll select-all"
                      >
                        {polkitInstallCommand}
                      </code>
                      <button
                        type="button"
                        onClick={() => {
                          void tauriClient.clipboardCopySecret(polkitInstallCommand, 'Polkit policy', false);
                          setCopiedPolkitCmd(true);
                          setTimeout(() => setCopiedPolkitCmd(false), 1500);
                        }}
                        aria-label={dict.common.copy}
                        className="p-1.5 rounded-md hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] cursor-pointer shrink-0"
                      >
                        {copiedPolkitCmd ? (
                          <Check size={13} className="text-[var(--status-success)]" />
                        ) : (
                          <Copy size={13} />
                        )}
                      </button>
                    </div>
                  </div>
                )}

                {/* PIN Unlock */}
                <div className="rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
                  <div className="flex items-center justify-between gap-4 p-3.5">
                    <div className="min-w-0">
                      <div className="font-medium text-[var(--text-primary)]">{dict.settings.pinUnlock}</div>
                      <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.pinUnlockDesc}</div>
                      {pinEnabled && !pinSetupOpen && (
                        <div className="text-[11px] text-[var(--accent-primary)] mt-1">
                          {pinRequireMasterPasswordOnRestart
                            ? dict.settings.pinStatusRestartMaster
                            : dict.settings.pinStatusPersistent}
                        </div>
                      )}
                    </div>
                    <div className="flex items-center gap-2.5 shrink-0">
                      {pinEnabled && !pinSetupOpen && (
                        <button
                          type="button"
                          onClick={() => {
                            setPinDraft('');
                            setPinConfirmDraft('');
                            setPinError(null);
                            setPinRequireRestartDraft(pinRequireMasterPasswordOnRestart);
                            setPinSetupOpen(true);
                          }}
                          className="px-2.5 py-1 rounded-md border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-xs font-medium text-[var(--text-primary)] cursor-pointer"
                        >
                          {dict.settings.pinChangeBtn}
                        </button>
                      )}
                      <input
                        type="checkbox"
                        checked={pinEnabled || pinSetupOpen}
                        disabled={pinBusy}
                        onChange={async (e) => {
                          const next = e.target.checked;
                          if (next) {
                            setPinDraft('');
                            setPinConfirmDraft('');
                            setPinError(null);
                            setPinRequireRestartDraft(true);
                            setPinSetupOpen(true);
                            return;
                          }
                          if (pinSetupOpen && !pinEnabled) {
                            setPinSetupOpen(false);
                            setPinDraft('');
                            setPinConfirmDraft('');
                            setPinError(null);
                            return;
                          }
                          setPinBusy(true);
                          try {
                            await disablePin();
                            setPinSetupOpen(false);
                            showToast({
                              label: dict.settings.pinUnlock,
                              text: dict.settings.pinDisabledToast,
                              kind: 'info',
                            });
                          } catch (err) {
                            showToast({
                              label: dict.settings.pinUnlock,
                              text: err instanceof Error ? err.message : String(err),
                              kind: 'warning',
                            });
                          } finally {
                            setPinBusy(false);
                          }
                        }}
                        className="ks-checkbox shrink-0"
                        aria-label={dict.settings.pinUnlock}
                      />
                    </div>
                  </div>

                  {pinSetupOpen && (
                    <div className="px-3.5 pb-3.5 pt-3 border-t border-[var(--border-subtle)] bg-[var(--bg-detail)]/40 flex flex-col gap-2.5">
                      <div className="grid grid-cols-2 gap-2.5">
                        <label className="flex flex-col gap-1">
                          <span className="text-xs font-medium text-[var(--text-secondary)]">
                            {dict.settings.pinInputLabel}
                          </span>
                          <div className="relative flex items-center">
                            <input
                              type={pinShow ? 'text' : 'password'}
                              value={pinDraft}
                              onChange={(e) => {
                                setPinDraft(e.target.value);
                                setPinError(null);
                              }}
                              autoComplete="off"
                              placeholder={dict.settings.pinInputPlaceholder}
                              className="ks-input w-full pr-8 font-mono-tabular border-[var(--border-strong)]"
                            />
                            <button
                              type="button"
                              onClick={() => setPinShow((v) => !v)}
                              aria-label={pinShow ? dict.common.hide : dict.common.show}
                              className="absolute right-2 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                            >
                              {pinShow ? <EyeOff size={13} /> : <Eye size={13} />}
                            </button>
                          </div>
                        </label>
                        <label className="flex flex-col gap-1">
                          <span className="text-xs font-medium text-[var(--text-secondary)]">
                            {dict.settings.pinConfirmLabel}
                          </span>
                          <input
                            type={pinShow ? 'text' : 'password'}
                            value={pinConfirmDraft}
                            onChange={(e) => {
                              setPinConfirmDraft(e.target.value);
                              setPinError(null);
                            }}
                            autoComplete="off"
                            placeholder={dict.settings.pinConfirmPlaceholder}
                            className="ks-input w-full font-mono-tabular border-[var(--border-strong)]"
                          />
                        </label>
                      </div>

                      <label className="flex items-start gap-2 cursor-pointer pt-0.5">
                        <input
                          type="checkbox"
                          checked={pinRequireRestartDraft}
                          onChange={(e) => setPinRequireRestartDraft(e.target.checked)}
                          className="ks-checkbox mt-0.5 shrink-0"
                        />
                        <div className="text-xs">
                          <div className="font-medium text-[var(--text-primary)]">
                            {dict.settings.pinRequireMasterOnRestart}
                          </div>
                          <div className="text-[var(--text-muted)] mt-0.5 leading-snug">
                            {dict.settings.pinRequireMasterOnRestartDesc}
                          </div>
                        </div>
                      </label>

                      {pinError && (
                        <p className="text-xs text-[var(--status-danger)]">{pinError}</p>
                      )}

                      <div className="flex items-center justify-end gap-2 pt-1">
                        <button
                          type="button"
                          disabled={pinBusy}
                          onClick={() => {
                            setPinSetupOpen(false);
                            setPinDraft('');
                            setPinConfirmDraft('');
                            setPinError(null);
                          }}
                          className="px-3 py-1.5 rounded-md border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-xs font-medium text-[var(--text-secondary)] cursor-pointer"
                        >
                          {dict.common.cancel}
                        </button>
                        <button
                          type="button"
                          disabled={pinBusy || !pinDraft || !pinConfirmDraft}
                          onClick={async () => {
                            if (pinDraft.trim().length < 4) {
                              setPinError(dict.settings.pinTooShortError);
                              return;
                            }
                            if (pinDraft !== pinConfirmDraft) {
                              setPinError(dict.settings.pinMismatchError);
                              return;
                            }
                            setPinBusy(true);
                            setPinError(null);
                            try {
                              await enablePin(pinDraft, pinRequireRestartDraft);
                              setPinSetupOpen(false);
                              setPinDraft('');
                              setPinConfirmDraft('');
                              showToast({
                                label: dict.settings.pinUnlock,
                                text: dict.settings.pinEnabledToast,
                                kind: 'info',
                              });
                            } catch (err) {
                              setPinError(err instanceof Error ? err.message : String(err));
                            } finally {
                              setPinBusy(false);
                            }
                          }}
                          className="px-3 py-1.5 rounded-md bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-50 text-xs font-semibold text-white cursor-pointer"
                        >
                          {pinBusy ? dict.settings.pinSavingBtn : dict.settings.pinSaveBtn}
                        </button>
                      </div>
                    </div>
                  )}
                </div>

                <label className="flex items-center justify-between gap-4 p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)]">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">{dict.settings.autoLock}</div>
                    <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.autoLockDesc}</div>
                  </div>
                  <select
                    value={autoLockMinutes}
                    onChange={(e) => void updatePreferences({ autoLockMinutes: Number(e.target.value) })}
                    className="ks-select min-w-[128px] shrink-0"
                  >
                    <option value={1}>{dict.settings.mins1}</option>
                    <option value={5}>{dict.settings.mins5}</option>
                    <option value={15}>{dict.settings.mins15}</option>
                    <option value={30}>{dict.settings.mins30}</option>
                    <option value={60}>{dict.settings.mins60}</option>
                    <option value={0}>{dict.settings.never}</option>
                  </select>
                </label>

                <label className="flex items-center justify-between gap-4 p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)]">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">{dict.settings.clipboardClear}</div>
                    <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.clipboardClearDesc}</div>
                  </div>
                  <select
                    value={clipboardClearSeconds}
                    onChange={(e) => void updatePreferences({ clipboardClearSeconds: Number(e.target.value) })}
                    className="ks-select min-w-[128px] shrink-0"
                  >
                    <option value={10}>{dict.settings.secs10}</option>
                    <option value={20}>{dict.settings.secs20}</option>
                    <option value={30}>{dict.settings.secs30}</option>
                    <option value={60}>{dict.settings.secs60}</option>
                    <option value={0}>{dict.settings.never}</option>
                  </select>
                </label>

                <label className="flex items-center justify-between gap-4 p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] cursor-pointer">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">{dict.settings.lockOnSleep}</div>
                    <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.lockOnSleepDesc}</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={lockOnSleep}
                    onChange={(e) => void updatePreferences({ lockOnSleep: e.target.checked })}
                    className="ks-checkbox"
                  />
                </label>

                <label className="flex items-center justify-between gap-4 p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] cursor-pointer">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">
                      {isMacOs ? dict.settings.closeToTray : dict.settings.closeToTraySystem}
                    </div>
                    <div className="text-xs text-[var(--text-secondary)] mt-0.5">
                      {fmt(isMacOs ? dict.settings.closeToTrayDesc : dict.settings.closeToTraySystemDesc, {
                        shortcut: formatShortcut('CommandOrControl+Q'),
                      })}
                    </div>
                  </div>
                  <input
                    type="checkbox"
                    checked={closeToTray}
                    onChange={(e) => void updatePreferences({ closeToTray: e.target.checked })}
                    className="ks-checkbox"
                  />
                </label>

                {isLinuxOs && platformCaps && !platformCaps.hasTrayHost && (
                  <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-700 dark:text-amber-300 leading-relaxed">
                    {dict.settings.noTrayHostHint}
                  </div>
                )}

                <label className="flex items-center justify-between gap-4 p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] cursor-pointer">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">{dict.settings.captureProtect}</div>
                    <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.captureProtectDesc}</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={screenCaptureProtected}
                    onChange={(e) => void updatePreferences({ screenCaptureProtected: e.target.checked })}
                    className="ks-checkbox"
                  />
                </label>

                <label className="flex items-center justify-between gap-4 p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] cursor-pointer">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">{dict.settings.launchAtLogin}</div>
                    <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.launchAtLoginDesc}</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={launchAtLogin}
                    onChange={(e) => void updatePreferences({ launchAtLogin: e.target.checked })}
                    className="ks-checkbox"
                  />
                </label>

                <label className="flex items-center justify-between gap-4 p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)]">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">{dict.settings.trashPurgeTitle}</div>
                    <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.trashPurgeDesc}</div>
                  </div>
                  <select
                    value={trashAutoPurgeDays}
                    onChange={(e) => void updatePreferences({ trashAutoPurgeDays: Number(e.target.value) })}
                    className="ks-select min-w-[128px] shrink-0"
                  >
                    <option value={0}>{dict.settings.never}</option>
                    <option value={7}>{dict.settings.days7}</option>
                    <option value={30}>{dict.settings.days30}</option>
                    <option value={90}>{dict.settings.days90}</option>
                  </select>
                </label>

                {/* Travel Mode */}
                <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3">
                  <label className="flex items-center justify-between gap-4 cursor-pointer">
                    <div className="flex items-start gap-2.5">
                      <Plane size={16} className="text-[var(--accent-primary)] shrink-0 mt-0.5" />
                      <div>
                        <div className="font-medium text-[var(--text-primary)]">{dict.settings.travelModeTitle}</div>
                        <div className="text-xs text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                          {localMode ? dict.localVault.travelModeLocalDesc : dict.settings.travelModeDesc}
                        </div>
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      checked={travelMode}
                      onChange={async (e) => {
                        const nextVal = e.target.checked;
                        try {
                          await updatePreferences({ travelMode: nextVal });
                          await refreshAll(getFilter());
                          showToast({
                            label: dict.settings.travelModeTitle,
                            text: nextVal ? dict.sidebar.travelModeActive : dict.common.restore,
                            kind: nextVal ? 'warning' : 'info',
                          });
                        } catch (err) {
                          showToast({
                            label: dict.settings.travelModeTitle,
                            text: err instanceof Error ? err.message : String(err),
                            kind: 'warning',
                          });
                        }
                      }}
                      className="ks-checkbox"
                    />
                  </label>

                  {vaults.filter((v) => !v.isOrganization).length > 0 && (
                    <div className="pt-2.5 border-t border-[var(--border-subtle)] flex flex-col gap-1.5">
                      <div className="text-xs font-medium text-[var(--text-secondary)]">
                        {dict.settings.travelSafeVaultsTitle}
                      </div>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5">
                        {vaults
                          .filter((v) => !v.isOrganization)
                          .map((v) => (
                            <label
                              key={v.id}
                              className="px-2.5 py-1.5 rounded-md bg-[var(--bg-detail)] border border-[var(--border-subtle)] flex items-center justify-between gap-2 text-xs cursor-pointer"
                            >
                              <span className="inline-flex items-center gap-1.5 truncate text-[var(--text-primary)]">
                                <span
                                  className="w-2 h-2 rounded-full shrink-0"
                                  style={{ backgroundColor: v.color }}
                                />
                                <span className="truncate">{v.name}</span>
                              </span>
                              <input
                                type="checkbox"
                                checked={Boolean(v.travelSafe)}
                                onChange={async (e) => {
                                  try {
                                    await setVaultTravelSafe(v.id, e.target.checked, getFilter());
                                  } catch (err) {
                                    showToast({
                                      label: dict.settings.travelModeTitle,
                                      text: err instanceof Error ? err.message : String(err),
                                      kind: 'warning',
                                    });
                                  }
                                }}
                                title={dict.settings.travelSafeToggle}
                                className="ks-checkbox"
                              />
                            </label>
                          ))}
                      </div>
                    </div>
                  )}
                </div>

                {/* Emergency Kit PDF */}
                <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="flex items-start gap-2.5">
                    <FileText size={16} className="text-[var(--accent-primary)] shrink-0 mt-0.5" />
                    <div>
                      <div className="font-medium text-[var(--text-primary)]">{dict.settings.emergencyKitTitle}</div>
                      <div className="text-xs text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                        {localMode ? dict.localVault.emergencyKitLocalDesc : dict.settings.emergencyKitDesc}
                      </div>
                    </div>
                  </div>
                  <button
                    type="button"
                    disabled={emergencyBusy}
                    onClick={async () => {
                      setEmergencyBusy(true);
                      try {
                        const res = localMode
                          ? await tauriClient.localVaultExportEmergencyKit()
                          : await tauriClient.vaultExportEmergencyKit();
                        const saved = await saveExportResult(res, {
                          mimeType: 'application/pdf',
                          isBase64: true,
                          title: dict.settings.emergencyKitTitle,
                          extensions: ['pdf'],
                        });
                        if (!saved.saved) return;
                        showToast({
                          label: dict.settings.emergencyKitTitle,
                          text: saved.path ?? res.fileName,
                          kind: 'info',
                        });
                      } catch (err) {
                        showToast({
                          label: dict.settings.emergencyKitTitle,
                          text: err instanceof Error ? err.message : String(err),
                          kind: 'warning',
                        });
                      } finally {
                        setEmergencyBusy(false);
                      }
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                  >
                    <ArrowUpFromLine size={13} />
                    {dict.settings.emergencyKitBtn}
                  </button>
                </div>
              </div>
              );
            })()}

            {tab === 'ssh' && (
              <div className="flex flex-col gap-3.5 text-[13px]">
                {/* 1. SSH Agent Service Toggle + Live Status + Socket Path */}
                <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3">
                  <label className="flex items-start justify-between gap-4 cursor-pointer">
                    <div className="flex items-start gap-2.5 min-w-0">
                      <KeyRound size={16} className="text-[var(--accent-primary)] shrink-0 mt-0.5" />
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-[var(--text-primary)]">
                            {dict.settings.sshSection.serviceTitle}
                          </span>
                          <span
                            className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium ${
                              (appSettings.sshAgentEnabled ?? false)
                                ? 'bg-[var(--status-success)]/12 text-[var(--status-success)]'
                                : 'bg-[var(--bg-detail)] text-[var(--text-muted)] border border-[var(--border-subtle)]'
                            }`}
                          >
                            <span
                              className={`w-1.5 h-1.5 rounded-full ${
                                (appSettings.sshAgentEnabled ?? false)
                                  ? 'bg-[var(--status-success)]'
                                  : 'bg-[var(--text-muted)]'
                              }`}
                            />
                            {(appSettings.sshAgentEnabled ?? false)
                              ? fmt(dict.settings.sshSection.statusActive, {
                                  count: sshStatus?.loadedKeyCount ?? 0,
                                })
                              : dict.settings.sshSection.statusDisabled}
                          </span>
                        </div>
                        <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                          {dict.settings.sshSection.serviceDesc}
                        </p>
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      checked={appSettings.sshAgentEnabled ?? false}
                      onChange={async (e) => {
                        const next = e.target.checked;
                        await updateAppSettings({ sshAgentEnabled: next });
                        const fresh = await tauriClient.sshAgentGetStatus().catch(() => null);
                        if (fresh) setSshStatus(fresh);
                      }}
                      className="ks-checkbox shrink-0 mt-0.5"
                      aria-label={dict.settings.sshSection.serviceTitle}
                    />
                  </label>

                  {(appSettings.sshAgentEnabled ?? false) && (
                    <div className="pt-2.5 border-t border-[var(--border-subtle)] flex flex-col gap-1.5">
                      <span className="text-xs text-[var(--text-secondary)]">
                        {dict.settings.sshSection.socketLabel}
                      </span>
                      <div className="flex items-start gap-1.5 min-w-0">
                        <code
                          title={effectiveSshSocketPath}
                          className="flex-1 min-w-0 font-mono-tabular text-[11px] leading-snug px-2.5 py-1.5 rounded bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-[var(--text-primary)] break-all select-all"
                        >
                          {effectiveSshSocketPath}
                        </code>
                        <button
                          type="button"
                          onClick={() => {
                            void tauriClient.clipboardCopySecret(
                              effectiveSshSocketPath,
                              dict.settings.sshSection.socketLabel,
                              false,
                            );
                            setCopiedSshSocket(true);
                            setTimeout(() => setCopiedSshSocket(false), 1500);
                          }}
                          aria-label={dict.common.copy}
                          className="p-1.5 rounded-md hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] cursor-pointer shrink-0"
                        >
                          {copiedSshSocket ? (
                            <Check size={13} className="text-[var(--status-success)]" />
                          ) : (
                            <Copy size={13} />
                          )}
                        </button>
                      </div>
                    </div>
                  )}
                </div>

                {/* 2. Biometric Sign Approval + Nested Cache Policy */}
                {(appSettings.sshAgentEnabled ?? false) && (
                  <div className="rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
                    <label className="p-4 flex items-start justify-between gap-4 cursor-pointer">
                      <div className="flex items-start gap-2.5 min-w-0">
                        <Fingerprint size={16} className="text-[var(--accent-primary)] shrink-0 mt-0.5" />
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-[var(--text-primary)]">
                              {sshBioTitle}
                            </span>
                            <span
                              className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium ${
                                sshBiometricConfirm
                                  ? 'bg-[var(--status-success)]/12 text-[var(--status-success)]'
                                  : 'bg-[var(--bg-detail)] text-[var(--text-muted)] border border-[var(--border-subtle)]'
                              }`}
                            >
                              <span
                                className={`w-1.5 h-1.5 rounded-full ${
                                  sshBiometricConfirm ? 'bg-[var(--status-success)]' : 'bg-[var(--text-muted)]'
                                }`}
                              />
                              {sshBiometricConfirm
                                ? dict.settings.sshSection.bioStatusOn
                                : dict.settings.sshSection.bioStatusOff}
                            </span>
                          </div>
                          <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                            {sshBioDesc}
                          </p>
                        </div>
                      </div>
                      <input
                        type="checkbox"
                        checked={sshBiometricConfirm}
                        onChange={(e) => void updatePreferences({ sshBiometricConfirm: e.target.checked })}
                        className="ks-checkbox shrink-0 mt-0.5"
                        aria-label={sshBioTitle}
                      />
                    </label>

                    {sshBiometricConfirm && (
                      <label className="flex items-center justify-between gap-4 pl-10 pr-4 py-3 border-t border-[var(--border-subtle)] bg-[var(--bg-detail)]/40">
                        <span className="text-xs font-medium text-[var(--text-primary)]">
                          {dict.settings.sshSection.approvalPolicyLabel}
                        </span>
                        <select
                          value={appSettings.sshApprovalPolicy ?? '60s'}
                          onChange={(e) =>
                            void updateAppSettings({
                              sshApprovalPolicy: e.target.value as SshApprovalPolicy,
                            })
                          }
                          className="ks-select min-w-[172px] shrink-0"
                        >
                          <option value="always">{dict.settings.sshSection.approvalAlways}</option>
                          <option value="60s">{dict.settings.sshSection.approval60s}</option>
                          <option value="until_lock">{dict.settings.sshSection.approvalUntilLock}</option>
                        </select>
                      </label>
                    )}
                  </div>
                )}

                {/* 3. One-Click ~/.ssh/config Setup */}
                {((appSettings.sshAgentEnabled ?? false) || sshStatus?.sshConfigConfigured) && (
                <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                          {dict.settings.sshSection.configTitle}
                        </h2>
                        <span
                          className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium ${
                            sshStatus?.sshConfigConfigured
                              ? 'bg-[var(--status-success)]/12 text-[var(--status-success)]'
                              : 'bg-[var(--status-warning)]/12 text-[var(--status-warning)]'
                          }`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              sshStatus?.sshConfigConfigured
                                ? 'bg-[var(--status-success)]'
                                : 'bg-[var(--status-warning)]'
                            }`}
                          />
                          {sshStatus?.sshConfigConfigured
                            ? dict.settings.sshSection.configStatusConfigured
                            : dict.settings.sshSection.configStatusUnconfigured}
                        </span>
                      </div>
                      <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                        {dict.settings.sshSection.configDesc}
                      </p>
                    </div>
                  </div>

                  {sshStatus?.sshConfigConflictAgent && (
                    <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 flex flex-col gap-2.5 text-xs text-amber-700 dark:text-amber-300 leading-relaxed">
                      <div className="flex items-start gap-2">
                        <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                        <span className="break-all">
                          {fmt(dict.settings.sshSection.configConflictWarning, {
                            agent: sshStatus.sshConfigConflictAgent,
                          })}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 pl-5">
                        <button
                          type="button"
                          disabled={sshFixBusy || sshBusy}
                          onClick={async () => {
                            setSshFixBusy(true);
                            try {
                              if (!appSettings.sshAgentEnabled) {
                                await updateAppSettings({ sshAgentEnabled: true });
                              }
                              const res = await tauriClient.sshAgentFixSshConfigConflict();
                              setSshStatus(res.status);
                              showToast({
                                label: dict.settings.tabs.ssh,
                                text: fmt(dict.settings.sshSection.fixedConflictToast, {
                                  backupPath: res.backupPath ?? sshStatus.sshConfigPath,
                                }),
                                kind: 'info',
                              });
                            } catch (err) {
                              showToast({
                                label: dict.settings.tabs.ssh,
                                text: err instanceof Error ? err.message : String(err),
                                kind: 'warning',
                              });
                            } finally {
                              setSshFixBusy(false);
                            }
                          }}
                          className="min-h-[30px] inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-amber-600 hover:bg-amber-700 disabled:opacity-50 text-white text-xs font-medium cursor-pointer"
                        >
                          <RefreshCw size={12} className={sshFixBusy ? 'animate-spin' : ''} />
                          {dict.settings.sshSection.fixConflictBtn}
                        </button>
                      </div>
                    </div>
                  )}

                  <pre className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] font-mono-tabular text-[11.5px] leading-relaxed text-[var(--text-primary)] overflow-x-auto whitespace-pre ks-scroll select-all">{`Host *\n  IdentityAgent "${effectiveSshSocketPath}"`}</pre>

                  <div className="flex flex-wrap items-center gap-2">
                    {!sshStatus?.sshConfigConfigured ? (
                      <button
                        type="button"
                        disabled={sshBusy}
                        onClick={async () => {
                          setSshBusy(true);
                          try {
                            if (!appSettings.sshAgentEnabled) {
                              await updateAppSettings({ sshAgentEnabled: true });
                            }
                            const next = await tauriClient.sshAgentConfigureSshConfig(true);
                            setSshStatus(next);
                            showToast({
                              label: dict.settings.tabs.ssh,
                              text: dict.settings.sshSection.configuredToast,
                              kind: 'info',
                            });
                          } catch (err) {
                            showToast({
                              label: dict.settings.tabs.ssh,
                              text: err instanceof Error ? err.message : String(err),
                              kind: 'warning',
                            });
                          } finally {
                            setSshBusy(false);
                          }
                        }}
                        className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-50 text-white text-[13px] font-medium cursor-pointer"
                      >
                        <KeyRound size={14} />
                        {dict.settings.sshSection.configureBtn}
                      </button>
                    ) : (
                      <button
                        type="button"
                        disabled={sshBusy}
                        onClick={async () => {
                          setSshBusy(true);
                          try {
                            const next = await tauriClient.sshAgentConfigureSshConfig(false);
                            setSshStatus(next);
                            showToast({
                              label: dict.settings.tabs.ssh,
                              text: dict.settings.sshSection.removedConfigToast,
                              kind: 'info',
                            });
                          } catch (err) {
                            showToast({
                              label: dict.settings.tabs.ssh,
                              text: err instanceof Error ? err.message : String(err),
                              kind: 'warning',
                            });
                          } finally {
                            setSshBusy(false);
                          }
                        }}
                        className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--status-danger)]/10 border border-[var(--border-strong)] hover:border-[var(--status-danger)]/40 text-[13px] font-medium text-[var(--text-primary)] hover:text-[var(--status-danger)] cursor-pointer"
                      >
                        <Trash2 size={14} />
                        {dict.settings.sshSection.removeConfigBtn}
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => {
                        const snippet = `Host *\n  IdentityAgent "${effectiveSshSocketPath}"\n`;
                        void tauriClient.clipboardCopySecret(
                          snippet,
                          dict.settings.sshSection.copySnippetBtn,
                          false,
                        );
                        setCopiedSshSnippet(true);
                        setTimeout(() => setCopiedSshSnippet(false), 1500);
                        showToast({
                          label: dict.settings.tabs.ssh,
                          text: dict.settings.sshSection.copySnippetBtn,
                          kind: 'info',
                        });
                      }}
                      className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[13px] font-medium text-[var(--text-primary)] cursor-pointer"
                    >
                      {copiedSshSnippet ? (
                        <Check size={14} className="text-[var(--status-success)]" />
                      ) : (
                        <Copy size={14} />
                      )}
                      {dict.settings.sshSection.copySnippetBtn}
                    </button>
                  </div>
                </div>
                )}

                {/* 4. Git SSH Commit Signing One-Click Setup */}
                {((appSettings.sshAgentEnabled ?? false) || gitSigningStatus?.configuredWithKeysmith) && (() => {
                  const availableKeys = gitSigningStatus?.availableKeys ?? [];
                  const selectedGitKey =
                    availableKeys.find((k) => k.itemId === selectedGitKeyId) ?? availableKeys[0] ?? null;
                  const gitReady = gitSigningStatus ? gitSigningStatus.gitAvailable : true;
                  const isConfigured = Boolean(gitSigningStatus?.configuredWithKeysmith);
                  const helperProgram = gitSigningStatus?.helperProgramPath || '~/.ssh/keysmith-git-ssh-sign';
                  const previewPubKey = selectedGitKey?.publicKey.trim() ?? 'ssh-ed25519 AAAA...';
                  const gitSnippetLines = [
                    'git config --global gpg.format ssh',
                    `git config --global user.signingkey "key::${previewPubKey}"`,
                    'git config --global commit.gpgsign true',
                    ...(gitSignTags ? ['git config --global tag.gpgsign true'] : []),
                    ...(!isWindowsOs ? [`git config --global gpg.ssh.program "${helperProgram}"`] : []),
                  ];
                  const gitSnippet = gitSnippetLines.join('\n');

                  return (
                    <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3">
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-start gap-2.5 min-w-0">
                          <GitCommitHorizontal size={16} className="text-[var(--accent-primary)] shrink-0 mt-0.5" />
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2">
                              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                                {dict.settings.sshSection.gitSignTitle}
                              </h2>
                              <span
                                className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium ${
                                  !gitReady
                                    ? 'bg-[var(--bg-detail)] text-[var(--text-muted)] border border-[var(--border-subtle)]'
                                    : isConfigured
                                      ? 'bg-[var(--status-success)]/12 text-[var(--status-success)]'
                                      : 'bg-[var(--status-warning)]/12 text-[var(--status-warning)]'
                                }`}
                              >
                                <span
                                  className={`w-1.5 h-1.5 rounded-full ${
                                    !gitReady
                                      ? 'bg-[var(--text-muted)]'
                                      : isConfigured
                                        ? 'bg-[var(--status-success)]'
                                        : 'bg-[var(--status-warning)]'
                                  }`}
                                />
                                {!gitReady
                                  ? dict.settings.sshSection.gitNotFound
                                  : isConfigured
                                    ? dict.settings.sshSection.gitStatusConfigured
                                    : dict.settings.sshSection.gitStatusUnconfigured}
                              </span>
                            </div>
                            <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                              {dict.settings.sshSection.gitSignDesc}
                            </p>
                          </div>
                        </div>
                      </div>

                      {!gitReady && (
                        <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 flex items-start gap-2 text-xs text-amber-700 dark:text-amber-300 leading-relaxed">
                          <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                          <span>{dict.settings.sshSection.gitNotFoundWarning}</span>
                        </div>
                      )}

                      {availableKeys.length === 0 ? (
                        <div className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-xs text-[var(--text-secondary)] leading-relaxed">
                          {dict.settings.sshSection.gitNoKeysHint}
                        </div>
                      ) : (
                        <>
                          <label className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                            <span className="text-xs font-medium text-[var(--text-primary)] shrink-0">
                              {dict.settings.sshSection.gitKeySelectLabel}
                            </span>
                            <select
                              value={selectedGitKey?.itemId ?? ''}
                              onChange={(e) => setSelectedGitKeyId(e.target.value)}
                              className="ks-select min-w-[220px] max-w-full"
                            >
                              {availableKeys.map((k) => (
                                <option key={k.itemId} value={k.itemId}>
                                  {`${k.title} (${k.fingerprintSha256.slice(0, 22)}…)`}
                                </option>
                              ))}
                            </select>
                          </label>

                          <label className="flex items-center justify-between gap-3 cursor-pointer">
                            <span className="text-xs text-[var(--text-secondary)]">
                              {dict.settings.sshSection.gitSignTagsLabel}
                            </span>
                            <input
                              type="checkbox"
                              checked={gitSignTags}
                              onChange={(e) => setGitSignTags(e.target.checked)}
                              className="ks-checkbox shrink-0"
                            />
                          </label>

                          <pre className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] font-mono-tabular text-[11px] leading-relaxed text-[var(--text-primary)] overflow-x-auto whitespace-pre ks-scroll select-all">
                            {gitSnippet}
                          </pre>

                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              disabled={gitSigningBusy || !gitReady || !selectedGitKey}
                              onClick={async () => {
                                if (!selectedGitKey) return;
                                setGitSigningBusy(true);
                                try {
                                  if (!appSettings.sshAgentEnabled) {
                                    await updateAppSettings({ sshAgentEnabled: true });
                                  }
                                  const next = await tauriClient.sshGitConfigureSigning(
                                    selectedGitKey.publicKey,
                                    gitSignTags,
                                  );
                                  setGitSigningStatus(next);
                                  showToast({
                                    label: dict.settings.tabs.ssh,
                                    text: fmt(dict.settings.sshSection.gitConfiguredToast, {
                                      title: selectedGitKey.title,
                                    }),
                                    kind: 'info',
                                  });
                                } catch (err) {
                                  showToast({
                                    label: dict.settings.tabs.ssh,
                                    text: err instanceof Error ? err.message : String(err),
                                    kind: 'warning',
                                  });
                                } finally {
                                  setGitSigningBusy(false);
                                }
                              }}
                              className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-50 text-white text-[13px] font-medium cursor-pointer"
                            >
                              <GitCommitHorizontal size={14} />
                              {isConfigured
                                ? dict.settings.sshSection.gitUpdateBtn
                                : dict.settings.sshSection.gitConfigureBtn}
                            </button>

                            {isConfigured && (
                              <button
                                type="button"
                                disabled={gitSigningBusy}
                                onClick={async () => {
                                  setGitSigningBusy(true);
                                  try {
                                    const next = await tauriClient.sshGitClearSigning();
                                    setGitSigningStatus(next);
                                    showToast({
                                      label: dict.settings.tabs.ssh,
                                      text: dict.settings.sshSection.gitRemovedToast,
                                      kind: 'info',
                                    });
                                  } catch (err) {
                                    showToast({
                                      label: dict.settings.tabs.ssh,
                                      text: err instanceof Error ? err.message : String(err),
                                      kind: 'warning',
                                    });
                                  } finally {
                                    setGitSigningBusy(false);
                                  }
                                }}
                                className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--status-danger)]/10 border border-[var(--border-strong)] hover:border-[var(--status-danger)]/40 text-[13px] font-medium text-[var(--text-primary)] hover:text-[var(--status-danger)] cursor-pointer"
                              >
                                <Trash2 size={14} />
                                {dict.settings.sshSection.gitRemoveBtn}
                              </button>
                            )}

                            <button
                              type="button"
                              onClick={() => {
                                void tauriClient.clipboardCopySecret(
                                  gitSnippet,
                                  dict.settings.sshSection.gitCopyCmdBtn,
                                  false,
                                );
                                setCopiedGitCmd(true);
                                setTimeout(() => setCopiedGitCmd(false), 1500);
                                showToast({
                                  label: dict.settings.tabs.ssh,
                                  text: dict.settings.sshSection.gitCopyCmdBtn,
                                  kind: 'info',
                                });
                              }}
                              className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[13px] font-medium text-[var(--text-primary)] cursor-pointer"
                            >
                              {copiedGitCmd ? (
                                <Check size={14} className="text-[var(--status-success)]" />
                              ) : (
                                <Copy size={14} />
                              )}
                              {dict.settings.sshSection.gitCopyCmdBtn}
                            </button>

                            {selectedGitKey && (
                              <button
                                type="button"
                                onClick={() => {
                                  void tauriClient.clipboardCopySecret(
                                    selectedGitKey.publicKey,
                                    dict.settings.sshSection.gitCopyPubKeyBtn,
                                    false,
                                  );
                                  setCopiedGitPubKey(true);
                                  setTimeout(() => setCopiedGitPubKey(false), 1500);
                                  showToast({
                                    label: dict.settings.tabs.ssh,
                                    text: dict.settings.sshSection.gitCopyPubKeyBtn,
                                    kind: 'info',
                                  });
                                }}
                                className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[13px] font-medium text-[var(--text-primary)] cursor-pointer"
                              >
                                {copiedGitPubKey ? (
                                  <Check size={14} className="text-[var(--status-success)]" />
                                ) : (
                                  <Copy size={14} />
                                )}
                                {dict.settings.sshSection.gitCopyPubKeyBtn}
                              </button>
                            )}
                          </div>

                          <p className="text-[11px] text-[var(--text-muted)] leading-relaxed">
                            {dict.settings.sshSection.gitGithubSigningKeyHint}
                          </p>
                        </>
                      )}
                    </div>
                  );
                })()}
              </div>
            )}

            {tab === 'browser' && (
              <div className="flex flex-col gap-4 text-[13px]">
                <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                        {dict.settings.browserSection.title}
                      </h2>
                      <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                        {dict.settings.browserSection.desc}
                      </p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          await tauriClient.browserOpenExtensionFolder();
                          showToast({
                            label: dict.settings.tabs.browser,
                            text: dict.settings.browserSection.openedFolderToast,
                            kind: 'info',
                          });
                        } catch (err) {
                          showToast({
                            label: dict.settings.tabs.browser,
                            text: err instanceof Error ? err.message : String(err),
                            kind: 'warning',
                          });
                        }
                      }}
                      className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] text-white text-[13px] font-medium cursor-pointer"
                    >
                      <FolderOpen size={14} />
                      {dict.settings.browserSection.openFolderBtn}
                    </button>
                    <button
                      type="button"
                      disabled={browserBusy}
                      onClick={async () => {
                        setBrowserBusy(true);
                        try {
                          const res = await tauriClient.browserIntegrationConfigure(extraExtId);
                          setBrowserStatus(res);
                          showToast({
                            label: dict.settings.tabs.browser,
                            text: dict.settings.browserSection.configuredToast,
                            kind: 'info',
                          });
                        } finally {
                          setBrowserBusy(false);
                        }
                      }}
                      className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[13px] font-medium text-[var(--text-primary)] cursor-pointer"
                    >
                      <RefreshCw size={13} className={browserBusy ? 'animate-spin' : ''} />
                      {dict.settings.browserSection.reconfigureBtn}
                    </button>
                  </div>
                </div>

                {browserStatus && (
                  <>
                    <div className="rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] divide-y divide-[var(--border-subtle)]">
                      {browserStatus.browsers.map((b) => (
                        <div key={b.id} className="px-3.5 py-2.5 flex flex-col gap-1.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium text-[var(--text-primary)]">{b.label}</span>
                            <span
                              className={`px-2 py-0.5 rounded-full text-[10.5px] font-medium shrink-0 ${
                                b.configured
                                  ? 'bg-[var(--status-success)]/12 text-[var(--status-success)]'
                                  : b.detected
                                    ? 'bg-[var(--status-warning)]/12 text-[var(--status-warning)]'
                                    : 'bg-[var(--bg-detail)] text-[var(--text-muted)] border border-[var(--border-subtle)]'
                              }`}
                            >
                              {b.configured
                                ? dict.settings.browserSection.configuredBadge
                                : b.detected
                                  ? dict.settings.browserSection.detectedUnconfiguredBadge
                                  : dict.settings.browserSection.notDetectedBadge}
                            </span>
                          </div>
                          {b.detected && (
                            <code
                              title={b.manifestPath}
                              className="block w-full font-mono-tabular text-[11px] leading-relaxed text-[var(--text-muted)] break-all select-all"
                            >
                              {b.manifestPath}
                            </code>
                          )}
                        </div>
                      ))}
                    </div>

                    <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2.5">
                      {browserStatus.extensionVersion && (
                        <div className="flex items-center justify-between gap-2 text-[11px]">
                          <span className="text-[var(--text-secondary)]">
                            {dict.settings.browserSection.extensionVersionLabel}
                          </span>
                          <span className="font-mono-tabular font-medium text-[var(--text-primary)] px-2 py-0.5 rounded bg-[var(--bg-detail)] border border-[var(--border-subtle)]">
                            v{browserStatus.extensionVersion}
                          </span>
                        </div>
                      )}
                      <div className="flex flex-col gap-1">
                        <span className="text-[11px] text-[var(--text-secondary)]">
                          {dict.settings.browserSection.extensionIdLabel}
                        </span>
                        <div className="flex items-start gap-1.5 min-w-0">
                          <code
                            title={browserStatus.extensionId}
                            className="flex-1 min-w-0 font-mono-tabular text-[11px] leading-snug px-2 py-1 rounded bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-[var(--text-primary)] break-all select-all"
                          >
                            {browserStatus.extensionId}
                          </code>
                          <button
                            type="button"
                            onClick={() => {
                              void tauriClient.clipboardCopySecret(
                                browserStatus.extensionId,
                                dict.settings.browserSection.extensionIdLabel,
                                false,
                              );
                              setCopiedExtId(true);
                              setTimeout(() => setCopiedExtId(false), 1500);
                            }}
                            aria-label={dict.common.copy}
                            className="p-1.5 rounded hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] cursor-pointer shrink-0"
                          >
                            {copiedExtId ? (
                              <Check size={12} className="text-[var(--status-success)]" />
                            ) : (
                              <Copy size={12} />
                            )}
                          </button>
                        </div>
                      </div>
                      {browserStatus.extensionDir && (
                        <div className="flex flex-col gap-1">
                          <span className="text-[11px] text-[var(--text-secondary)]">
                            {dict.settings.browserSection.extensionDirLabel}
                          </span>
                          <div className="flex items-start gap-1.5 min-w-0">
                            <code
                              title={browserStatus.extensionDir}
                              className="flex-1 min-w-0 font-mono-tabular text-[10.5px] leading-snug px-2 py-1 rounded bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-[var(--text-muted)] break-all select-all"
                            >
                              {browserStatus.extensionDir}
                            </code>
                            <button
                              type="button"
                              onClick={() => {
                                void tauriClient.clipboardCopySecret(
                                  browserStatus.extensionDir!,
                                  dict.settings.browserSection.extensionDirLabel,
                                  false,
                                );
                                setCopiedExtDir(true);
                                setTimeout(() => setCopiedExtDir(false), 1500);
                              }}
                              aria-label={dict.common.copy}
                              className="p-1.5 rounded hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] cursor-pointer shrink-0"
                            >
                              {copiedExtDir ? (
                                <Check size={12} className="text-[var(--status-success)]" />
                              ) : (
                                <Copy size={12} />
                              )}
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  </>
                )}

                <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-1.5">
                  <div className="font-semibold text-[var(--text-primary)]">
                    {dict.settings.browserSection.stepsTitle}
                  </div>
                  <div className="text-[11px] text-[var(--text-secondary)]">
                    {dict.settings.browserSection.step1}
                  </div>
                  <div className="text-[11px] text-[var(--text-secondary)]">
                    {dict.settings.browserSection.step2}
                  </div>
                </div>

                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    setBrowserBusy(true);
                    try {
                      const res = await tauriClient.browserIntegrationConfigure(extraExtId);
                      setBrowserStatus(res);
                      showToast({
                        label: dict.settings.tabs.browser,
                        text: dict.settings.browserSection.configuredToast,
                        kind: 'info',
                      });
                    } finally {
                      setBrowserBusy(false);
                    }
                  }}
                  className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2"
                >
                  <label
                    htmlFor="extra-browser-ext-id"
                    className="text-[11px] font-medium text-[var(--text-secondary)]"
                  >
                    {dict.settings.browserSection.customIdTitle}
                  </label>
                  <div className="flex items-center gap-2">
                    <input
                      id="extra-browser-ext-id"
                      type="text"
                      value={extraExtId}
                      onChange={(e) => setExtraExtId(e.target.value)}
                      placeholder={dict.settings.browserSection.customIdPlaceholder}
                      className="ks-input flex-1 font-mono-tabular border-[var(--border-strong)]"
                    />
                    <button
                      type="submit"
                      disabled={browserBusy || !extraExtId.trim()}
                      className="min-h-[34px] px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] disabled:opacity-45 border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                    >
                      {dict.settings.browserSection.applyExtraBtn}
                    </button>
                  </div>
                </form>

                {/* Auto-copy 2FA on autofill */}
                <label className="flex items-center justify-between gap-4 p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] cursor-pointer">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">{dict.settings.autoCopyTotpTitle}</div>
                    <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.autoCopyTotpDesc}</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={appSettings.autoCopyTotpOnFill ?? true}
                    onChange={(e) => void updateAppSettings({ autoCopyTotpOnFill: e.target.checked })}
                    className="ks-checkbox"
                  />
                </label>

                {/* Masked Email Generator Settings */}
                <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2.5">
                  <div className="flex items-start gap-2">
                    <Mail size={15} className="text-[var(--accent-primary)] shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold text-[var(--text-primary)]">{dict.settings.maskedEmailTitle}</div>
                      <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.maskedEmailDesc}</div>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <select
                      aria-label={dict.settings.maskedEmailProviderLabel}
                      value={maskedProvider}
                      onChange={(e) => setMaskedProvider(e.target.value as MaskedEmailProvider)}
                      className="ks-select w-full"
                    >
                      <option value="catch_all">Catch-All (@domain)</option>
                      <option value="simple_login">SimpleLogin</option>
                      <option value="addy_io">addy.io (AnonAddy)</option>
                      <option value="fastmail">Fastmail Masked Email</option>
                      <option value="duck_duck_go">DuckDuckGo (@duck.com)</option>
                    </select>
                    <input
                      type="text"
                      value={maskedDomain}
                      onChange={(e) => setMaskedDomain(e.target.value)}
                      placeholder={dict.settings.maskedEmailDomainPlaceholder}
                      className="ks-input w-full border-[var(--border-strong)] font-mono-tabular"
                    />
                  </div>
                  {maskedProvider !== 'catch_all' && (
                    <input
                      type="password"
                      value={maskedApiKey}
                      onChange={(e) => setMaskedApiKey(e.target.value)}
                      placeholder={dict.settings.maskedEmailApiKeyPlaceholder}
                      className="ks-input w-full border-[var(--border-strong)] font-mono-tabular"
                    />
                  )}
                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      disabled={maskedBusy}
                      onClick={async () => {
                        setMaskedBusy(true);
                        try {
                          await updateAppSettings({
                            maskedEmail: {
                              provider: maskedProvider,
                              domain: maskedDomain.trim(),
                              apiKey: maskedApiKey.trim(),
                            },
                          });
                          const alias = await tauriClient.generatorGenerateMaskedEmail('example.com');
                          await tauriClient.clipboardCopySecret(alias, 'Masked Email', false);
                          showToast({
                            label: dict.settings.maskedEmailTitle,
                            text: alias,
                            kind: 'info',
                          });
                        } catch (err) {
                          showToast({
                            label: dict.settings.maskedEmailTitle,
                            text: err instanceof Error ? err.message : String(err),
                            kind: 'warning',
                          });
                        } finally {
                          setMaskedBusy(false);
                        }
                      }}
                      className="px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer"
                    >
                      {dict.settings.maskedEmailTestBtn}
                    </button>
                    <button
                      type="button"
                      disabled={maskedBusy}
                      onClick={async () => {
                        await updateAppSettings({
                          maskedEmail: {
                            provider: maskedProvider,
                            domain: maskedDomain.trim(),
                            apiKey: maskedApiKey.trim(),
                          },
                        });
                        showToast({
                          label: dict.settings.maskedEmailTitle,
                          text: dict.common.save,
                          kind: 'info',
                        });
                      }}
                      className="px-3 py-1.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] text-white text-xs font-medium cursor-pointer"
                    >
                      {dict.settings.maskedEmailSaveBtn}
                    </button>
                  </div>
                </div>

                {/* Equivalent Domains & Disabled Autofill Domains */}
                <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3">
                  <div>
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <div className="font-semibold text-[var(--text-primary)]">{dict.settings.equivDomainsTitle}</div>
                      {!localMode && (appSettings.syncedGlobalEquivalentDomains?.length ?? 0) > 0 && (
                        <span className="px-2 py-0.5 rounded-full bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[10.5px] font-medium">
                          {fmt(dict.settings.equivDomainsSyncedBadge, {
                            count: appSettings.syncedGlobalEquivalentDomains?.length ?? 0,
                          })}
                        </span>
                      )}
                    </div>
                    <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.equivDomainsDesc}</div>
                    <textarea
                      rows={3}
                      value={equivDomainsDraft}
                      onChange={(e) => setEquivDomainsDraft(e.target.value)}
                      placeholder="example.com, example.net&#10;mycorp.io, mycorp-internal.com"
                      className="mt-1.5 w-full rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] px-2.5 py-2 font-mono-tabular text-xs text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                    />
                  </div>
                  <div>
                    <div className="font-semibold text-[var(--text-primary)]">{dict.settings.disabledDomainsTitle}</div>
                    <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.disabledDomainsDesc}</div>
                    <textarea
                      rows={2}
                      value={disabledDomainsDraft}
                      onChange={(e) => setDisabledDomainsDraft(e.target.value)}
                      placeholder="localhost&#10;internal.admin.local"
                      className="mt-1.5 w-full rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] px-2.5 py-2 font-mono-tabular text-xs text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                    />
                  </div>

                  <div className="flex justify-end">
                    <button
                      type="button"
                      onClick={async () => {
                        const customEquivalentDomains = equivDomainsDraft
                          .split('\n')
                          .map((line) =>
                            line
                              .split(',')
                              .map((d) => d.trim().toLowerCase())
                              .filter(Boolean),
                          )
                          .filter((group) => group.length >= 2);
                        const disabledAutofillDomains = disabledDomainsDraft
                          .split(/[\n,]+/)
                          .map((d) => d.trim().toLowerCase())
                          .filter(Boolean);
                        await updateAppSettings({
                          customEquivalentDomains,
                          disabledAutofillDomains,
                        });
                        showToast({
                          label: dict.settings.tabs.browser,
                          text: dict.common.save,
                          kind: 'info',
                        });
                      }}
                      className="px-3 py-1.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] text-white text-xs font-medium cursor-pointer"
                    >
                      {dict.settings.saveRulesBtn}
                    </button>
                  </div>
                </div>
              </div>
            )}

            {tab === 'import_export' && (() => {
              const formatLabel = (fmtId: ExtendedExportFormat): string => {
                switch (fmtId) {
                  case 'keysmith':
                    return dict.settings.keysmithVaultFormat;
                  case 'kdbx':
                    return 'KeePass (.kdbx)';
                  case 'keysmith_encrypted_json':
                    return dict.settings.encryptedJson;
                  case 'bitwarden_json':
                    return dict.settings.bwJson;
                  case 'csv':
                    return dict.settings.csvPlain;
                }
              };
              const isEncryptedImport =
                importFormat === 'kdbx' || importFormat === 'keysmith_encrypted_json';
              const resetImportToFileStep = () => {
                setImportFile(null);
                setImportPreview(null);
                setSelectedImportIndices(new Set());
                setImportError(null);
                setImportPassphrase('');
                setImportPassphraseShow(false);
                setImportKdbxKeyFile({ path: '' });
                if (importFileInputRef.current) {
                  importFileInputRef.current.value = '';
                }
              };

              return (
              <div className="flex flex-col gap-4 text-[13px]">
                {/* Segmented Switcher: Import | Export */}
                <div
                  role="tablist"
                  aria-label={dict.settings.tabs.import_export}
                  className="grid grid-cols-2 gap-1 p-1 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)]"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={ioMode === 'import'}
                    onClick={() => {
                      setIoMode('import');
                      setExportError(null);
                    }}
                    className={`py-2 px-3 rounded-lg text-[13px] flex items-center justify-center gap-1.5 border transition-colors cursor-pointer ${
                      ioMode === 'import'
                        ? 'bg-[var(--bg-selected)] text-[var(--accent-primary)] border-[var(--accent-primary)]/35 font-semibold'
                        : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] font-medium'
                    }`}
                  >
                    <ArrowDownToLine size={14} className="shrink-0" />
                    <span>{dict.settings.importTitle}</span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={ioMode === 'export'}
                    onClick={() => {
                      setIoMode('export');
                      setImportError(null);
                    }}
                    className={`py-2 px-3 rounded-lg text-[13px] flex items-center justify-center gap-1.5 border transition-colors cursor-pointer ${
                      ioMode === 'export'
                        ? 'bg-[var(--bg-selected)] text-[var(--accent-primary)] border-[var(--accent-primary)]/35 font-semibold'
                        : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] font-medium'
                    }`}
                  >
                    <ArrowUpFromLine size={14} className="shrink-0" />
                    <span>{dict.settings.exportTitle}</span>
                  </button>
                </div>

                {/* Import Flow (3-Step Progressive Disclosure) */}
                {ioMode === 'import' && (
                  <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3.5">
                    <input
                      ref={importFileInputRef}
                      type="file"
                      accept=".kdbx,.1pux,.json,.csv"
                      onChange={handleSelectImportSource}
                      className="hidden"
                    />

                    {/* Step 1: Choose / Drop Source File */}
                    {!importFile && (
                      <>
                        <button
                          type="button"
                          disabled={previewingImport || importing}
                          onClick={() => importFileInputRef.current?.click()}
                          onDragOver={(e) => {
                            e.preventDefault();
                            if (!importDragActive) setImportDragActive(true);
                          }}
                          onDragLeave={(e) => {
                            e.preventDefault();
                            setImportDragActive(false);
                          }}
                          onDrop={(e) => {
                            e.preventDefault();
                            setImportDragActive(false);
                            const file = e.dataTransfer.files?.[0];
                            if (file) void processSelectedImportFile(file);
                          }}
                          className={`w-full px-4 py-8 rounded-xl border-2 border-dashed flex flex-col items-center text-center gap-2 transition-colors cursor-pointer ${
                            importDragActive
                              ? 'border-[var(--accent-primary)] bg-[var(--accent-soft)]/50'
                              : 'border-[var(--border-strong)] bg-[var(--bg-detail)]/40 hover:bg-[var(--bg-hover)]'
                          }`}
                        >
                          <div className="w-10 h-10 rounded-full bg-[var(--accent-soft)] text-[var(--accent-primary)] flex items-center justify-center">
                            <FolderOpen size={18} />
                          </div>
                          <div className="text-[13px] font-medium text-[var(--text-primary)]">
                            {dict.settings.importChooseSourceBtn}
                          </div>
                          <p className="text-[11.5px] text-[var(--text-muted)] max-w-md leading-relaxed">
                            {dict.settings.importDropzoneHint}
                          </p>
                        </button>

                        {importError && (
                          <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/30 text-xs text-[var(--status-danger)] flex items-start gap-2">
                            <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                            <span className="break-words">{importError}</span>
                          </div>
                        )}

                        {importResult && (
                          <div className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-xs flex flex-col gap-1">
                            <div className="font-medium text-[var(--text-primary)]">
                              {fmt(dict.settings.importSummary, {
                                vaults: importResult.importedVaults,
                                items: importResult.importedItems,
                                skipped: importResult.skippedItems,
                              })}
                            </div>
                            {importResult.warnings.length > 0 && (
                              <ul className="list-disc pl-4 text-[11px] text-amber-700 dark:text-amber-300 space-y-0.5">
                                {importResult.warnings.map((w, wi) => (
                                  <li key={wi}>{w}</li>
                                ))}
                              </ul>
                            )}
                          </div>
                        )}
                      </>
                    )}

                    {/* Step 2: Format Confirmation & Decryption Credentials */}
                    {importFile && !importPreview && (
                      <form
                        onSubmit={(e) => {
                          e.preventDefault();
                          void handlePreviewImport();
                        }}
                        className="flex flex-col gap-3.5"
                      >
                        <div className="flex items-center justify-between gap-2 pb-2 border-b border-[var(--border-subtle)]">
                          <button
                            type="button"
                            disabled={previewingImport}
                            onClick={resetImportToFileStep}
                            className="inline-flex items-center gap-1 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
                          >
                            <ArrowLeft size={13} />
                            <span>{dict.settings.importChangeFileBtn}</span>
                          </button>
                          <span
                            title={importFile.name}
                            className="px-2.5 py-1 rounded-md bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-[11.5px] font-mono-tabular text-[var(--text-primary)] truncate max-w-[260px]"
                          >
                            {importFile.name} ({Math.max(1, Math.round(importFile.size / 1024))} KB)
                          </span>
                        </div>

                        <label className="flex flex-col gap-1">
                          <span className="text-xs font-medium text-[var(--text-secondary)]">
                            {dict.settings.importFormatLabel}
                          </span>
                          <select
                            value={importFormat}
                            onChange={(e) => {
                              setImportFormat(e.target.value as ExtendedImportFormat);
                              setImportError(null);
                            }}
                            className="ks-select w-full"
                          >
                            <option value="kdbx">KeePass (.kdbx)</option>
                            <option value="1pux">1Password (.1pux)</option>
                            <option value="keysmith_encrypted_json">{dict.settings.encryptedJson}</option>
                            <option value="bitwarden_json">Bitwarden / Vaultwarden JSON</option>
                            <option value="bitwarden_csv">Bitwarden CSV</option>
                            <option value="chrome_csv">Chrome / Safari CSV</option>
                          </select>
                        </label>

                        {importFormat === 'kdbx' && (
                          <div className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] flex flex-col gap-2.5 text-xs">
                            <p className="text-[11px] text-[var(--text-secondary)] leading-relaxed">
                              {dict.settings.importKdbxCredsHint}
                            </p>
                            <div className="flex flex-col gap-1">
                              <label
                                htmlFor="settings-import-kdbx-pw"
                                className="font-medium text-[var(--text-secondary)]"
                              >
                                {dict.settings.importKdbxPasswordLabel}
                              </label>
                              <div className="relative flex items-center">
                                <input
                                  ref={importPassphraseRef}
                                  id="settings-import-kdbx-pw"
                                  type={importPassphraseShow ? 'text' : 'password'}
                                  value={importPassphrase}
                                  onChange={(e) => {
                                    setImportPassphrase(e.target.value);
                                    setImportError(null);
                                  }}
                                  autoComplete="off"
                                  autoCorrect="off"
                                  autoCapitalize="off"
                                  spellCheck={false}
                                  placeholder={dict.settings.importKdbxPasswordPlaceholder}
                                  className="ks-input w-full !pr-9 border-[var(--border-strong)] font-mono-tabular"
                                />
                                <button
                                  type="button"
                                  onClick={() => setImportPassphraseShow((v) => !v)}
                                  aria-label={importPassphraseShow ? dict.common.hide : dict.common.show}
                                  className="absolute right-2 p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                                >
                                  {importPassphraseShow ? <EyeOff size={14} /> : <Eye size={14} />}
                                </button>
                              </div>
                            </div>

                            <KeyFileInput
                              compact
                              label={dict.settings.importKdbxKeyFileLabel}
                              value={importKdbxKeyFile}
                              onChange={(next) => {
                                setImportKdbxKeyFile(next);
                                setImportError(null);
                              }}
                              onHint={(msg) => {
                                setImportError(msg);
                                showToast({
                                  label: dict.settings.tabs.import_export,
                                  text: msg,
                                  kind: 'warning',
                                });
                              }}
                            />
                          </div>
                        )}

                        {importFormat === 'keysmith_encrypted_json' && (
                          <div className="flex flex-col gap-1">
                            <label
                              htmlFor="settings-import-backup-pw"
                              className="text-xs font-medium text-[var(--text-secondary)]"
                            >
                              {dict.localVault.createImportBackupPwLabel}
                            </label>
                            <div className="relative flex items-center">
                              <input
                                ref={importPassphraseRef}
                                id="settings-import-backup-pw"
                                type={importPassphraseShow ? 'text' : 'password'}
                                value={importPassphrase}
                                onChange={(e) => {
                                  setImportPassphrase(e.target.value);
                                  setImportError(null);
                                }}
                                autoComplete="off"
                                autoCorrect="off"
                                autoCapitalize="off"
                                spellCheck={false}
                                placeholder={dict.settings.importPassphrasePlaceholder}
                                className="ks-input w-full !pr-9 border-[var(--border-strong)] font-mono-tabular"
                              />
                              <button
                                type="button"
                                onClick={() => setImportPassphraseShow((v) => !v)}
                                aria-label={importPassphraseShow ? dict.common.hide : dict.common.show}
                                className="absolute right-2 p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                              >
                                {importPassphraseShow ? <EyeOff size={14} /> : <Eye size={14} />}
                              </button>
                            </div>
                          </div>
                        )}

                        {importError && (
                          <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/30 text-xs text-[var(--status-danger)] flex items-start gap-2">
                            <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                            <span className="break-words">{importError}</span>
                          </div>
                        )}

                        <div className="flex justify-end pt-0.5">
                          <button
                            type="submit"
                            disabled={
                              previewingImport ||
                              (importFormat === 'kdbx' && !importPassphrase && !hasImportKdbxKeyFile)
                            }
                            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-45 text-white text-[13px] font-medium cursor-pointer shrink-0"
                          >
                            {previewingImport ? (
                              <Loader2 size={14} className="animate-spin" />
                            ) : (
                              <ArrowDownToLine size={14} />
                            )}
                            {previewingImport
                              ? dict.settings.importParsingBtn
                              : dict.settings.importParseSelectBtn}
                          </button>
                        </div>
                      </form>
                    )}

                    {/* Step 3: Preview & Confirm Import */}
                    {importFile && importPreview && (
                      <div className="flex flex-col gap-3.5">
                        <div className="flex items-center justify-between gap-2 pb-2 border-b border-[var(--border-subtle)]">
                          <button
                            type="button"
                            disabled={importing}
                            onClick={() => {
                              if (isEncryptedImport) {
                                setImportPreview(null);
                                setSelectedImportIndices(new Set());
                                setImportError(null);
                              } else {
                                resetImportToFileStep();
                              }
                            }}
                            className="inline-flex items-center gap-1 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
                          >
                            <ArrowLeft size={13} />
                            <span>
                              {isEncryptedImport
                                ? dict.settings.importBackToCredsBtn
                                : dict.settings.importChangeFileBtn}
                            </span>
                          </button>
                          <div className="flex items-center gap-2 min-w-0">
                            <span
                              title={importFile.name}
                              className="px-2.5 py-1 rounded-md bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-[11.5px] font-mono-tabular text-[var(--text-primary)] truncate max-w-[200px]"
                            >
                              {importFile.name}
                            </span>
                            {isEncryptedImport && (
                              <button
                                type="button"
                                disabled={importing}
                                onClick={resetImportToFileStep}
                                className="text-[11px] font-medium text-[var(--accent-primary)] hover:underline cursor-pointer shrink-0"
                              >
                                {dict.settings.importChangeFileBtn}
                              </button>
                            )}
                          </div>
                        </div>

                        <label className="flex flex-col gap-1">
                          <span className="text-xs font-medium text-[var(--text-secondary)]">
                            {dict.settings.importTargetVaultLabel}
                          </span>
                          <select
                            value={importTargetVaultId}
                            onChange={(e) => setImportTargetVaultId(e.target.value)}
                            className="ks-select w-full"
                          >
                            <option value="">{dict.settings.importPreserveGroupsOption}</option>
                            {vaults
                              .filter((v) => !v.isOrganization)
                              .map((v) => (
                                <option key={v.id} value={v.id}>
                                  {v.name}
                                </option>
                              ))}
                          </select>
                        </label>

                        <ImportPreviewPanel
                          preview={importPreview}
                          selectedIndices={selectedImportIndices}
                          onChangeSelected={setSelectedImportIndices}
                        />

                        {importError && (
                          <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/30 text-xs text-[var(--status-danger)] flex items-start gap-2">
                            <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                            <span className="break-words">{importError}</span>
                          </div>
                        )}

                        <div className="flex justify-end pt-0.5">
                          <button
                            type="button"
                            disabled={importing || selectedImportIndices.size === 0}
                            onClick={() => void handleExecuteImport(true)}
                            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-45 text-white text-[13px] font-medium cursor-pointer shrink-0"
                          >
                            {importing ? (
                              <Loader2 size={14} className="animate-spin" />
                            ) : (
                              <ArrowDownToLine size={14} />
                            )}
                            {importing
                              ? dict.settings.importing
                              : fmt(dict.settings.importConfirmSelectedBtn, {
                                  count: selectedImportIndices.size,
                                })}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* Export Flow (2-Step: Configure Options -> Verify Identity) */}
                {ioMode === 'export' && exportStep === 'config' && (
                  <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3.5">
                    <label className="flex flex-col gap-1">
                      <span className="text-xs font-medium text-[var(--text-secondary)]">
                        {dict.settings.exportFormatLabel}
                      </span>
                      <select
                        value={exportFormat}
                        onChange={(e) => {
                          setExportFormat(e.target.value as ExtendedExportFormat);
                          setExportError(null);
                        }}
                        className="ks-select w-full"
                      >
                        <option value="keysmith">{dict.settings.keysmithVaultFormat}</option>
                        <option value="kdbx">KeePass (.kdbx)</option>
                        <option value="keysmith_encrypted_json">{dict.settings.encryptedJson}</option>
                        <option value="bitwarden_json">{dict.settings.bwJson}</option>
                        <option value="csv">{dict.settings.csvPlain}</option>
                      </select>
                    </label>

                    <div className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] flex flex-col gap-2 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-medium text-[var(--text-secondary)]">
                            {dict.settings.exportVaultsLabel}
                          </span>
                          <span className="px-1.5 py-0.2 rounded bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[10.5px] font-mono-tabular">
                            {fmt(dict.settings.exportVaultsSelectedBadge, {
                              selected: selectedExportVaultIds.size,
                              total: vaults.length,
                            })}
                          </span>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => {
                              setExportVaultSelectionTouched(true);
                              setSelectedExportVaultIds(new Set(vaults.map((v) => v.id)));
                              setExportError(null);
                            }}
                            disabled={
                              vaults.length === 0 || selectedExportVaultIds.size === vaults.length
                            }
                            className="px-2 py-0.5 rounded bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] disabled:opacity-45 border border-[var(--border-subtle)] text-[11px] font-medium text-[var(--text-primary)] cursor-pointer"
                          >
                            {dict.settings.importSelectAllBtn}
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setExportVaultSelectionTouched(true);
                              setSelectedExportVaultIds(new Set());
                            }}
                            disabled={selectedExportVaultIds.size === 0}
                            className="px-2 py-0.5 rounded bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] disabled:opacity-45 border border-[var(--border-subtle)] text-[11px] font-medium text-[var(--text-secondary)] cursor-pointer"
                          >
                            {dict.settings.importSelectNoneBtn}
                          </button>
                        </div>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 max-h-[160px] overflow-y-auto ks-scroll">
                        {vaults.map((v) => {
                          const checked = selectedExportVaultIds.has(v.id);
                          return (
                            <label
                              key={v.id}
                              className="px-2.5 py-1.5 rounded-md bg-[var(--bg-card)] border border-[var(--border-subtle)] flex items-center justify-between gap-2 cursor-pointer"
                            >
                              <span className="inline-flex items-center gap-1.5 min-w-0 text-[var(--text-primary)]">
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  onChange={(e) => {
                                    setExportVaultSelectionTouched(true);
                                    setExportError(null);
                                    setSelectedExportVaultIds((prev) => {
                                      const next = new Set(prev);
                                      if (e.target.checked) {
                                        next.add(v.id);
                                      } else {
                                        next.delete(v.id);
                                      }
                                      return next;
                                    });
                                  }}
                                  className="ks-checkbox shrink-0"
                                />
                                <span
                                  className="w-2 h-2 rounded-full shrink-0"
                                  style={{ backgroundColor: v.color }}
                                />
                                <span className="truncate font-medium">{v.name}</span>
                              </span>
                              <span className="text-[11px] font-mono-tabular text-[var(--text-muted)] shrink-0">
                                {v.itemCount}
                              </span>
                            </label>
                          );
                        })}
                      </div>
                    </div>

                    {exportFormat === 'keysmith' ||
                    exportFormat === 'keysmith_encrypted_json' ||
                    exportFormat === 'kdbx' ? (
                      <div className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] flex flex-col gap-2.5 text-xs">
                        <div className="flex flex-col gap-1">
                          <label
                            htmlFor="settings-export-passphrase"
                            className="font-medium text-[var(--text-secondary)]"
                          >
                            {exportFormat === 'keysmith'
                              ? dict.settings.exportKeysmithPwLabel
                              : exportFormat === 'kdbx'
                                ? dict.settings.exportKdbxPwLabel
                                : dict.settings.optionalPassphrase}
                          </label>
                          <div className="relative flex items-center">
                            <input
                              id="settings-export-passphrase"
                              type={exportPassphraseShow ? 'text' : 'password'}
                              value={exportPassphrase}
                              onChange={(e) => {
                                setExportPassphrase(e.target.value);
                                setExportError(null);
                              }}
                              autoComplete="off"
                              autoCorrect="off"
                              autoCapitalize="off"
                              spellCheck={false}
                              placeholder={
                                exportFormat === 'keysmith'
                                  ? dict.settings.exportKeysmithPwPlaceholder
                                  : exportFormat === 'kdbx'
                                    ? dict.settings.exportKdbxPwPlaceholder
                                    : dict.settings.optionalPassphrase
                              }
                              className="ks-input w-full !pr-9 border-[var(--border-strong)] font-mono-tabular"
                            />
                            <button
                              type="button"
                              onClick={() => setExportPassphraseShow((v) => !v)}
                              aria-label={exportPassphraseShow ? dict.common.hide : dict.common.show}
                              className="absolute right-2 p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                            >
                              {exportPassphraseShow ? <EyeOff size={14} /> : <Eye size={14} />}
                            </button>
                          </div>
                        </div>

                        {(exportFormat === 'keysmith' || exportFormat === 'kdbx') && (
                          <KeyFileInput
                            compact
                            label={
                              exportFormat === 'keysmith'
                                ? dict.settings.exportKeysmithKeyFileLabel
                                : dict.settings.exportKdbxKeyFileLabel
                            }
                            value={exportKdbxKeyFile}
                            onChange={(next) => {
                              setExportKdbxKeyFile(next);
                              setExportError(null);
                            }}
                            onHint={(msg) => {
                              setExportError(msg);
                              showToast({
                                label: dict.settings.tabs.import_export,
                                text: msg,
                                kind: 'warning',
                              });
                            }}
                          />
                        )}
                      </div>
                    ) : (
                      <div className="px-3 py-2.5 rounded-lg bg-amber-500/10 border border-amber-500/35 text-xs text-amber-800 dark:text-amber-300 flex items-start gap-2">
                        <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                        <span className="leading-relaxed">{dict.settings.exportPlaintextWarn}</span>
                      </div>
                    )}

                    {exportError && (
                      <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/30 text-xs text-[var(--status-danger)] flex items-start gap-2">
                        <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                        <span className="break-words">{exportError}</span>
                      </div>
                    )}

                    <div className="flex justify-end">
                      <button
                        type="button"
                        disabled={selectedExportVaultIds.size === 0}
                        onClick={() => {
                          setExportError(null);
                          setExportStep('verify');
                        }}
                        className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-45 text-white text-[13px] font-medium cursor-pointer shrink-0"
                      >
                        <span>{dict.settings.exportNextVerifyBtn}</span>
                      </button>
                    </div>
                  </div>
                )}

                {ioMode === 'export' && exportStep === 'verify' && (
                  <form
                    onSubmit={(e) => void handleExportSubmit(e)}
                    className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3.5"
                  >
                    <div className="flex items-center justify-between gap-2 pb-2 border-b border-[var(--border-subtle)]">
                      <button
                        type="button"
                        disabled={exporting}
                        onClick={() => {
                          setExportStep('config');
                          setExportError(null);
                        }}
                        className="inline-flex items-center gap-1 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
                      >
                        <ArrowLeft size={13} />
                        <span>{dict.settings.exportBackToConfigBtn}</span>
                      </button>
                      <span className="text-xs font-semibold text-[var(--text-primary)] truncate">
                        {dict.settings.exportStepVerifyTitle}
                      </span>
                    </div>

                    <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-xs">
                      <span className="font-medium text-[var(--text-primary)] truncate">
                        {formatLabel(exportFormat)}
                      </span>
                      <span className="px-1.5 py-0.2 rounded bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[10.5px] font-mono-tabular shrink-0">
                        {fmt(dict.settings.exportVaultsSelectedBadge, {
                          selected: selectedExportVaultIds.size,
                          total: vaults.length,
                        })}
                      </span>
                    </div>

                    <div className="flex flex-col gap-2.5">
                      <div className="flex flex-col gap-1">
                        <label
                          htmlFor="settings-export-master-pw"
                          className="text-xs font-medium text-[var(--text-secondary)]"
                        >
                          {dict.settings.exportCurrentPwLabel}
                        </label>
                        <div className="relative flex items-center">
                          <input
                            ref={exportMasterPwRef}
                            id="settings-export-master-pw"
                            type={exportMasterPwShow ? 'text' : 'password'}
                            required
                            value={exportMasterPw}
                            onChange={(e) => {
                              setExportMasterPw(e.target.value);
                              setExportError(null);
                            }}
                            autoComplete="off"
                            autoCorrect="off"
                            autoCapitalize="off"
                            spellCheck={false}
                            placeholder={dict.settings.exportCurrentPwPlaceholder}
                            className="ks-input w-full !pr-9 border-[var(--border-strong)] font-mono-tabular"
                          />
                          <button
                            type="button"
                            onClick={() => setExportMasterPwShow((v) => !v)}
                            aria-label={exportMasterPwShow ? dict.common.hide : dict.common.show}
                            className="absolute right-2 p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                          >
                            {exportMasterPwShow ? <EyeOff size={14} /> : <Eye size={14} />}
                          </button>
                        </div>
                      </div>

                      {localMode && local?.requiresKeyFile && (
                        <KeyFileInput
                          compact
                          label={dict.localVault.keyFileSectionLabel}
                          value={verifyKeyFile}
                          onChange={(next) => {
                            setVerifyKeyFile(next);
                            setExportError(null);
                          }}
                          onHint={(msg) => {
                            setExportError(msg);
                            showToast({
                              label: dict.settings.tabs.import_export,
                              text: msg,
                              kind: 'warning',
                            });
                          }}
                        />
                      )}
                    </div>

                    {exportError && (
                      <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/30 text-xs text-[var(--status-danger)] flex items-start gap-2">
                        <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                        <span className="break-words">{exportError}</span>
                      </div>
                    )}

                    <div className="flex justify-end">
                      <button
                        type="submit"
                        disabled={exporting || !exportMasterPw || selectedExportVaultIds.size === 0}
                        className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-45 text-white text-[13px] font-medium cursor-pointer shrink-0"
                      >
                        {exporting ? (
                          <Loader2 size={14} className="animate-spin" />
                        ) : (
                          <ArrowUpFromLine size={14} />
                        )}
                        {exporting ? dict.settings.exporting : dict.settings.exportConfirmBtn}
                      </button>
                    </div>
                  </form>
                )}

                {/* Local Encrypted Snapshots */}
                <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="flex items-start gap-2">
                      <History size={15} className="text-[var(--accent-primary)] shrink-0 mt-0.5" />
                      <div>
                        <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                          {dict.settings.snapshotsTitle}
                        </h2>
                        <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                          {dict.settings.snapshotsDesc}
                        </p>
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={snapshotBusy}
                      onClick={async () => {
                        setSnapshotBusy(true);
                        try {
                          await tauriClient.snapshotCreate();
                          const list = await tauriClient.snapshotList();
                          setSnapshots(list);
                          showToast({
                            label: dict.settings.snapshotsTitle,
                            text: dict.settings.snapshotCreateBtn,
                            kind: 'info',
                          });
                        } catch (err) {
                          showToast({
                            label: dict.settings.snapshotsTitle,
                            text: err instanceof Error ? err.message : String(err),
                            kind: 'warning',
                          });
                        } finally {
                          setSnapshotBusy(false);
                        }
                      }}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-50 text-white text-xs font-medium cursor-pointer shrink-0"
                    >
                      <Plus size={13} />
                      {dict.settings.snapshotCreateBtn}
                    </button>
                  </div>

                  <div className="flex items-center justify-between gap-3 pt-1">
                    <span className="text-xs text-[var(--text-secondary)]">
                      {dict.settings.snapshotIntervalLabel}
                    </span>
                    <select
                      value={appSettings.snapshotIntervalDays ?? 1}
                      onChange={(e) =>
                        void updateAppSettings({ snapshotIntervalDays: Number(e.target.value) })
                      }
                      className="ks-select min-w-[140px]"
                    >
                      <option value={0}>{dict.settings.never}</option>
                      <option value={1}>{dict.settings.days1}</option>
                      <option value={7}>{dict.settings.days7}</option>
                    </select>
                  </div>

                  {snapshots.length === 0 ? (
                    <div className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-xs text-center text-[var(--text-muted)]">
                      {dict.settings.snapshotEmpty}
                    </div>
                  ) : (
                    <div className="divide-y divide-[var(--border-subtle)] rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)]">
                      {snapshots.map((snap) => (
                        <div
                          key={snap.id}
                          className="px-3 py-2 flex flex-col gap-2 text-xs"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div className="min-w-0">
                              <div className="font-medium text-[var(--text-primary)] truncate">
                                {formatDateTime(snap.createdAt)}
                              </div>
                              <div className="text-[11px] text-[var(--text-muted)] font-mono-tabular">
                                {snap.vaultCount} vaults · {snap.itemCount} items ·{' '}
                                {Math.max(1, Math.round(snap.sizeBytes / 1024))} KB
                              </div>
                            </div>
                            {confirmRestoreSnapId !== snap.id && (
                              <div className="flex items-center gap-1.5 shrink-0">
                                <button
                                  type="button"
                                  disabled={snapshotBusy}
                                  onClick={() => setConfirmRestoreSnapId(snap.id)}
                                  className="px-2.5 py-1 rounded-md bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[11px] font-medium text-[var(--text-primary)] cursor-pointer shrink-0 whitespace-nowrap"
                                >
                                  {dict.settings.snapshotRestoreBtn}
                                </button>
                                <button
                                  type="button"
                                  disabled={snapshotBusy}
                                  onClick={async () => {
                                    await tauriClient.snapshotDelete(snap.id);
                                    setSnapshots((prev) => prev.filter((x) => x.id !== snap.id));
                                  }}
                                  aria-label={dict.common.delete}
                                  className="p-1.5 rounded-md hover:bg-[var(--status-danger)]/10 text-[var(--text-muted)] hover:text-[var(--status-danger)] cursor-pointer shrink-0"
                                >
                                  <Trash2 size={12} />
                                </button>
                              </div>
                            )}
                          </div>
                          {confirmRestoreSnapId === snap.id && (
                            <div className="p-2 rounded-md bg-[var(--status-warning)]/10 border border-[var(--status-warning)]/30 flex flex-wrap items-center justify-between gap-2">
                              <span className="text-[11px] text-[var(--status-warning)] flex-1 min-w-[180px] leading-snug">
                                {dict.settings.confirmRestoreText}
                              </span>
                              <div className="flex items-center gap-1.5 shrink-0">
                                <button
                                  type="button"
                                  disabled={snapshotBusy}
                                  onClick={() => setConfirmRestoreSnapId(null)}
                                  className="px-2.5 py-1 rounded-md bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[11px] text-[var(--text-secondary)] cursor-pointer shrink-0 whitespace-nowrap"
                                >
                                  {dict.common.cancel}
                                </button>
                                <button
                                  type="button"
                                  disabled={snapshotBusy}
                                  onClick={async () => {
                                    setSnapshotBusy(true);
                                    setConfirmRestoreSnapId(null);
                                    try {
                                      const res = await tauriClient.snapshotRestore(snap.id);
                                      await refreshAll(getFilter());
                                      showToast({
                                        label: dict.settings.snapshotsTitle,
                                        text: fmt(dict.settings.importSummary, {
                                          vaults: res.importedVaults,
                                          items: res.importedItems,
                                          skipped: res.skippedItems,
                                        }),
                                        kind: 'info',
                                      });
                                    } catch (err) {
                                      showToast({
                                        label: dict.settings.snapshotsTitle,
                                        text: err instanceof Error ? err.message : String(err),
                                        kind: 'warning',
                                      });
                                    } finally {
                                      setSnapshotBusy(false);
                                    }
                                  }}
                                  className="px-2.5 py-1 rounded-md bg-[var(--status-warning)] hover:opacity-90 text-[11px] font-medium text-white cursor-pointer shrink-0 whitespace-nowrap"
                                >
                                  {dict.common.confirm}
                                </button>
                              </div>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
              );
            })()}

            {tab === 'sync' && (() => {
              const syncMode: SyncMode = appSettings.syncMode ?? 'auto';
              const channelLabel =
                syncMode === 'manual'
                  ? dict.settings.syncChannelPaused
                  : syncStatus.signalrConnected
                    ? dict.settings.syncChannelLive
                    : dict.settings.syncChannelPolling;
              const channelHealthy = syncMode !== 'manual';

              const localSyncStateLabel =
                local?.syncState === 'needs_password'
                  ? dict.localVault.syncStateNeedsPassword
                  : local?.syncState === 'conflict_copies_found'
                    ? fmt(dict.localVault.syncStateConflictCopies, {
                        count: local.conflictCopyCount || 1,
                      })
                    : local?.syncState === 'target_unavailable'
                      ? dict.localVault.syncStateTargetUnavailable
                      : local?.syncState === 'pending'
                        ? dict.localVault.syncStatePending
                        : dict.localVault.syncStateSynced;

              const handlePickNewTarget = async () => {
                try {
                  const picked = await tryNativePickFilePath({
                    mode: 'save',
                    title: dict.localVault.chooseSaveLocation,
                    extensions: ['keysmith'],
                    defaultName:
                      local?.targetPath.split(/[/\\]/).pop() || 'keysmith-vault.keysmith',
                  });
                  if (picked) {
                    setLocalTargetDraft(picked);
                  } else {
                    showToast({
                      label: dict.localVault.changeTargetTitle,
                      text: dict.localVault.errLocalFileDialogHint,
                      kind: 'info',
                    });
                  }
                } catch (err) {
                  showToast({
                    label: dict.localVault.changeTargetTitle,
                    text: formatLocalVaultError(err, dict),
                    kind: 'warning',
                  });
                }
              };

              const handleSaveTarget = async (e: React.FormEvent) => {
                e.preventDefault();
                const clean = localTargetDraft.trim();
                if (!clean) return;
                setLocalTargetBusy(true);
                try {
                  await setLocalTarget(clean);
                  showToast({
                    label: dict.localVault.changeTargetTitle,
                    text: fmt(dict.localVault.changeTargetSuccessToast, { path: clean }),
                    kind: 'info',
                  });
                } catch (err) {
                  showToast({
                    label: dict.localVault.changeTargetTitle,
                    text: formatLocalVaultError(err, dict),
                    kind: 'warning',
                  });
                } finally {
                  setLocalTargetBusy(false);
                }
              };

              const handleChangeCredentialsSubmit = async (e: React.FormEvent) => {
                e.preventDefault();
                setChangeCredsError(null);
                if (newMasterPw !== confirmNewMasterPw) {
                  setChangeCredsError(dict.auth.passwordMismatch);
                  return;
                }
                setChangeCredsBusy(true);
                try {
                  await changeLocalCredentials({
                    oldMasterPassword: oldMasterPw,
                    oldKeyFilePath: oldKeyFile.path.trim() || undefined,
                    newMasterPassword: newMasterPw,
                    newKeyFilePath:
                      newKeyFileMode === 'existing' ? newKeyFile.path.trim() || undefined : undefined,
                    kdfIterations: credKdfIters,
                    kdfMemoryMib: credKdfMemory,
                    kdfParallelism: credKdfParallel,
                  });
                  setOldMasterPw('');
                  setOldKeyFile({ path: '' });
                  setNewMasterPw('');
                  setConfirmNewMasterPw('');
                  setNewKeyFile({ path: '' });
                  setChangeCredsOpen(false);
                  showToast({
                    label: dict.localVault.changeCredsTitle,
                    text: dict.localVault.changeCredsSuccessToast,
                    kind: 'info',
                  });
                } catch (err) {
                  setChangeCredsError(formatLocalVaultError(err, dict));
                } finally {
                  setChangeCredsBusy(false);
                }
              };

              const totalSwitcherCount = savedAccounts.length + localProfiles.length;

              return (
              <div className="flex flex-col gap-3.5 text-[13px]">
                {localMode && local ? (
                  <>
                    {/* Local Vault Metadata & File Sync Status */}
                    <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2">
                      <div className="flex items-center justify-between gap-2 pb-1 border-b border-[var(--border-subtle)]">
                        <span className="font-semibold text-[var(--text-primary)] flex items-center gap-1.5">
                          <HardDrive size={14} className="text-[var(--accent-primary)]" />
                          {dict.localVault.settingsSectionTitle}
                        </span>
                        <span className="px-2 py-0.5 rounded-full bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[10.5px] font-medium">
                          {dict.localVault.localBadge}
                        </span>
                      </div>

                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[var(--text-secondary)]">{dict.localVault.vaultNameLabel}</span>
                        <span className="font-medium text-[var(--text-primary)] truncate">
                          {local.displayName}
                        </span>
                      </div>

                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[var(--text-secondary)]">{dict.localVault.vaultIdLabel}</span>
                        <span className="font-mono-tabular text-xs text-[var(--text-primary)]">
                          {local.vaultId}
                        </span>
                      </div>

                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[var(--text-secondary)]">{dict.settings.kdfLabel}</span>
                        <span className="font-mono-tabular text-[var(--text-primary)]">{kdfType}</span>
                      </div>

                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[var(--text-secondary)]">{dict.localVault.revisionLabel}</span>
                        <span className="font-mono-tabular text-[var(--text-primary)]">#{local.revision}</span>
                      </div>

                      <div className="flex items-center justify-between gap-2">
                        <span className="text-[var(--text-secondary)]">{dict.localVault.syncStatusLabel}</span>
                        <span
                          className={`inline-flex items-center gap-1.5 font-medium ${
                            local.syncState === 'needs_password'
                              ? 'text-[var(--status-danger)]'
                              : local.syncState === 'synced'
                                ? 'text-[var(--status-success)]'
                                : 'text-[var(--status-warning)]'
                          }`}
                        >
                          <span
                            className={`w-2 h-2 rounded-full ${
                              local.syncState === 'needs_password'
                                ? 'bg-[var(--status-danger)]'
                                : local.syncState === 'synced'
                                  ? 'bg-[var(--status-success)]'
                                  : 'bg-[var(--status-warning)]'
                            }`}
                          />
                          {localSyncStateLabel}
                        </span>
                      </div>

                      {local.lastPushedAt && (
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[var(--text-secondary)]">{dict.localVault.lastPushedLabel}</span>
                          <span className="font-mono-tabular text-xs text-[var(--text-primary)]">
                            {formatDateTime(local.lastPushedAt)}
                          </span>
                        </div>
                      )}

                      <div className="pt-1 flex items-start gap-1.5 min-w-0">
                        <code
                          title={local.targetPath}
                          className="flex-1 min-w-0 font-mono-tabular text-[11px] leading-snug px-2.5 py-1.5 rounded bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-[var(--text-primary)] break-all select-all"
                        >
                          {local.targetPath}
                        </code>
                        <button
                          type="button"
                          onClick={() => {
                            void tauriClient.clipboardCopySecret(
                              local.targetPath,
                              dict.localVault.targetFileLabel,
                              false,
                            );
                            setCopiedLocalTarget(true);
                            setTimeout(() => setCopiedLocalTarget(false), 1500);
                          }}
                          aria-label={dict.common.copy}
                          className="p-1.5 rounded hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] cursor-pointer shrink-0"
                        >
                          {copiedLocalTarget ? (
                            <Check size={13} className="text-[var(--status-success)]" />
                          ) : (
                            <Copy size={13} />
                          )}
                        </button>
                      </div>

                      {local.readOnlyHigherMinor && (
                        <div className="mt-1 px-2.5 py-1.5 rounded-lg bg-amber-500/10 border border-amber-500/30 text-xs text-amber-700 dark:text-amber-300">
                          {dict.localVault.readOnlyHigherMinorBanner}
                        </div>
                      )}

                      {local.syncState === 'conflict_copies_found' && (
                        <button
                          type="button"
                          onClick={() => {
                            setSettingsOpen(false);
                            setConflictCopiesModalOpen(true);
                          }}
                          className="mt-1 px-3 py-2 rounded-lg bg-amber-600 hover:bg-amber-700 text-white text-xs font-medium cursor-pointer self-start"
                        >
                          {dict.localVault.conflictModalTitle}
                        </button>
                      )}

                      {local.syncState === 'needs_password' && (
                        <button
                          type="button"
                          onClick={() => {
                            setSettingsOpen(false);
                            setNeedsPasswordModalOpen(true);
                          }}
                          className="mt-1 px-3 py-2 rounded-lg bg-[var(--status-danger)] hover:opacity-90 text-white text-xs font-medium cursor-pointer self-start"
                        >
                          {dict.localVault.needsPwModalTitle}
                        </button>
                      )}
                    </div>

                    {/* Change Sync Target */}
                    <form
                      onSubmit={(e) => void handleSaveTarget(e)}
                      className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2.5"
                    >
                      <div>
                        <div className="font-semibold text-[var(--text-primary)]">
                          {dict.localVault.changeTargetTitle}
                        </div>
                        <div className="text-xs text-[var(--text-secondary)] mt-0.5">
                          {dict.localVault.changeTargetDesc}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5">
                        <input
                          type="text"
                          value={localTargetDraft}
                          onChange={(e) => setLocalTargetDraft(e.target.value)}
                          placeholder={dict.localVault.targetPathPlaceholder}
                          className="ks-input flex-1 font-mono-tabular border-[var(--border-strong)]"
                        />
                        <button
                          type="button"
                          onClick={() => void handlePickNewTarget()}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                        >
                          <FolderOpen size={13} />
                          {dict.localVault.browseBtn}
                        </button>
                        <button
                          type="submit"
                          disabled={
                            localTargetBusy ||
                            !localTargetDraft.trim() ||
                            localTargetDraft.trim() === local.targetPath
                          }
                          className="px-3 py-1.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-45 text-white text-xs font-medium cursor-pointer shrink-0"
                        >
                          {dict.localVault.changeTargetBtn}
                        </button>
                      </div>
                    </form>

                    {/* Change Master Password / Key File & KDF */}
                    <div className="rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
                      <div className="p-3.5 flex items-center justify-between gap-3">
                        <div>
                          <div className="font-semibold text-[var(--text-primary)]">
                            {dict.localVault.changeCredsTitle}
                          </div>
                          <div className="text-xs text-[var(--text-secondary)] mt-0.5">
                            {dict.localVault.changeCredsDesc}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => setChangeCredsOpen((v) => !v)}
                          className="px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                        >
                          {changeCredsOpen ? dict.common.close : dict.common.edit}
                        </button>
                      </div>

                      {changeCredsOpen && (
                        <form
                          onSubmit={(e) => void handleChangeCredentialsSubmit(e)}
                          className="p-3.5 border-t border-[var(--border-subtle)] bg-[var(--bg-detail)]/40 flex flex-col gap-3 text-xs"
                        >
                          <div className="p-2.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2">
                            <div className="flex items-center justify-between gap-2">
                              <label className="font-medium text-[var(--text-secondary)]">
                                {dict.localVault.oldMasterPasswordLabel}
                              </label>
                              <button
                                type="button"
                                onClick={() => setChangeCredsShowPw((v) => !v)}
                                aria-label={changeCredsShowPw ? dict.common.hide : dict.common.show}
                                className="inline-flex items-center gap-1 text-[11px] text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                              >
                                {changeCredsShowPw ? <EyeOff size={12} /> : <Eye size={12} />}
                                <span>{changeCredsShowPw ? dict.common.hide : dict.common.show}</span>
                              </button>
                            </div>
                            <input
                              type={changeCredsShowPw ? 'text' : 'password'}
                              required
                              value={oldMasterPw}
                              onChange={(e) => setOldMasterPw(e.target.value)}
                              className="ks-input w-full border-[var(--border-strong)] font-mono-tabular"
                            />
                            {local.requiresKeyFile && (
                              <KeyFileInput
                                compact
                                allowBytesFallback={false}
                                label={dict.localVault.oldKeyFileLabel}
                                value={oldKeyFile}
                                onChange={setOldKeyFile}
                                onHint={(m) => setChangeCredsError(m)}
                              />
                            )}
                          </div>

                          <div className="pt-1 border-t border-[var(--border-subtle)] flex flex-col gap-2.5">
                            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                              <div>
                                <label className="block font-medium text-[var(--text-secondary)] mb-1">
                                  {dict.localVault.newMasterPasswordLabel}
                                </label>
                                <input
                                  type={changeCredsShowPw ? 'text' : 'password'}
                                  required
                                  value={newMasterPw}
                                  onChange={(e) => setNewMasterPw(e.target.value)}
                                  className="ks-input w-full border-[var(--border-strong)] font-mono-tabular"
                                />
                              </div>
                              <div>
                                <label className="block font-medium text-[var(--text-secondary)] mb-1">
                                  {dict.localVault.confirmNewMasterPasswordLabel}
                                </label>
                                <input
                                  type={changeCredsShowPw ? 'text' : 'password'}
                                  required
                                  value={confirmNewMasterPw}
                                  onChange={(e) => setConfirmNewMasterPw(e.target.value)}
                                  className="ks-input w-full border-[var(--border-strong)] font-mono-tabular"
                                />
                              </div>
                            </div>

                            <div className="flex flex-col gap-1.5">
                              <span className="font-medium text-[var(--text-secondary)]">
                                {dict.localVault.newKeyFileLabel}
                              </span>
                              <select
                                value={newKeyFileMode}
                                onChange={(e) =>
                                  setNewKeyFileMode(e.target.value as 'none' | 'existing')
                                }
                                className="ks-select w-full"
                              >
                                <option value="none">{dict.localVault.keyFileModeNone}</option>
                                <option value="existing">{dict.localVault.keyFileModeExisting}</option>
                              </select>
                              {newKeyFileMode === 'existing' && (
                                <KeyFileInput
                                  compact
                                  allowBytesFallback={false}
                                  value={newKeyFile}
                                  onChange={setNewKeyFile}
                                  onHint={(m) => setChangeCredsError(m)}
                                />
                              )}
                            </div>
                          </div>

                          <div className="rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
                            <button
                              type="button"
                              onClick={() => setChangeCredsAdvancedKdfOpen((v) => !v)}
                              className="w-full px-3 py-2 flex items-center justify-between text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                            >
                              <span className="font-medium">{dict.localVault.advancedKdfTitle}</span>
                              {changeCredsAdvancedKdfOpen ? (
                                <ChevronDown size={13} />
                              ) : (
                                <ChevronRight size={13} />
                              )}
                            </button>
                            {changeCredsAdvancedKdfOpen && (
                              <div className="p-2.5 border-t border-[var(--border-subtle)] grid grid-cols-3 gap-2">
                                <label className="flex flex-col gap-1">
                                  <span className="text-[11px] text-[var(--text-muted)]">
                                    {dict.localVault.kdfIterationsLabel}
                                  </span>
                                  <input
                                    type="number"
                                    min={1}
                                    max={32}
                                    value={credKdfIters}
                                    onChange={(e) =>
                                      setCredKdfIters(
                                        Math.min(32, Math.max(1, Number(e.target.value) || 3)),
                                      )
                                    }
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
                                    value={credKdfMemory}
                                    onChange={(e) =>
                                      setCredKdfMemory(
                                        Math.min(1024, Math.max(16, Number(e.target.value) || 64)),
                                      )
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
                                    value={credKdfParallel}
                                    onChange={(e) =>
                                      setCredKdfParallel(
                                        Math.min(16, Math.max(1, Number(e.target.value) || 4)),
                                      )
                                    }
                                    className="ks-input font-mono-tabular border-[var(--border-strong)]"
                                  />
                                </label>
                              </div>
                            )}
                          </div>

                          {changeCredsError && (
                            <div className="px-2.5 py-1.5 rounded-md bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/25 text-[var(--status-danger)]">
                              {changeCredsError}
                            </div>
                          )}

                          <div className="flex justify-end pt-1">
                            <button
                              type="submit"
                              disabled={changeCredsBusy || !oldMasterPw || !newMasterPw}
                              className="px-3.5 py-1.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-45 text-white font-medium cursor-pointer"
                            >
                              {dict.localVault.changeCredsBtn}
                            </button>
                          </div>
                        </form>
                      )}
                    </div>

                    {/* Local Emergency Kit Shortcut */}
                    <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="font-semibold text-[var(--text-primary)]">
                          {dict.settings.emergencyKitTitle}
                        </div>
                        <div className="text-xs text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                          {dict.localVault.emergencyKitLocalDesc}
                        </div>
                      </div>
                      <button
                        type="button"
                        disabled={emergencyBusy}
                        onClick={async () => {
                          setEmergencyBusy(true);
                          try {
                            const res = await tauriClient.localVaultExportEmergencyKit();
                            const saved = await saveExportResult(res, {
                              mimeType: 'application/pdf',
                              isBase64: true,
                              title: dict.settings.emergencyKitTitle,
                              extensions: ['pdf'],
                            });
                            if (!saved.saved) return;
                            showToast({
                              label: dict.settings.emergencyKitTitle,
                              text: saved.path ?? res.fileName,
                              kind: 'info',
                            });
                          } catch (err) {
                            showToast({
                              label: dict.settings.emergencyKitTitle,
                              text: err instanceof Error ? err.message : String(err),
                              kind: 'warning',
                            });
                          } finally {
                            setEmergencyBusy(false);
                          }
                        }}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                      >
                        <FileText size={13} />
                        {dict.localVault.exportEmergencyNowBtn}
                      </button>
                    </div>
                  </>
                ) : (
                  <>
                    {/* Cloud Account & SignalR Status */}
                    <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2">
                      <div className="flex items-center justify-between">
                        <span className="text-[var(--text-secondary)]">{dict.settings.currentAccount}</span>
                        <span className="font-medium text-[var(--text-primary)]">{email}</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-[var(--text-secondary)]">{dict.settings.serverAddress}</span>
                        <span className="font-mono-tabular text-[var(--text-primary)]">{serverUrl}</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-[var(--text-secondary)]">{dict.settings.kdfLabel}</span>
                        <span className="font-mono-tabular text-[var(--text-primary)]">{kdfType}</span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-[var(--text-secondary)]">{dict.settings.pendingChanges}</span>
                        <span
                          className={`font-mono-tabular ${
                            syncStatus.pendingCount > 0
                              ? 'text-[var(--status-warning)] font-medium'
                              : 'text-[var(--text-primary)]'
                          }`}
                        >
                          {fmt(dict.settings.pendingCount, { count: syncStatus.pendingCount })}
                        </span>
                      </div>
                      <div className="flex items-center justify-between">
                        <span className="text-[var(--text-secondary)]">{dict.settings.realtimeSync}</span>
                        <span
                          className={`inline-flex items-center gap-1.5 font-medium ${
                            channelHealthy ? 'text-[var(--status-success)]' : 'text-[var(--text-secondary)]'
                          }`}
                        >
                          <span
                            className={`w-2 h-2 rounded-full ${
                              channelHealthy ? 'bg-[var(--status-success)]' : 'bg-[var(--text-muted)]'
                            }`}
                          />
                          {channelLabel}
                        </span>
                      </div>
                      {syncStatus.message ? (
                        <div
                          className={`mt-1 rounded-lg px-2.5 py-2 text-[11.5px] leading-relaxed break-all ${
                            syncStatus.state === 'error'
                              ? 'bg-[var(--status-danger)]/10 text-[var(--status-danger)] border border-[var(--status-danger)]/25'
                              : 'bg-[var(--status-warning)]/10 text-[var(--status-warning)] border border-[var(--status-warning)]/25'
                          }`}
                        >
                          {syncStatus.message}
                        </div>
                      ) : null}
                    </div>

                    <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="font-semibold text-[var(--text-primary)]">
                          {dict.settings.twoFactorRememberedTitle}
                        </div>
                        <div className="text-xs text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                          {twoFactorDeviceRemembered
                            ? dict.settings.twoFactorRememberedDesc
                            : dict.settings.twoFactorNotRememberedDesc}
                        </div>
                      </div>
                      {twoFactorDeviceRemembered ? (
                        <button
                          type="button"
                          disabled={forgetting2faDevice}
                          onClick={async () => {
                            setForgetting2faDevice(true);
                            try {
                              await tauriClient.authForgetTwoFactorDevice();
                              setTwoFactorDeviceRemembered(false);
                              showToast({
                                label: dict.settings.twoFactorRememberedTitle,
                                text: dict.settings.twoFactorDeviceForgottenToast,
                                kind: 'info',
                              });
                            } catch (err) {
                              showToast({
                                label: dict.settings.twoFactorRememberedTitle,
                                text: err instanceof Error ? err.message : String(err),
                                kind: 'warning',
                              });
                            } finally {
                              setForgetting2faDevice(false);
                            }
                          }}
                          className="px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] disabled:opacity-50 cursor-pointer shrink-0 whitespace-nowrap"
                        >
                          {dict.settings.twoFactorForgetDeviceBtn}
                        </button>
                      ) : (
                        serverUrl && (
                          <button
                            type="button"
                            onClick={() => void openExternalUrl(serverUrl)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0 whitespace-nowrap"
                          >
                            <ExternalLink size={12} />
                            {dict.settings.twoFactorManageWebVaultBtn}
                          </button>
                        )
                      )}
                    </div>

                    <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex items-center justify-between gap-3">
                      <div className="min-w-0">
                        <div className="font-semibold text-[var(--text-primary)]">{dict.settings.syncModeLabel}</div>
                        <div className="text-xs text-[var(--text-secondary)] mt-0.5 leading-relaxed">
                          {syncMode === 'auto' ? dict.settings.syncModeAutoDesc : dict.settings.syncModeManualDesc}
                        </div>
                      </div>
                      <select
                        value={syncMode}
                        onChange={(e) => {
                          const nextMode = e.target.value as SyncMode;
                          void updateAppSettings({ syncMode: nextMode });
                        }}
                        className="ks-select text-xs shrink-0"
                      >
                        <option value="auto">{dict.settings.syncModeAuto}</option>
                        <option value="manual">{dict.settings.syncModeManual}</option>
                      </select>
                    </div>

                    <form
                      onSubmit={(e) => void handleProfileSave(e)}
                      className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex items-end justify-between gap-3"
                    >
                      <div className="flex-1">
                        <label htmlFor="sync-profile-name" className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
                          {dict.auth.displayName}
                        </label>
                        <input
                          id="sync-profile-name"
                          type="text"
                          value={profileNameDraft}
                          onChange={(e) => setProfileNameDraft(e.target.value)}
                          className="ks-input w-full border-[var(--border-strong)]"
                        />
                      </div>
                      <button
                        type="submit"
                        className="min-h-[34px] px-3.5 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                      >
                        {dict.common.save}
                      </button>
                    </form>
                  </>
                )}

                {totalSwitcherCount > 0 && (
                  <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-[var(--text-primary)]">
                        {fmt(dict.settings.cachedAccounts, { count: totalSwitcherCount })}
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          setSettingsOpen(false);
                          startAddingAccount();
                        }}
                        className="inline-flex items-center gap-1 text-xs font-medium text-[var(--accent-primary)] hover:underline cursor-pointer"
                      >
                        <UserPlus size={13} />
                        {dict.settings.addAccountBtn}
                      </button>
                    </div>
                    <div className="flex flex-col gap-1.5">
                      {localProfiles.map((prof) => {
                        const isActiveLocal = localMode && local?.vaultId === prof.vaultId;
                        return (
                          <div
                            key={`local:${prof.vaultId}`}
                            className="px-3 py-2 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] flex items-center justify-between gap-2"
                          >
                            <div className="min-w-0 flex-1">
                              <div className="flex items-center gap-1.5">
                                <HardDrive size={12} className="text-[var(--accent-primary)] shrink-0" />
                                <span className="font-medium text-[var(--text-primary)] truncate">
                                  {prof.displayName}
                                </span>
                                <span className="px-1.5 py-0.2 rounded bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[9.5px] font-medium shrink-0">
                                  {dict.localVault.localBadge}
                                </span>
                              </div>
                              <div
                                title={prof.targetPath}
                                className="text-xs font-mono-tabular text-[var(--text-muted)] truncate mt-0.5"
                              >
                                {prof.targetPath}
                              </div>
                            </div>
                            {isActiveLocal ? (
                              <span className="px-2.5 py-0.5 rounded-full bg-[var(--bg-selected)] text-[var(--accent-primary)] text-xs font-medium shrink-0">
                                {dict.settings.currentActive}
                              </span>
                            ) : confirmRemoveLocalId === prof.vaultId ? (
                              <div className="flex items-center gap-1.5 shrink-0">
                                <button
                                  type="button"
                                  onClick={() => setConfirmRemoveLocalId(null)}
                                  className="px-2.5 py-1 rounded-md border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-xs text-[var(--text-secondary)] cursor-pointer shrink-0 whitespace-nowrap"
                                >
                                  {dict.common.cancel}
                                </button>
                                <button
                                  type="button"
                                  onClick={async () => {
                                    setConfirmRemoveLocalId(null);
                                    try {
                                      await removeLocalProfile(prof.vaultId);
                                      showToast({
                                        label: prof.displayName,
                                        text: dict.localVault.removeFromRecentBtn,
                                        kind: 'info',
                                      });
                                    } catch (err) {
                                      showToast({
                                        label: prof.displayName,
                                        text: err instanceof Error ? err.message : String(err),
                                        kind: 'warning',
                                      });
                                    }
                                  }}
                                  className="px-2.5 py-1 rounded-md bg-[var(--status-danger)] hover:opacity-90 text-xs font-medium text-white cursor-pointer shrink-0 whitespace-nowrap"
                                >
                                  {dict.common.confirm}
                                </button>
                              </div>
                            ) : (
                              <div className="flex items-center gap-1.5 shrink-0">
                                <button
                                  type="button"
                                  onClick={async () => {
                                    setSettingsOpen(false);
                                    try {
                                      await switchLocalVault(prof.vaultId);
                                    } catch (err) {
                                      showToast({
                                        label: prof.displayName,
                                        text: err instanceof Error ? err.message : String(err),
                                        kind: 'warning',
                                      });
                                      setPendingLocalAuthTarget({
                                        kind: 'open_local',
                                        path: prof.targetPath,
                                      });
                                      startAddingAccount();
                                    }
                                  }}
                                  className="px-3 py-1.5 rounded-md border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                                >
                                  {dict.settings.switchBtn}
                                </button>
                                <button
                                  type="button"
                                  title={dict.localVault.removeFromRecentConfirm}
                                  aria-label={dict.localVault.removeFromRecentBtn}
                                  onClick={() => setConfirmRemoveLocalId(prof.vaultId)}
                                  className="p-1.5 rounded-md border border-[var(--status-danger)]/35 text-[var(--status-danger)] hover:bg-[var(--status-danger)]/10 cursor-pointer shrink-0"
                                >
                                  <Trash2 size={13} />
                                </button>
                              </div>
                            )}
                          </div>
                        );
                      })}
                      {savedAccounts.map((acct) => {
                        const isActiveCloud = !localMode && acct.isActive;
                        const isConfirming = confirmRemoveCloudId === acct.id;
                        const isRemoving = removingCloudId === acct.id;
                        return (
                          <div
                            key={acct.id}
                            className="px-3 py-2 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] flex flex-col gap-2"
                          >
                            <div className="flex items-center justify-between gap-2">
                              <div className="min-w-0">
                                <div className="flex items-center gap-1.5">
                                  <Cloud size={12} className="text-[var(--text-muted)] shrink-0" />
                                  <span className="font-medium text-[var(--text-primary)] truncate">
                                    {acct.email}
                                  </span>
                                </div>
                                <div className="text-xs text-[var(--text-muted)] truncate mt-0.5">
                                  {acct.serverUrl}
                                </div>
                              </div>
                              {isActiveCloud ? (
                                <span className="px-2.5 py-0.5 rounded-full bg-[var(--bg-selected)] text-[var(--accent-primary)] text-xs font-medium shrink-0">
                                  {dict.settings.currentActive}
                                </span>
                              ) : (
                                <div className="flex items-center gap-1.5 shrink-0">
                                  <button
                                    type="button"
                                    onClick={async () => {
                                      setSettingsOpen(false);
                                      try {
                                        await switchAccount(acct.id);
                                      } catch (err) {
                                        showToast({
                                          label: acct.email,
                                          text: err instanceof Error ? err.message : String(err),
                                          kind: 'warning',
                                        });
                                      }
                                    }}
                                    className="px-3 py-1.5 rounded-md border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                                  >
                                    {dict.settings.switchBtn}
                                  </button>
                                  <button
                                    type="button"
                                    title={dict.settings.removeAccountBtn}
                                    aria-label={dict.settings.removeAccountBtn}
                                    onClick={() =>
                                      setConfirmRemoveCloudId((cur) => (cur === acct.id ? null : acct.id))
                                    }
                                    className="p-1.5 rounded-md border border-[var(--status-danger)]/35 text-[var(--status-danger)] hover:bg-[var(--status-danger)]/10 cursor-pointer shrink-0"
                                  >
                                    <Trash2 size={13} />
                                  </button>
                                </div>
                              )}
                            </div>
                            {isConfirming && (
                              <div className="p-2 rounded-md bg-[var(--status-danger)]/8 border border-[var(--status-danger)]/25 flex flex-wrap items-center justify-between gap-2">
                                <span className="text-xs text-[var(--status-danger)] flex-1 min-w-[200px] leading-snug">
                                  {fmt(dict.settings.removeAccountConfirm, { email: acct.email })}
                                </span>
                                <div className="flex items-center gap-1.5 shrink-0">
                                  <button
                                    type="button"
                                    disabled={isRemoving}
                                    onClick={() => setConfirmRemoveCloudId(null)}
                                    className="px-2.5 py-1 rounded-md border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-xs text-[var(--text-secondary)] cursor-pointer shrink-0 whitespace-nowrap disabled:opacity-50"
                                  >
                                    {dict.common.cancel}
                                  </button>
                                  <button
                                    type="button"
                                    disabled={isRemoving}
                                    onClick={async () => {
                                      setRemovingCloudId(acct.id);
                                      try {
                                        await removeAccount(acct.id, true);
                                        setConfirmRemoveCloudId(null);
                                        showToast({
                                          label: acct.email,
                                          text: dict.settings.accountRemovedToast,
                                          kind: 'info',
                                        });
                                      } catch (err) {
                                        showToast({
                                          label: acct.email,
                                          text: err instanceof Error ? err.message : String(err),
                                          kind: 'warning',
                                        });
                                      } finally {
                                        setRemovingCloudId(null);
                                      }
                                    }}
                                    className="px-2.5 py-1 rounded-md bg-[var(--status-danger)] hover:opacity-90 text-xs font-medium text-white cursor-pointer shrink-0 whitespace-nowrap disabled:opacity-50"
                                  >
                                    {dict.common.confirm}
                                  </button>
                                </div>
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  </div>
                )}

                <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                  <button
                    type="button"
                    onClick={async () => {
                      if (localMode && local?.syncState === 'needs_password') {
                        setSettingsOpen(false);
                        setNeedsPasswordModalOpen(true);
                        return;
                      }
                      await syncNow(getFilter());
                      showToast({
                        label: localMode ? dict.localVault.syncFileNowBtn : dict.settings.syncNowBtn,
                        text: dict.sidebar.syncing,
                        kind: 'info',
                      });
                    }}
                    className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] text-[13px] font-medium text-white cursor-pointer shrink-0 whitespace-nowrap"
                  >
                    {localMode ? <HardDrive size={14} /> : <RefreshCw size={14} />}
                    {localMode ? dict.localVault.syncFileNowBtn : dict.settings.syncNowBtn} ({formatShortcutMac(shortcuts.syncVault)})
                  </button>

                  {confirmLogout ? (
                    <div className="w-full p-2.5 rounded-lg bg-[var(--status-danger)]/8 border border-[var(--status-danger)]/25 flex flex-wrap items-center justify-between gap-2">
                      <span className="text-xs text-[var(--status-danger)] flex-1 min-w-[200px] leading-snug">
                        {localMode
                          ? dict.localVault.removeFromRecentConfirm
                          : dict.settings.confirmLogoutText}
                      </span>
                      <div className="flex items-center gap-2 shrink-0">
                        <button
                          type="button"
                          onClick={() => setConfirmLogout(false)}
                          className="px-2.5 py-1.5 rounded-lg border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-xs text-[var(--text-secondary)] cursor-pointer shrink-0 whitespace-nowrap"
                        >
                          {dict.common.cancel}
                        </button>
                        <button
                          type="button"
                          onClick={() => {
                            setConfirmLogout(false);
                            setSettingsOpen(false);
                            if (localMode && local) {
                              void removeLocalProfile(local.vaultId);
                            } else {
                              void logout(true);
                            }
                          }}
                          className="px-3 py-1.5 rounded-lg bg-[var(--status-danger)] hover:opacity-90 text-xs font-medium text-white cursor-pointer shrink-0 whitespace-nowrap"
                        >
                          {dict.common.confirm}
                        </button>
                      </div>
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => setConfirmLogout(true)}
                      className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg border border-[var(--status-danger)]/40 text-[var(--status-danger)] hover:bg-[var(--status-danger)]/10 text-[13px] font-medium cursor-pointer shrink-0 whitespace-nowrap"
                    >
                      <LogOut size={14} />
                      {localMode
                        ? dict.localVault.removeFromRecentBtn
                        : dict.settings.logoutRemoveBtn}
                    </button>
                  )}
                </div>
              </div>
              );
            })()}

            {tab === 'shortcuts' && (
              <div className="flex flex-col gap-3 text-xs" onKeyDown={handleShortcutKeyDown}>
                <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <div className="font-semibold text-[var(--text-primary)]">
                        {dict.settings.shortcutsGlobalTitle}
                      </div>
                      <div className="text-[11px] text-[var(--text-secondary)] mt-0.5">
                        {dict.settings.shortcutsGlobalDesc}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setShortcutFeedback(null);
                        setRecordingTarget((cur) => (cur === 'global' ? null : 'global'));
                      }}
                      className={`px-2.5 py-1.5 rounded-lg border text-[11px] font-mono-tabular cursor-pointer shrink-0 ${
                        recordingTarget === 'global'
                          ? 'bg-[var(--accent-primary)] text-white border-[var(--accent-primary)]'
                          : 'bg-[var(--bg-input)] border-[var(--border-strong)] text-[var(--text-primary)]'
                      }`}
                    >
                      {recordingTarget === 'global'
                        ? dict.settings.shortcutsPressKeys
                        : formatShortcutMac(quickAccessShortcut)}
                    </button>
                  </div>

                  <div className="flex flex-wrap gap-1.5">
                    {QUICK_ACCESS_SHORTCUT_PRESETS.map((preset) => (
                      <button
                        key={preset}
                        type="button"
                        onClick={() => {
                          setRecordingTarget(null);
                          void applyGlobalShortcut(preset);
                        }}
                        className={`px-2 py-1 rounded-md text-[11px] border font-mono-tabular cursor-pointer ${
                          quickAccessShortcut === preset
                            ? 'bg-[var(--bg-selected)] border-[var(--accent-primary)] text-[var(--accent-primary)] font-medium'
                            : 'bg-[var(--bg-detail)] border-[var(--border-subtle)] text-[var(--text-secondary)] hover:text-[var(--text-primary)]'
                        }`}
                      >
                        {formatShortcutMac(preset)}
                        {preset === DEFAULT_GLOBAL_QUICK_ACCESS_SHORTCUT ? ` (${dict.common.defaultTag})` : ''}
                      </button>
                    ))}
                  </div>
                </div>

                {shortcutFeedback && (
                  <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/25 text-[11px] text-[var(--status-danger)]">
                    {shortcutFeedback}
                  </div>
                )}

                <div className="flex items-center justify-between pt-1">
                  <span className="font-semibold text-[var(--text-primary)]">
                    {dict.settings.shortcutsInAppTitle}
                  </span>
                  <button
                    type="button"
                    onClick={() => {
                      setRecordingTarget(null);
                      setShortcutFeedback(null);
                      resetAllShortcuts();
                      if (quickAccessShortcut !== DEFAULT_GLOBAL_QUICK_ACCESS_SHORTCUT) {
                        void applyGlobalShortcut(DEFAULT_GLOBAL_QUICK_ACCESS_SHORTCUT);
                      }
                      showToast({
                        label: dict.settings.tabs.shortcuts,
                        text: dict.settings.shortcutsResetAll,
                        kind: 'info',
                      });
                    }}
                    className="inline-flex items-center gap-1 px-2 py-1 rounded-md hover:bg-[var(--bg-hover)] border border-[var(--border-subtle)] text-[11px] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
                  >
                    <RotateCcw size={11} />
                    {dict.settings.shortcutsResetAll}
                  </button>
                </div>

                <div className="rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] divide-y divide-[var(--border-subtle)]">
                  {SHORTCUT_ACTION_ORDER.map((action) => {
                    const isRec = recordingTarget === action;
                    const currentCombo = shortcuts[action];
                    const isCustom = currentCombo !== DEFAULT_SHORTCUTS[action];
                    return (
                      <div key={action} className="px-3.5 py-2 flex items-center justify-between gap-2">
                        <span className="text-[var(--text-primary)]">
                          {dict.settings.shortcutsActions[action]}
                        </span>
                        <div className="flex items-center gap-1.5 shrink-0">
                          {isCustom && (
                            <button
                              type="button"
                              title={dict.common.resetDefault}
                              aria-label={dict.common.resetDefault}
                              onClick={() => {
                                setShortcutFeedback(null);
                                setShortcutAction(action, DEFAULT_SHORTCUTS[action]);
                              }}
                              className="p-1 rounded hover:bg-[var(--bg-hover)] text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                            >
                              <RotateCcw size={11} />
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={() => {
                              setShortcutFeedback(null);
                              setRecordingTarget((cur) => (cur === action ? null : action));
                            }}
                            className={`px-2 py-1 rounded-md border font-mono-tabular text-[11px] min-w-[76px] text-center cursor-pointer transition-colors ${
                              isRec
                                ? 'bg-[var(--accent-primary)] text-white border-[var(--accent-primary)]'
                                : 'bg-[var(--bg-detail)] hover:bg-[var(--bg-hover)] border-[var(--border-strong)] text-[var(--text-primary)]'
                            }`}
                          >
                            {isRec ? dict.settings.shortcutsPressKeys : formatShortcutMac(currentCombo)}
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}

            {tab === 'about' && <AboutContent />}
          </div>
        </div>
      </div>
    </ModalDialog>
  );
}
