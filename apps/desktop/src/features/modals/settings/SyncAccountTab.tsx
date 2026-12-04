import {
  Bug,
  Check,
  ChevronDown,
  ChevronRight,
  Cloud,
  Copy,
  ExternalLink,
  Eye,
  EyeOff,
  FileText,
  FolderOpen,
  HardDrive,
  LogOut,
  RefreshCw,
  Trash2,
  UserPlus,
} from 'lucide-react';
import { type RefObject, useCallback, useEffect, useState } from 'react';
import { KeyFileInput, type KeyFileSelection } from '../../../components/KeyFileInput';
import { useI18n } from '../../../i18n';
import { syncCurrentUserDetails } from '../../../services/passkey';
import { isLocalMode, tauriClient } from '../../../services/tauriClient';
import { useSessionStore } from '../../../stores/sessionStore';
import { useUiStore } from '../../../stores/uiStore';
import { useVaultStore } from '../../../stores/vaultStore';
import type { DebugLogStatus, SyncMode } from '../../../types/domain';
import { saveExportResult, tryNativePickFilePath } from '../../../utils/files';
import { formatDateTime } from '../../../utils/format';
import { formatLocalVaultError } from '../../../utils/localErrors';
import { openExternalUrl } from '../../../utils/opener';
import { formatShortcutMac } from '../../../utils/shortcuts';
import type { EscapeInterceptorRef } from './types';

function formatLogBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

interface SyncAccountTabProps {
  contentScrollRef: RefObject<HTMLDivElement | null>;
  escapeInterceptorRef: EscapeInterceptorRef;
}

export function SyncAccountTab({ contentScrollRef, escapeInterceptorRef }: SyncAccountTabProps) {
  const { dict, fmt } = useI18n();
  const setSettingsOpen = useUiStore((s) => s.setSettingsOpen);
  const setConflictCopiesModalOpen = useUiStore((s) => s.setConflictCopiesModalOpen);
  const setNeedsPasswordModalOpen = useUiStore((s) => s.setNeedsPasswordModalOpen);
  const setPendingLocalAuthTarget = useUiStore((s) => s.setPendingLocalAuthTarget);
  const shortcuts = useUiStore((s) => s.shortcuts);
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
  const kdfType = useSessionStore((s) => s.kdfType);
  const appSettings = useSessionStore((s) => s.appSettings);
  const updateAppSettings = useSessionStore((s) => s.updateAppSettings);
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

  const syncStatus = useVaultStore((s) => s.syncStatus);
  const syncNow = useVaultStore((s) => s.syncNow);

  const [profileNameDraft, setProfileNameDraft] = useState(displayName);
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
  const [confirmLogout, setConfirmLogout] = useState(false);
  const [confirmRemoveLocalId, setConfirmRemoveLocalId] = useState<string | null>(null);
  const [confirmRemoveCloudId, setConfirmRemoveCloudId] = useState<string | null>(null);
  const [removingCloudId, setRemovingCloudId] = useState<string | null>(null);
  const [emergencyBusy, setEmergencyBusy] = useState(false);
  const [twoFactorDeviceRemembered, setTwoFactorDeviceRemembered] = useState(false);
  const [forgetting2faDevice, setForgetting2faDevice] = useState(false);
  const [debugLogStatus, setDebugLogStatus] = useState<DebugLogStatus | null>(null);
  const [debugLogViewerOpen, setDebugLogViewerOpen] = useState(false);
  const [debugLogTail, setDebugLogTail] = useState('');
  const [debugLogLoading, setDebugLogLoading] = useState(false);
  const [debugLogBusy, setDebugLogBusy] = useState(false);

  const refreshDebugLogStatus = useCallback(async () => {
    try {
      const status = await tauriClient.debugLogGetStatus();
      setDebugLogStatus(status);
    } catch {
      // ignore
    }
  }, []);

  const loadDebugLogTail = useCallback(async () => {
    setDebugLogLoading(true);
    try {
      const tail = await tauriClient.debugLogReadTail(65536);
      setDebugLogTail(tail);
    } catch (err) {
      showToast({
        label: dict.settings.debugLoggingTitle,
        text: err instanceof Error ? err.message : String(err),
        kind: 'warning',
      });
    } finally {
      setDebugLogLoading(false);
    }
  }, [dict.settings.debugLoggingTitle, showToast]);

  useEffect(() => {
    void refreshDebugLogStatus();
  }, [refreshDebugLogStatus, appSettings.debugLogging]);

  useEffect(() => {
    setConfirmLogout(false);
    setConfirmRemoveLocalId(null);
    setConfirmRemoveCloudId(null);
    setRemovingCloudId(null);
    setChangeCredsOpen(false);
    setChangeCredsError(null);
    setChangeCredsShowPw(false);
    setChangeCredsAdvancedKdfOpen(false);
  }, [mode, local?.vaultId, email, serverUrl]);

  useEffect(() => {
    escapeInterceptorRef.current = () => {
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
      if (changeCredsOpen) {
        setChangeCredsOpen(false);
        return true;
      }
      return false;
    };
    return () => {
      escapeInterceptorRef.current = null;
    };
  }, [
    escapeInterceptorRef,
    confirmRemoveLocalId,
    confirmRemoveCloudId,
    confirmLogout,
    changeCredsOpen,
  ]);

  useEffect(() => {
    if (!confirmLogout) return;
    const raf = requestAnimationFrame(() => {
      const el = contentScrollRef.current;
      if (el) {
        el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' });
      }
    });
    return () => cancelAnimationFrame(raf);
  }, [confirmLogout, contentScrollRef]);

  useEffect(() => {
    void refreshSavedAccounts();
  }, [refreshSavedAccounts]);

  useEffect(() => {
    if (localMode) {
      setTwoFactorDeviceRemembered(false);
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
  }, [localMode, email, serverUrl]);

  useEffect(() => {
    setProfileNameDraft(displayName);
  }, [displayName]);

  useEffect(() => {
    setLocalTargetDraft(local?.targetPath ?? '');
  }, [local?.targetPath]);

  const handleProfileSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const res = await updateProfile(profileNameDraft);
    await syncCurrentUserDetails(res.rpId, res.userId, res.name, res.displayName);
    showToast({ label: dict.auth.displayName, text: res.displayName, kind: 'info' });
  };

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

                {/* Debug Logging */}
                <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2.5">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1.5 flex-wrap">
                        <Bug size={14} className="text-[var(--accent-primary)] shrink-0" />
                        <span className="font-semibold text-[var(--text-primary)]">
                          {dict.settings.debugLoggingTitle}
                        </span>
                        {debugLogStatus?.envOverride && (
                          <span className="px-1.5 py-0.5 rounded bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[10.5px] font-medium">
                            {dict.settings.debugLoggingEnvForced}
                          </span>
                        )}
                      </div>
                      <div className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                        {dict.settings.debugLoggingDesc}
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      aria-label={dict.settings.debugLoggingTitle}
                      disabled={Boolean(debugLogStatus?.envOverride) || debugLogBusy}
                      checked={Boolean(appSettings.debugLogging) || Boolean(debugLogStatus?.envOverride)}
                      onChange={async (e) => {
                        const next = e.target.checked;
                        setDebugLogBusy(true);
                        try {
                          await updateAppSettings({ debugLogging: next });
                          await refreshDebugLogStatus();
                          if (debugLogViewerOpen) {
                            await loadDebugLogTail();
                          }
                        } catch (err) {
                          showToast({
                            label: dict.settings.debugLoggingTitle,
                            text: err instanceof Error ? err.message : String(err),
                            kind: 'warning',
                          });
                        } finally {
                          setDebugLogBusy(false);
                        }
                      }}
                      className="ks-checkbox shrink-0 mt-0.5"
                    />
                  </div>

                  {debugLogStatus && (
                    <div className="flex flex-col gap-1 text-[11.5px] text-[var(--text-secondary)]">
                      <div className="flex items-center justify-between gap-3">
                        <span className="shrink-0">{dict.settings.debugLoggingPath}</span>
                        <span
                          title={debugLogStatus.logFilePath}
                          className="font-mono-tabular text-[var(--text-primary)] truncate text-right"
                        >
                          {debugLogStatus.logFilePath}
                        </span>
                      </div>
                      <div className="flex items-center justify-between gap-3">
                        <span className="shrink-0">{dict.settings.debugLoggingSize}</span>
                        <span className="font-mono-tabular text-[var(--text-primary)]">
                          {formatLogBytes(debugLogStatus.totalSizeBytes)}
                        </span>
                      </div>
                    </div>
                  )}

                  <div className="flex flex-wrap items-center gap-2 pt-0.5">
                    <button
                      type="button"
                      disabled={debugLogLoading}
                      onClick={async () => {
                        if (debugLogViewerOpen) {
                          setDebugLogViewerOpen(false);
                          return;
                        }
                        setDebugLogViewerOpen(true);
                        await loadDebugLogTail();
                      }}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer disabled:opacity-50"
                    >
                      <FileText size={12} />
                      {debugLogViewerOpen ? dict.settings.debugLoggingHideBtn : dict.settings.debugLoggingViewBtn}
                    </button>

                    {debugLogViewerOpen && (
                      <button
                        type="button"
                        disabled={debugLogLoading}
                        onClick={() => {
                          void refreshDebugLogStatus();
                          void loadDebugLogTail();
                        }}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer disabled:opacity-50"
                      >
                        <RefreshCw size={12} className={debugLogLoading ? 'animate-spin' : ''} />
                        {dict.settings.debugLoggingRefreshBtn}
                      </button>
                    )}

                    {debugLogViewerOpen && debugLogTail && (
                      <button
                        type="button"
                        onClick={async () => {
                          try {
                            await navigator.clipboard.writeText(debugLogTail);
                          } catch {
                            await tauriClient.clipboardCopySecret(
                              debugLogTail,
                              dict.settings.debugLoggingTitle,
                              false,
                            );
                          }
                          showToast({
                            label: dict.settings.debugLoggingTitle,
                            text: dict.settings.debugLoggingCopiedToast,
                            kind: 'info',
                          });
                        }}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer"
                      >
                        <Copy size={12} />
                        {dict.settings.debugLoggingCopyBtn}
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          await tauriClient.debugLogOpenFolder();
                        } catch (err) {
                          showToast({
                            label: dict.settings.debugLoggingTitle,
                            text: err instanceof Error ? err.message : String(err),
                            kind: 'warning',
                          });
                        }
                      }}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer"
                    >
                      <FolderOpen size={12} />
                      {dict.settings.debugLoggingOpenFolderBtn}
                    </button>

                    <button
                      type="button"
                      disabled={debugLogBusy || (debugLogStatus?.fileCount ?? 0) === 0}
                      onClick={async () => {
                        setDebugLogBusy(true);
                        try {
                          const cleared = await tauriClient.debugLogClear();
                          setDebugLogStatus(cleared);
                          setDebugLogTail('');
                          showToast({
                            label: dict.settings.debugLoggingTitle,
                            text: dict.settings.debugLoggingClearedToast,
                            kind: 'info',
                          });
                        } catch (err) {
                          showToast({
                            label: dict.settings.debugLoggingTitle,
                            text: err instanceof Error ? err.message : String(err),
                            kind: 'warning',
                          });
                        } finally {
                          setDebugLogBusy(false);
                        }
                      }}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-[var(--status-danger)]/35 text-[var(--status-danger)] hover:bg-[var(--status-danger)]/10 text-xs font-medium cursor-pointer disabled:opacity-50"
                    >
                      <Trash2 size={12} />
                      {dict.settings.debugLoggingClearBtn}
                    </button>
                  </div>

                  {debugLogViewerOpen && (
                    <pre className="p-2.5 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] max-h-56 overflow-auto ks-scroll font-mono text-[11px] leading-relaxed text-[var(--text-primary)] whitespace-pre-wrap break-all select-text">
                      {debugLogTail || dict.settings.debugLoggingEmpty}
                    </pre>
                  )}
                </div>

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
}
