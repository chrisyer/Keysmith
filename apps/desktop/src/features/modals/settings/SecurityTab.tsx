import { ArrowUpFromLine, Check, Copy, Eye, EyeOff, FileText, Plane } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useI18n } from '../../../i18n';
import { isLocalMode, tauriClient } from '../../../services/tauriClient';
import { useSessionStore } from '../../../stores/sessionStore';
import { useUiStore } from '../../../stores/uiStore';
import { useVaultStore } from '../../../stores/vaultStore';
import { saveExportResult } from '../../../utils/files';
import { formatShortcut } from '../../../utils/shortcuts';
import type { SettingsPlatformInfo } from './types';

interface SecurityTabProps {
  platform: SettingsPlatformInfo;
}

export function SecurityTab({ platform }: SecurityTabProps) {
  const { dict, fmt } = useI18n();
  const getFilter = useUiStore((s) => s.getFilter);
  const showToast = useUiStore((s) => s.showToast);

  const mode = useSessionStore((s) => s.mode);
  const local = useSessionStore((s) => s.local);
  const email = useSessionStore((s) => s.email);
  const serverUrl = useSessionStore((s) => s.serverUrl);
  const localMode = isLocalMode(mode);
  const biometricEnabled = useSessionStore((s) => s.biometricEnabled);
  const autoLockMinutes = useSessionStore((s) => s.autoLockMinutes);
  const clipboardClearSeconds = useSessionStore((s) => s.clipboardClearSeconds);
  const closeToTray = useSessionStore((s) => s.closeToTray);
  const lockOnSleep = useSessionStore((s) => s.lockOnSleep);
  const screenCaptureProtected = useSessionStore((s) => s.screenCaptureProtected);
  const biometricMaxDays = useSessionStore((s) => s.biometricMaxDays);
  const launchAtLogin = useSessionStore((s) => s.launchAtLogin);
  const travelMode = useSessionStore((s) => Boolean(s.travelMode));
  const trashAutoPurgeDays = useSessionStore((s) => s.trashAutoPurgeDays ?? 30);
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

  const vaults = useVaultStore((s) => s.vaults);
  const refreshAll = useVaultStore((s) => s.refreshAll);
  const setVaultTravelSafe = useVaultStore((s) => s.setVaultTravelSafe);

  const { platformCaps, isMacOs, isWindowsOs, isLinuxOs } = platform;
  const polkitInstallCommand =
    'sudo install -Dm644 apps/desktop/src-tauri/resources/linux/dev.keysmith.desktop.policy /usr/share/polkit-1/actions/dev.keysmith.desktop.policy';

  const [copiedPolkitCmd, setCopiedPolkitCmd] = useState(false);
  const [showAdhocFallbackOption, setShowAdhocFallbackOption] = useState(false);
  const [emergencyBusy, setEmergencyBusy] = useState(false);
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
    setShowAdhocFallbackOption(false);
  }, [mode, local?.vaultId, email, serverUrl]);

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
}
