import { Cloud, Fingerprint, HardDrive, Loader2, Trash2 } from 'lucide-react';
import { useI18n } from '../../i18n';
import type { AccountSummary, LocalVaultProfile } from '../../types/domain';
import { formatRelativeTime } from '../../utils/format';

interface SavedAccountsBarProps {
  localProfiles: LocalVaultProfile[];
  savedAccounts: AccountSummary[];
  biometricQuickBusyId: string | null;
  confirmRemoveProfileId: string | null;
  setConfirmRemoveProfileId: (id: string | null) => void;
  confirmRemoveCloudAccountId: string | null;
  setConfirmRemoveCloudAccountId: (id: string | null) => void;
  onSelectRecentProfile: (prof: LocalVaultProfile) => Promise<void>;
  onBiometricQuickUnlock: (vaultId: string) => Promise<void>;
  onRemoveLocalProfile: (vaultId: string) => Promise<void>;
  onSwitchAccount: (accountId: string) => Promise<unknown>;
  onRemoveAccount: (accountId: string, clearLocalCache?: boolean) => Promise<unknown>;
  onError: (msg: string | null) => void;
}

export function SavedAccountsBar({
  localProfiles,
  savedAccounts,
  biometricQuickBusyId,
  confirmRemoveProfileId,
  setConfirmRemoveProfileId,
  confirmRemoveCloudAccountId,
  setConfirmRemoveCloudAccountId,
  onSelectRecentProfile,
  onBiometricQuickUnlock,
  onRemoveLocalProfile,
  onSwitchAccount,
  onRemoveAccount,
  onError,
}: SavedAccountsBarProps) {
  const { dict } = useI18n();
  if (localProfiles.length === 0 && savedAccounts.length === 0) return null;

  return (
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
                  onClick={() => void onSelectRecentProfile(prof)}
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
                    onClick={() => void onBiometricQuickUnlock(prof.vaultId)}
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
                        void onRemoveLocalProfile(prof.vaultId);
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
                  onError(null);
                  try {
                    await onSwitchAccount(acc.id);
                  } catch (err) {
                    onError(err instanceof Error ? err.message : String(err));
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
                      void onRemoveAccount(acc.id, true).catch((err) => {
                        onError(err instanceof Error ? err.message : String(err));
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
  );
}
