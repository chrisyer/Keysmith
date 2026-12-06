import { ExternalLink, Fingerprint, Trash2 } from 'lucide-react';
import { useI18n } from '../../i18n';
import type { ItemDetail, ItemDraft, ItemFilter, PasskeyCredential } from '../../types/domain';
import { formatDateTime } from '../../utils/format';
import { openExternalUrl } from '../../utils/opener';

interface DetailPasskeysSectionProps {
  item: ItemDetail;
  confirmUnbindCredId: string | null;
  setConfirmUnbindCredId: (id: string | null) => void;
  getFilter: () => ItemFilter;
  trashItem: (id: string, filter: ItemFilter) => Promise<void>;
  updateItem: (id: string, draft: ItemDraft, filter: ItemFilter) => Promise<unknown>;
  showToast: (toast: { label: string; text: string; kind: 'clipboard' | 'info' | 'warning' }) => void;
  onCopy: (text: string, label: string, sensitive: boolean) => Promise<void>;
}

export function DetailPasskeysSection({
  item,
  confirmUnbindCredId,
  setConfirmUnbindCredId,
  getFilter,
  trashItem,
  updateItem,
  showToast,
  onCopy,
}: DetailPasskeysSectionProps) {
  const { dict, fmt } = useI18n();
  if (item.passkeys.length === 0) return null;

  const handleConfirmUnbind = async (pk: PasskeyCredential) => {
    const nextPasskeys = item.passkeys.filter((x) => x.credentialId !== pk.credentialId);
    setConfirmUnbindCredId(null);
    if (item.category === 'passkey' && nextPasskeys.length === 0) {
      await trashItem(item.id, getFilter());
    } else {
      await updateItem(
        item.id,
        {
          id: item.id,
          vaultId: item.vaultId,
          title: item.title,
          favorite: item.favorite,
          archived: item.archived,
          reprompt: item.reprompt,
          ssoProvider: item.ssoProvider,
          linkedItemIds: item.linkedItemIds,
          category: item.category,
          subtitle: item.subtitle,
          icon: item.icon,
          tags: item.tags,
          urls: item.urls,
          sections: item.sections,
          passkeys: nextPasskeys,
          notes: item.notes,
          passwordHistory: item.passwordHistory,
          watchtower: item.watchtower,
        },
        getFilter(),
      );
    }
    showToast({
      label: dict.sidebar.passkeys,
      text: `${dict.common.remove}: ${pk.rpId || pk.rpName}`,
      kind: 'warning',
    });
  };

  return (
    <div className="rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
      <div className="px-4 py-2.5 border-b border-[var(--border-subtle)] flex items-center justify-between">
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--text-primary)]">
          <Fingerprint size={14} className="text-sky-500" />
          {fmt(dict.detail.savedPasskeys, { count: item.passkeys.length })}
        </span>
      </div>

      <div className="divide-y divide-[var(--border-subtle)]">
        {item.passkeys.map((pk) => {
          const isConfirming = confirmUnbindCredId === pk.credentialId;
          return (
            <div key={pk.credentialId} className="p-4 flex flex-col gap-3">
              <div className="flex items-start justify-between gap-3 min-w-0">
                <div className="min-w-0 flex-1 overflow-hidden">
                  <div className="flex items-center gap-1.5 min-w-0">
                    <span
                      title={pk.rpName || pk.rpId}
                      className="text-[13px] font-semibold text-[var(--text-primary)] truncate"
                    >
                      {pk.rpName || pk.rpId}
                    </span>
                    {pk.rpId && pk.rpName && pk.rpName !== pk.rpId && (
                      <span
                        title={pk.rpId}
                        className="text-[11px] text-[var(--text-secondary)] truncate min-w-0"
                      >
                        ({pk.rpId})
                      </span>
                    )}
                    <span className="px-1.5 py-0.5 rounded bg-sky-500/12 text-sky-600 dark:text-sky-400 text-[10px] font-mono-tabular font-medium shrink-0">
                      {pk.algorithm === -8 ? 'EdDSA' : pk.algorithm === -257 ? 'RS256' : 'ES256'}
                    </span>
                  </div>
                  <div
                    title={pk.userName || pk.userDisplayName}
                    className="text-xs text-[var(--text-secondary)] mt-0.5 truncate"
                  >
                    {pk.userName || pk.userDisplayName}
                  </div>
                  {pk.createdAt && (
                    <div className="text-[11px] text-[var(--text-secondary)] mt-0.5 truncate">
                      {formatDateTime(pk.createdAt)}
                    </div>
                  )}
                </div>

                <div className="flex items-center gap-1.5 shrink-0 whitespace-nowrap">
                  {pk.rpId && (
                    <button
                      type="button"
                      onClick={() => void openExternalUrl(`https://${pk.rpId}`)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-[var(--bg-detail)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                    >
                      <span>{dict.detail.manageOnSite}</span>
                      <ExternalLink size={12} />
                    </button>
                  )}
                  {!item.deletedAt && !isConfirming && (
                    <button
                      type="button"
                      onClick={() => setConfirmUnbindCredId(pk.credentialId)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg hover:bg-[var(--status-danger)]/10 border border-[var(--border-subtle)] text-xs font-medium text-[var(--status-danger)] cursor-pointer shrink-0"
                    >
                      <Trash2 size={12} />
                      {dict.common.remove}
                    </button>
                  )}
                </div>
              </div>

              {isConfirming && (
                <div className="p-3 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/30 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs">
                  <span className="text-[var(--text-primary)]">
                    {fmt(dict.detail.unbindPasskeyConfirm, { rpId: pk.rpId || 'website' })}
                  </span>
                  <div className="flex items-center gap-1.5 shrink-0">
                    <button
                      type="button"
                      onClick={() => setConfirmUnbindCredId(null)}
                      className="px-2.5 py-1 rounded-md bg-[var(--bg-detail)] border border-[var(--border-strong)] text-[11px] text-[var(--text-secondary)] cursor-pointer"
                    >
                      {dict.common.cancel}
                    </button>
                    <button
                      type="button"
                      onClick={() => void handleConfirmUnbind(pk)}
                      className="px-2.5 py-1 rounded-md bg-[var(--status-danger)] text-white text-[11px] font-medium cursor-pointer"
                    >
                      {dict.detail.confirmRemove}
                    </button>
                  </div>
                </div>
              )}

              <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-[11px] min-w-0">
                <span
                  title={pk.credentialId}
                  className="font-mono-tabular text-[var(--text-secondary)] truncate min-w-0 flex-1"
                >
                  Credential ID: {pk.credentialId}
                </span>
                <button
                  type="button"
                  onClick={() => void onCopy(pk.credentialId, 'Credential ID', false)}
                  className="text-[var(--accent-primary)] hover:underline shrink-0 cursor-pointer"
                >
                  {dict.detail.copyId}
                </button>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
}
