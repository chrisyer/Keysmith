import { Fingerprint, Trash2 } from 'lucide-react';
import type { Dispatch, SetStateAction } from 'react';
import { useI18n } from '../../i18n';
import type { ItemDraft, PasskeyCredential } from '../../types/domain';

interface EditorPasskeysSectionProps {
  passkeys: PasskeyCredential[];
  setDraft: Dispatch<SetStateAction<ItemDraft>>;
}

export function EditorPasskeysSection({ passkeys, setDraft }: EditorPasskeysSectionProps) {
  const { dict, fmt } = useI18n();
  if (passkeys.length === 0) return null;

  return (
    <div className="rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
      <div className="px-4 py-2.5 border-b border-[var(--border-subtle)]">
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-[var(--text-secondary)]">
          <Fingerprint size={14} className="text-sky-500" />
          {fmt(dict.editor.boundPasskeys, { count: passkeys.length })}
        </span>
      </div>
      <div className="divide-y divide-[var(--border-subtle)]">
        {passkeys.map((pk) => (
          <div
            key={pk.credentialId}
            className="px-4 py-2.5 flex items-center justify-between gap-3 text-xs min-w-0"
          >
            <div className="min-w-0 flex-1 overflow-hidden">
              <div
                title={`${pk.rpName} (${pk.rpId}) · ${pk.userName}`}
                className="font-medium text-[var(--text-primary)] truncate"
              >
                {pk.rpName} ({pk.rpId}) · {pk.userName}
              </div>
              <div
                title={pk.credentialId}
                className="text-[11px] text-[var(--text-muted)] font-mono-tabular truncate"
              >
                {pk.credentialId}
              </div>
            </div>
            <button
              type="button"
              onClick={() =>
                setDraft((p) => ({
                  ...p,
                  passkeys: p.passkeys.filter((x) => x.credentialId !== pk.credentialId),
                }))
              }
              className="inline-flex items-center gap-1 px-2 py-1 rounded hover:bg-[var(--status-danger)]/10 text-[11px] text-[var(--status-danger)] shrink-0 cursor-pointer"
            >
              <Trash2 size={12} />
              {dict.editor.unbindPasskey}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}
