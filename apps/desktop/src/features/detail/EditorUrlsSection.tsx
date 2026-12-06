import { Plus, Trash2 } from 'lucide-react';
import type { Dispatch, SetStateAction } from 'react';
import { useI18n } from '../../i18n';
import type { ItemDraft, ItemUrl, UrlMatchRule } from '../../types/domain';
import { makeId } from '../../utils/format';
import { focusRowValueInput, URL_RULE_ORDER } from './editorPresets';

interface EditorUrlsSectionProps {
  urls: ItemUrl[];
  setDraft: Dispatch<SetStateAction<ItemDraft>>;
}

export function EditorUrlsSection({ urls, setDraft }: EditorUrlsSectionProps) {
  const { dict } = useI18n();

  return (
    <div className="rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
      <div className="px-4 py-2.5 border-b border-[var(--border-subtle)] flex items-center justify-between">
        <span className="text-xs font-semibold text-[var(--text-secondary)]">{dict.editor.relatedUrls}</span>
      </div>

      {urls.length === 0 ? (
        <p className="px-4 py-2.5 text-xs text-[var(--text-muted)]">{dict.editor.noUrls}</p>
      ) : (
        <div className="divide-y divide-[var(--border-subtle)]">
          {urls.map((u) => (
            <div
              key={u.id}
              onClick={focusRowValueInput}
              className="ks-flat-row group px-4 py-2.5 flex items-center gap-2 hover:bg-[var(--bg-hover)]"
            >
              <input
                data-field-value-input="true"
                type="url"
                value={u.uri}
                onChange={(e) =>
                  setDraft((p) => ({
                    ...p,
                    urls: p.urls.map((x) => (x.id === u.id ? { ...x, uri: e.target.value } : x)),
                  }))
                }
                placeholder="https://example.com"
                className="flex-1 min-w-0 bg-transparent border-0 p-0 text-[13px] font-mono-tabular text-[var(--text-primary)] placeholder:text-[var(--text-muted)]/65 focus:outline-none"
              />
              <select
                value={u.matchRule}
                onChange={(e) =>
                  setDraft((p) => ({
                    ...p,
                    urls: p.urls.map((x) =>
                      x.id === u.id ? { ...x, matchRule: e.target.value as UrlMatchRule } : x,
                    ),
                  }))
                }
                aria-label={dict.editor.urlMatchRuleAria}
                className="ks-select-inline text-[var(--text-secondary)] shrink-0"
              >
                {URL_RULE_ORDER.map((r) => (
                  <option key={r} value={r}>
                    {dict.editor.urlRules[r]}
                  </option>
                ))}
              </select>
              <button
                type="button"
                onClick={() =>
                  setDraft((p) => ({ ...p, urls: p.urls.filter((x) => x.id !== u.id) }))
                }
                aria-label={dict.editor.removeUrlAria}
                className="ks-row-reveal p-1 rounded hover:bg-[var(--status-danger)]/10 text-[var(--text-muted)] hover:text-[var(--status-danger)] shrink-0 cursor-pointer"
              >
                <Trash2 size={13} />
              </button>
            </div>
          ))}
        </div>
      )}

      <div className="border-t border-[var(--border-subtle)] px-4 py-2">
        <button
          type="button"
          onClick={() =>
            setDraft((p) => ({
              ...p,
              urls: [...p.urls, { id: makeId('u'), uri: '', label: dict.editor.defaultUrlLabel, matchRule: 'domain' }],
            }))
          }
          className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded-md hover:bg-[var(--bg-hover)] text-xs font-medium text-[var(--accent-primary)] cursor-pointer"
        >
          <Plus size={13} />
          {dict.editor.addUrl}
        </button>
      </div>
    </div>
  );
}
