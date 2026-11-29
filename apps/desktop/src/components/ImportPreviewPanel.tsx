import { ChevronDown, ChevronRight, Folder, KeyRound, Search, Shield } from 'lucide-react';
import { useEffect, useMemo, useRef, useState } from 'react';
import { useI18n } from '../i18n';
import type { ImportPreviewItem, ImportPreviewResult } from '../types/domain';

interface ImportPreviewPanelProps {
  preview: ImportPreviewResult;
  selectedIndices: Set<number>;
  onChangeSelected: (next: Set<number>) => void;
  compact?: boolean;
}

interface TriStateCheckboxProps {
  checked: boolean;
  indeterminate: boolean;
  onChange: () => void;
  ariaLabel: string;
}

function TriStateCheckbox({ checked, indeterminate, onChange, ariaLabel }: TriStateCheckboxProps) {
  const ref = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (ref.current) {
      ref.current.indeterminate = indeterminate;
    }
  }, [indeterminate]);

  return (
    <input
      ref={ref}
      type="checkbox"
      checked={checked}
      onChange={onChange}
      aria-label={ariaLabel}
      className="ks-checkbox shrink-0"
    />
  );
}

const DEFAULT_GROUP_KEY = '__default_root__';

export function ImportPreviewPanel({
  preview,
  selectedIndices,
  onChangeSelected,
  compact = false,
}: ImportPreviewPanelProps) {
  const { dict, fmt } = useI18n();
  const [query, setQuery] = useState('');
  const [collapsedGroups, setCollapsedGroups] = useState<Set<string>>(() => new Set());

  const cleanQuery = query.trim().toLowerCase();

  const groupedEntries = useMemo(() => {
    const groups = new Map<string, { key: string; label: string; items: ImportPreviewItem[] }>();
    for (const item of preview.items) {
      if (cleanQuery) {
        const haystack = [
          item.title,
          item.username ?? '',
          item.url ?? '',
          item.groupName ?? '',
          ...item.tags,
        ]
          .join(' ')
          .toLowerCase();
        if (!haystack.includes(cleanQuery)) continue;
      }
      const cleanGroup = item.groupName?.trim() || '';
      const key = cleanGroup || DEFAULT_GROUP_KEY;
      const label = cleanGroup || dict.settings.importPreviewDefaultGroup;
      const bucket = groups.get(key);
      if (bucket) {
        bucket.items.push(item);
      } else {
        groups.set(key, { key, label, items: [item] });
      }
    }
    return Array.from(groups.values());
  }, [preview.items, cleanQuery, dict.settings.importPreviewDefaultGroup]);

  const totalCount = preview.items.length;
  const selectedCount = selectedIndices.size;

  const selectAll = () => {
    onChangeSelected(new Set(preview.items.map((i) => i.index)));
  };

  const selectNone = () => {
    onChangeSelected(new Set());
  };

  const toggleGroup = (items: ImportPreviewItem[], allSelectedInGroup: boolean) => {
    const next = new Set(selectedIndices);
    for (const item of items) {
      if (allSelectedInGroup) {
        next.delete(item.index);
      } else {
        next.add(item.index);
      }
    }
    onChangeSelected(next);
  };

  const toggleItem = (index: number) => {
    const next = new Set(selectedIndices);
    if (next.has(index)) {
      next.delete(index);
    } else {
      next.add(index);
    }
    onChangeSelected(next);
  };

  const toggleCollapse = (key: string) => {
    setCollapsedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(key)) {
        next.delete(key);
      } else {
        next.add(key);
      }
      return next;
    });
  };

  return (
    <div className="rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] flex flex-col gap-2.5 p-3 text-xs">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-semibold text-[var(--text-primary)]">
          {fmt(dict.settings.importPreviewSelectedSummary, {
            selected: selectedCount,
            total: totalCount,
          })}
        </span>
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={selectAll}
            disabled={totalCount === 0 || selectedCount === totalCount}
            className="px-2 py-1 rounded-md bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] disabled:opacity-45 border border-[var(--border-subtle)] text-[11px] font-medium text-[var(--text-primary)] cursor-pointer"
          >
            {dict.settings.importSelectAllBtn}
          </button>
          <button
            type="button"
            onClick={selectNone}
            disabled={selectedCount === 0}
            className="px-2 py-1 rounded-md bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] disabled:opacity-45 border border-[var(--border-subtle)] text-[11px] font-medium text-[var(--text-secondary)] cursor-pointer"
          >
            {dict.settings.importSelectNoneBtn}
          </button>
        </div>
      </div>

      {preview.items.length > 0 && (
        <div className="relative flex items-center">
          <Search size={13} className="absolute left-2.5 text-[var(--text-muted)] pointer-events-none" />
          <input
            type="search"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={dict.settings.importSearchPreviewPlaceholder}
            className="w-full pl-8 pr-2.5 py-1.5 rounded-md bg-[var(--bg-input)] border border-[var(--border-subtle)] text-xs text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
          />
        </div>
      )}

      {preview.warnings.length > 0 && (
        <ul className="p-2 rounded-md bg-amber-500/10 border border-amber-500/25 list-disc pl-5 text-[11px] text-amber-700 dark:text-amber-300 space-y-0.5">
          {preview.warnings.map((w, idx) => (
            <li key={idx}>{w}</li>
          ))}
        </ul>
      )}

      {preview.items.length === 0 ? (
        <div className="py-5 text-center text-[var(--text-muted)]">
          {dict.settings.importPreviewNoMatches}
        </div>
      ) : groupedEntries.length === 0 ? (
        <div className="py-4 text-center text-[var(--text-muted)]">
          {dict.settings.importPreviewEmpty}
        </div>
      ) : (
        <div
          className={`${
            compact ? 'max-h-[190px]' : 'max-h-[260px]'
          } overflow-y-auto ks-scroll rounded-md border border-[var(--border-subtle)] bg-[var(--bg-card)] divide-y divide-[var(--border-subtle)]`}
        >
          {groupedEntries.map((group) => {
            const selectedInGroup = group.items.filter((i) => selectedIndices.has(i.index)).length;
            const allSelected = selectedInGroup === group.items.length;
            const someSelected = selectedInGroup > 0 && !allSelected;
            const isCollapsed = collapsedGroups.has(group.key) && !cleanQuery;

            return (
              <div key={group.key} className="flex flex-col">
                <div className="px-2.5 py-2 bg-[var(--bg-sidebar)]/70 flex items-center justify-between gap-2 sticky top-0 z-10 backdrop-blur-xs">
                  <div className="flex items-center gap-2 min-w-0 flex-1">
                    <TriStateCheckbox
                      checked={allSelected}
                      indeterminate={someSelected}
                      onChange={() => toggleGroup(group.items, allSelected)}
                      ariaLabel={group.label}
                    />
                    <button
                      type="button"
                      onClick={() => toggleCollapse(group.key)}
                      className="flex items-center gap-1.5 min-w-0 flex-1 text-left cursor-pointer"
                    >
                      {isCollapsed ? (
                        <ChevronRight size={13} className="text-[var(--text-muted)] shrink-0" />
                      ) : (
                        <ChevronDown size={13} className="text-[var(--text-muted)] shrink-0" />
                      )}
                      <Folder size={13} className="text-[var(--accent-primary)] shrink-0" />
                      <span className="font-semibold text-[var(--text-primary)] truncate">
                        {group.label}
                      </span>
                    </button>
                  </div>
                  <span className="text-[11px] font-mono-tabular text-[var(--text-muted)] shrink-0">
                    {selectedInGroup}/{group.items.length}
                  </span>
                </div>

                {!isCollapsed && (
                  <div className="divide-y divide-[var(--border-subtle)]/60">
                    {group.items.map((item) => {
                      const checked = selectedIndices.has(item.index);
                      const subtitleParts = [item.username, item.url].filter(Boolean);
                      return (
                        <label
                          key={item.index}
                          className="px-3 py-1.5 pl-7 flex items-start gap-2.5 hover:bg-[var(--bg-hover)]/60 cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleItem(item.index)}
                            className="ks-checkbox mt-0.5 shrink-0"
                          />
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5 min-w-0">
                              <span className="font-medium text-[var(--text-primary)] truncate">
                                {item.title || dict.common.unnamedItem}
                              </span>
                              <span className="px-1.5 py-0.2 rounded bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-[10px] text-[var(--text-secondary)] shrink-0">
                                {dict.categories[item.category] ?? item.category}
                              </span>
                              {item.hasTotp && (
                                <span className="inline-flex items-center gap-0.5 px-1 py-0.2 rounded bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[10px] font-medium shrink-0">
                                  <Shield size={9} />
                                  2FA
                                </span>
                              )}
                              {item.hasPasskey && (
                                <span className="inline-flex items-center gap-0.5 px-1 py-0.2 rounded bg-[var(--status-success)]/12 text-[var(--status-success)] text-[10px] font-medium shrink-0">
                                  <KeyRound size={9} />
                                  Passkey
                                </span>
                              )}
                            </div>
                            {subtitleParts.length > 0 && (
                              <div className="text-[11px] text-[var(--text-muted)] truncate mt-0.5">
                                {subtitleParts.join(' · ')}
                              </div>
                            )}
                          </div>
                        </label>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
