import { Check, Copy, ExternalLink, Eye, EyeOff, Link2, Lock, Maximize2 } from 'lucide-react';
import { useState } from 'react';
import { ColoredPassword } from '../../components/ColoredPassword';
import { TotpRow } from '../../components/TotpRow';
import { localizeBuiltinFieldLabel, useI18n } from '../../i18n';
import type { ItemField, ItemSection } from '../../types/domain';
import { formatCardNumber, maskCardNumber } from '../../utils/format';
import { findLinkedFieldOption, resolveLinkedFieldValue } from '../../utils/linkedFields';
import { openExternalUrl } from '../../utils/opener';

export interface FieldRowProps {
  field: ItemField;
  itemSections?: ItemSection[];
  revealed: boolean;
  repromptLocked?: boolean;
  onRequireReprompt?: () => void;
  onToggleReveal: () => void;
  onCopy: (text: string, label: string, sensitive: boolean) => void;
  onLargeType: (label: string, value: string) => void;
}

export function FieldRow({
  field,
  itemSections = [],
  revealed,
  repromptLocked = false,
  onRequireReprompt,
  onToggleReveal,
  onCopy,
  onLargeType,
}: FieldRowProps) {
  const { dict, fmt } = useI18n();
  const [justCopied, setJustCopied] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const displayLabel = localizeBuiltinFieldLabel(field.label, dict, field.purpose);

  if (field.fieldType === 'totp' && field.value.trim()) {
    if (repromptLocked) {
      return (
        <div
          onClick={() => onRequireReprompt?.()}
          className="flex items-center justify-between gap-3 px-4 py-3 rounded-lg hover:bg-[var(--bg-hover)] cursor-pointer"
        >
          <div>
            <div className="text-[11.5px] font-medium text-[var(--text-secondary)]">{displayLabel}</div>
            <div className="mt-1 font-mono-tabular tracking-[0.18em] text-[13.5px] text-[var(--text-muted)]">
              ••••••
            </div>
          </div>
          <Lock size={14} className="text-[var(--text-muted)]" />
        </div>
      );
    }
    return <TotpRow label={displayLabel} secretOrUri={field.value} />;
  }

  if (field.fieldType === 'boolean') {
    const isChecked = field.value.trim().toLowerCase() === 'true';
    return (
      <div className="flex items-center justify-between gap-3 px-4 py-3 rounded-lg hover:bg-[var(--bg-hover)] transition-colors">
        <div className="min-w-0 flex-1">
          <div className="text-xs font-medium text-[var(--text-secondary)]">{displayLabel}</div>
          <div className="mt-1">
            <span
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-md text-xs font-medium border ${
                isChecked
                  ? 'bg-[var(--accent-soft)] text-[var(--accent-primary)] border-[var(--accent-primary)]/25'
                  : 'bg-[var(--bg-detail)] text-[var(--text-secondary)] border-[var(--border-subtle)]'
              }`}
            >
              {isChecked && <Check size={11} />}
              {isChecked ? dict.editor.booleanTrue : dict.editor.booleanFalse}
            </span>
          </div>
        </div>
      </div>
    );
  }

  if (field.fieldType === 'linked') {
    const opt = findLinkedFieldOption(field.linkedId);
    const targetLabel = opt
      ? dict.editor.linkedTargets[opt.key]
      : `#${field.linkedId ?? 100}`;
    const resolvedVal = resolveLinkedFieldValue({ sections: itemSections }, field.linkedId);
    const targetSensitive = Boolean(opt?.sensitive);
    const hidden = repromptLocked || (targetSensitive && !revealed);
    return (
      <div
        onClick={() => {
          if (!resolvedVal) return;
          if (repromptLocked && targetSensitive) {
            onRequireReprompt?.();
            return;
          }
          onCopy(resolvedVal, displayLabel, targetSensitive);
          setJustCopied(true);
          setTimeout(() => setJustCopied(false), 1400);
        }}
        className={`group flex items-start justify-between gap-3 px-4 py-3 rounded-lg hover:bg-[var(--bg-hover)] transition-colors ${
          resolvedVal ? 'cursor-pointer' : ''
        }`}
      >
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-1.5 flex-wrap">
            <span className="text-xs font-medium text-[var(--text-secondary)]">{displayLabel}</span>
            <span className="inline-flex items-center gap-1 px-1.5 py-0.2 rounded text-[10px] bg-[var(--accent-soft)] text-[var(--accent-primary)] font-medium">
              <Link2 size={10} />
              {targetLabel}
            </span>
          </div>
          <div className="mt-1 text-sm leading-relaxed" data-selectable="true">
            {!resolvedVal ? (
              <span className="text-[var(--text-muted)]">—</span>
            ) : hidden ? (
              <span className="font-mono-tabular tracking-[0.18em] text-[var(--text-secondary)]">
                ••••••••••••
              </span>
            ) : (
              <span className={`${targetSensitive ? 'font-mono-tabular' : ''} break-all text-[var(--text-primary)]`}>
                {resolvedVal}
              </span>
            )}
          </div>
        </div>
        <div className="flex items-center gap-1 shrink-0 pt-1 opacity-80 group-hover:opacity-100 transition-opacity">
          {targetSensitive && resolvedVal && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                if (repromptLocked) {
                  onRequireReprompt?.();
                  return;
                }
                onToggleReveal();
              }}
              title={revealed && !repromptLocked ? dict.detail.hideFieldTitle : dict.detail.showFieldTitle}
              className="p-1.5 rounded-md hover:bg-[var(--bg-selected)] text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
            >
              {revealed && !repromptLocked ? <EyeOff size={15} /> : <Eye size={15} />}
            </button>
          )}
          {resolvedVal && (
            <button
              type="button"
              onClick={(e) => {
                e.stopPropagation();
                if (repromptLocked && targetSensitive) {
                  onRequireReprompt?.();
                  return;
                }
                onCopy(resolvedVal, displayLabel, targetSensitive);
                setJustCopied(true);
                setTimeout(() => setJustCopied(false), 1400);
              }}
              title={dict.common.copy}
              aria-label={fmt(dict.detail.copyFieldAria, { label: displayLabel })}
              className="p-1.5 rounded-md hover:bg-[var(--bg-selected)] text-[var(--text-muted)] hover:text-[var(--accent-primary)] cursor-pointer"
            >
              {justCopied ? <Check size={15} className="text-[var(--status-success)]" /> : <Copy size={15} />}
            </button>
          )}
        </div>
      </div>
    );
  }

  const displayValue = (() => {
    if (!field.value) return '—';
    if (repromptLocked && field.sensitive) return '••••••••••••';
    if (field.purpose === 'card_number') {
      return revealed ? formatCardNumber(field.value) : maskCardNumber(field.value);
    }
    return field.value;
  })();

  const handleCopy = (e?: React.MouseEvent) => {
    e?.stopPropagation();
    if (!field.value) return;
    if (repromptLocked && field.sensitive) {
      onRequireReprompt?.();
      return;
    }
    onCopy(field.value, displayLabel, field.sensitive);
    setJustCopied(true);
    setTimeout(() => setJustCopied(false), 1400);
  };

  const isMultiline =
    field.fieldType === 'multiline' ||
    field.fieldType === 'ssh_private_key' ||
    field.fieldType === 'ssh_public_key' ||
    field.value.includes('\n');
  const multilineLines = isMultiline ? field.value.split('\n') : [];
  const isLongMultiline = isMultiline && multilineLines.length > 6;
  const visibleMultilineValue =
    isLongMultiline && !expanded ? multilineLines.slice(0, 6).join('\n') : field.value;

  const isMono =
    field.sensitive ||
    field.fieldType === 'password' ||
    field.fieldType === 'number' ||
    field.fieldType === 'ssh_private_key' ||
    field.fieldType === 'ssh_public_key';

  return (
    <div
      onClick={() => {
        if (field.copyable && field.value) handleCopy();
      }}
      className={`group relative flex items-start justify-between gap-3 px-4 py-3 rounded-lg hover:bg-[var(--bg-hover)] focus-within:bg-[var(--bg-hover)] transition-colors ${
        field.copyable && field.value ? 'cursor-pointer' : ''
      }`}
    >
      <div className="min-w-0 flex-1">
        <div className="text-xs font-medium text-[var(--text-secondary)]">{displayLabel}</div>
        <div className="mt-1 text-sm leading-relaxed" data-selectable="true">
          {field.sensitive && field.purpose !== 'card_number' ? (
            (isMultiline && !revealed) || repromptLocked ? (
              <span className="font-mono-tabular tracking-[0.18em] text-[var(--text-secondary)]">
                ••••••••••••
              </span>
            ) : isLongMultiline && field.value ? (
              <div className="rounded-lg bg-[var(--bg-detail)]/75 border border-[var(--border-subtle)] px-3 py-2 font-mono-tabular text-[12.5px] leading-relaxed">
                <ColoredPassword
                  value={visibleMultilineValue}
                  revealed={revealed}
                  className="whitespace-pre-wrap text-[12.5px]"
                />
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setExpanded((v) => !v);
                  }}
                  className="mt-1.5 inline-flex items-center gap-1 text-[11px] font-sans font-medium text-[var(--accent-primary)] hover:underline cursor-pointer"
                >
                  {expanded
                    ? dict.detail.collapsePreview
                    : fmt(dict.detail.expandLines, { count: multilineLines.length })}
                </button>
              </div>
            ) : (
              <ColoredPassword
                value={field.value || '—'}
                revealed={revealed || !field.value}
                className={isMultiline ? 'whitespace-pre-wrap text-[13px]' : ''}
              />
            )
          ) : isLongMultiline && field.value ? (
            <div className="rounded-lg bg-[var(--bg-detail)]/75 border border-[var(--border-subtle)] px-3 py-2 font-mono-tabular text-[12.5px] leading-relaxed">
              <span className="whitespace-pre-wrap break-all text-[var(--text-primary)]">
                {visibleMultilineValue}
              </span>
              <div>
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setExpanded((v) => !v);
                  }}
                  className="mt-1.5 inline-flex items-center gap-1 text-[11px] font-sans font-medium text-[var(--accent-primary)] hover:underline cursor-pointer"
                >
                  {expanded
                    ? dict.detail.collapsePreview
                    : fmt(dict.detail.expandLines, { count: multilineLines.length })}
                </button>
              </div>
            </div>
          ) : (
            <span
              className={`${isMono ? 'font-mono-tabular' : ''} ${
                isMultiline ? 'whitespace-pre-wrap break-all text-[13px]' : 'break-all'
              } text-[var(--text-primary)]`}
            >
              {displayValue}
            </span>
          )}
        </div>
      </div>

      {/* Persistent Field Action Bar (Always Discoverable) */}
      <div className="flex items-center gap-1 shrink-0 pt-1 opacity-80 group-hover:opacity-100 group-focus-within:opacity-100 transition-opacity">
        {field.sensitive && field.value && (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              if (repromptLocked) {
                onRequireReprompt?.();
                return;
              }
              onToggleReveal();
            }}
            title={revealed ? dict.detail.hideFieldTitle : dict.detail.showFieldTitle}
            aria-label={fmt(revealed ? dict.detail.hideFieldAria : dict.detail.showFieldAria, { label: displayLabel })}
            className="p-2 rounded-md hover:bg-[var(--bg-selected)] text-[var(--text-secondary)] hover:text-[var(--accent-primary)] cursor-pointer"
          >
            {revealed && !repromptLocked ? <EyeOff size={15} /> : <Eye size={15} />}
          </button>
        )}
        {field.sensitive && field.value && (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              if (repromptLocked) {
                onRequireReprompt?.();
                return;
              }
              onLargeType(displayLabel, field.value);
            }}
            title={dict.detail.largeTypeTitle}
            aria-label={fmt(dict.detail.largeTypeFieldAria, { label: displayLabel })}
            className="p-2 rounded-md hover:bg-[var(--bg-selected)] text-[var(--text-secondary)] hover:text-[var(--accent-primary)] opacity-60 group-hover:opacity-100 group-focus-within:opacity-100 transition-opacity cursor-pointer"
          >
            <Maximize2 size={15} />
          </button>
        )}
        {field.fieldType === 'url' && field.value.trim() && (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              if (repromptLocked && field.sensitive) {
                onRequireReprompt?.();
                return;
              }
              void openExternalUrl(field.value);
            }}
            title={dict.detail.openUrlAria}
            aria-label={dict.detail.openUrlAria}
            className="p-2 rounded-md hover:bg-[var(--bg-selected)] text-[var(--text-secondary)] hover:text-[var(--accent-primary)] cursor-pointer"
          >
            <ExternalLink size={15} />
          </button>
        )}
        {field.copyable && field.value && (
          <button
            type="button"
            onClick={handleCopy}
            title={dict.common.copy}
            aria-label={fmt(dict.detail.copyFieldAria, { label: displayLabel })}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md hover:bg-[var(--bg-selected)] text-[12.5px] font-medium text-[var(--text-secondary)] hover:text-[var(--accent-primary)] cursor-pointer"
          >
            {justCopied ? (
              <>
                <Check size={13} className="text-[var(--status-success)]" />
                <span className="text-[var(--status-success)]">{dict.common.copied}</span>
              </>
            ) : (
              <>
                <Copy size={13} />
                <span>{dict.common.copy}</span>
              </>
            )}
          </button>
        )}
      </div>
    </div>
  );
}
