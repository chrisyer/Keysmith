import { RotateCcw } from 'lucide-react';
import { useState } from 'react';
import { useI18n } from '../../../i18n';
import { useSessionStore } from '../../../stores/sessionStore';
import { useUiStore } from '../../../stores/uiStore';
import {
  DEFAULT_GLOBAL_QUICK_ACCESS_SHORTCUT,
  DEFAULT_SHORTCUTS,
  formatShortcutMac,
  keyboardEventToCombo,
  SHORTCUT_ACTION_ORDER,
  type ShortcutActionId,
} from '../../../utils/shortcuts';

const QUICK_ACCESS_SHORTCUT_PRESETS = [
  'CommandOrControl+Shift+Space',
  'Alt+Space',
  'CommandOrControl+Alt+K',
  'CommandOrControl+Shift+K',
];

export function ShortcutsTab() {
  const { dict, fmt } = useI18n();
  const shortcuts = useUiStore((s) => s.shortcuts);
  const setShortcutAction = useUiStore((s) => s.setShortcutAction);
  const resetAllShortcuts = useUiStore((s) => s.resetAllShortcuts);
  const showToast = useUiStore((s) => s.showToast);

  const quickAccessShortcut = useSessionStore((s) => s.quickAccessShortcut);
  const updatePreferences = useSessionStore((s) => s.updatePreferences);

  const [recordingTarget, setRecordingTarget] = useState<'global' | ShortcutActionId | null>(null);
  const [shortcutFeedback, setShortcutFeedback] = useState<string | null>(null);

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

  return (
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
  );
}
