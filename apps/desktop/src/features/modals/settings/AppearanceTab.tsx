import { AlertTriangle, Globe, Monitor, Moon, Sun } from 'lucide-react';
import { useEffect, useState } from 'react';
import { SUPPORTED_LOCALES, useI18n, type LanguageMode } from '../../../i18n';
import { isLocalMode } from '../../../services/tauriClient';
import { useSessionStore } from '../../../stores/sessionStore';
import { useUiStore } from '../../../stores/uiStore';
import type { ThemeMode } from '../../../utils/theme';
import type { EscapeInterceptorRef, SettingsPlatformInfo } from './types';

interface AppearanceTabProps {
  platform: SettingsPlatformInfo;
  escapeInterceptorRef: EscapeInterceptorRef;
}

export function AppearanceTab({ platform, escapeInterceptorRef }: AppearanceTabProps) {
  const { dict, languageMode, setLanguageMode, fmt } = useI18n();
  const themeMode = useUiStore((s) => s.themeMode);
  const systemPrefersDark = useUiStore((s) => s.systemPrefersDark);
  const setThemeMode = useUiStore((s) => s.setThemeMode);

  const mode = useSessionStore((s) => s.mode);
  const local = useSessionStore((s) => s.local);
  const email = useSessionStore((s) => s.email);
  const serverUrl = useSessionStore((s) => s.serverUrl);
  const vibrancyEnabled = useSessionStore((s) => s.vibrancyEnabled);
  const faviconEnabled = useSessionStore((s) => s.faviconEnabled);
  const updatePreferences = useSessionStore((s) => s.updatePreferences);
  const localMode = isLocalMode(mode);

  const [faviconPrivacyConfirmOpen, setFaviconPrivacyConfirmOpen] = useState(false);

  useEffect(() => {
    setFaviconPrivacyConfirmOpen(false);
  }, [mode, local?.vaultId, email, serverUrl]);

  useEffect(() => {
    escapeInterceptorRef.current = () => {
      if (faviconPrivacyConfirmOpen) {
        setFaviconPrivacyConfirmOpen(false);
        return true;
      }
      return false;
    };
    return () => {
      escapeInterceptorRef.current = null;
    };
  }, [escapeInterceptorRef, faviconPrivacyConfirmOpen]);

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
        {platform.supportsVibrancy && (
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
  );
}
