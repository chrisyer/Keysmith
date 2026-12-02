import {
  ArrowDownToLine,
  Globe,
  Info,
  Keyboard,
  KeyRound,
  Palette,
  RefreshCw,
  Shield,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { ModalDialog } from '../../components/ModalDialog';
import { useI18n } from '../../i18n';
import { tauriClient } from '../../services/tauriClient';
import { useUiStore } from '../../stores/uiStore';
import type { PlatformCapabilities } from '../../types/domain';
import { AboutContent } from './AboutModal';
import { AppearanceTab } from './settings/AppearanceTab';
import { BrowserTab } from './settings/BrowserTab';
import { ImportExportTab } from './settings/ImportExportTab';
import { SecurityTab } from './settings/SecurityTab';
import { ShortcutsTab } from './settings/ShortcutsTab';
import { SshTab } from './settings/SshTab';
import { SyncAccountTab } from './settings/SyncAccountTab';
import type { SettingsPlatformInfo, SettingsTabId } from './settings/types';

export function SettingsModal() {
  const { dict } = useI18n();
  const open = useUiStore((s) => s.settingsOpen);
  const setSettingsOpen = useUiStore((s) => s.setSettingsOpen);
  const pendingImportFormat = useUiStore((s) => s.pendingImportFormat);
  const setPendingImportFormat = useUiStore((s) => s.setPendingImportFormat);

  const [tab, setTab] = useState<SettingsTabId>('appearance');
  const [platformCaps, setPlatformCaps] = useState<PlatformCapabilities | null>(null);
  const contentScrollRef = useRef<HTMLDivElement>(null);
  const escapeInterceptorRef = useRef<(() => boolean) | null>(null);

  useEffect(() => {
    if (open && pendingImportFormat) {
      setTab('import_export');
    }
  }, [open, pendingImportFormat]);

  useEffect(() => {
    if (!open) return;
    let active = true;
    void tauriClient
      .platformGetCapabilities()
      .then((caps) => {
        if (active) setPlatformCaps(caps);
      })
      .catch(() => {});
    return () => {
      active = false;
    };
  }, [open]);

  useEffect(() => {
    if (open) {
      contentScrollRef.current?.scrollTo({ top: 0 });
    }
  }, [tab, open]);

  const handleConsumeInitialImportFormat = useCallback(() => {
    setPendingImportFormat(null);
  }, [setPendingImportFormat]);

  const platform = useMemo<SettingsPlatformInfo>(() => {
    const fallbackPlat =
      typeof navigator !== 'undefined' ? navigator.platform || navigator.userAgent : '';
    const resolvedOs =
      platformCaps?.os ??
      (/Win/i.test(fallbackPlat) ? 'windows' : /Linux/i.test(fallbackPlat) ? 'linux' : 'macos');
    const isMacOs = resolvedOs === 'macos';
    return {
      platformCaps,
      isMacOs,
      isWindowsOs: resolvedOs === 'windows',
      isLinuxOs: resolvedOs === 'linux',
      supportsVibrancy: platformCaps?.supportsVibrancy ?? isMacOs,
    };
  }, [platformCaps]);

  const navItems: ReadonlyArray<{ id: SettingsTabId; label: string; icon: typeof Palette }> = [
    { id: 'appearance', label: dict.settings.tabs.appearance, icon: Palette },
    { id: 'security', label: dict.settings.tabs.security, icon: Shield },
    { id: 'ssh', label: dict.settings.tabs.ssh, icon: KeyRound },
    { id: 'browser', label: dict.settings.tabs.browser, icon: Globe },
    { id: 'import_export', label: dict.settings.tabs.import_export, icon: ArrowDownToLine },
    { id: 'sync', label: dict.settings.tabs.sync, icon: RefreshCw },
    { id: 'shortcuts', label: dict.settings.tabs.shortcuts, icon: Keyboard },
    { id: 'about', label: dict.settings.tabs.about, icon: Info },
  ];

  return (
    <ModalDialog
      open={open}
      onClose={() => setSettingsOpen(false)}
      onEscapeIntercept={() => escapeInterceptorRef.current?.() ?? false}
      ariaLabelledBy="settings-title"
      closedBy="any"
      className="rounded-xl w-[min(740px,94vw)] shadow-2xl"
    >
      <div className="flex flex-col h-[min(660px,calc(100dvh-48px))] max-h-[calc(100dvh-48px)] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-[var(--border-subtle)] flex items-center justify-between shrink-0">
          <h1 id="settings-title" className="text-base font-semibold text-[var(--text-primary)]">
            {dict.settings.title}
          </h1>
          <button
            type="button"
            onClick={() => setSettingsOpen(false)}
            aria-label={dict.common.close}
            className="p-2 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <X size={17} />
          </button>
        </div>

        <div className="flex flex-1 min-h-0 overflow-hidden">
          <nav className="w-48 shrink-0 border-r border-[var(--border-subtle)] bg-[var(--bg-sidebar)] p-2.5 flex flex-col gap-0.5 overflow-y-auto ks-scroll">
            {navItems.map((item) => {
              const Icon = item.icon;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setTab(item.id)}
                  className={`w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-[13px] font-medium text-left cursor-pointer ${
                    tab === item.id
                      ? 'bg-[var(--bg-selected)] text-[var(--accent-primary)]'
                      : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]'
                  }`}
                >
                  <Icon size={15} />
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div ref={contentScrollRef} className="flex-1 min-h-0 overflow-y-auto ks-scroll p-5 pb-8">
            {open && tab === 'appearance' && (
              <AppearanceTab platform={platform} escapeInterceptorRef={escapeInterceptorRef} />
            )}
            {open && tab === 'security' && <SecurityTab platform={platform} />}
            {open && tab === 'ssh' && <SshTab platform={platform} />}
            {open && tab === 'browser' && <BrowserTab />}
            {open && tab === 'import_export' && (
              <ImportExportTab
                initialImportFormat={pendingImportFormat}
                onConsumeInitialImportFormat={handleConsumeInitialImportFormat}
                escapeInterceptorRef={escapeInterceptorRef}
              />
            )}
            {open && tab === 'sync' && (
              <SyncAccountTab
                contentScrollRef={contentScrollRef}
                escapeInterceptorRef={escapeInterceptorRef}
              />
            )}
            {open && tab === 'shortcuts' && <ShortcutsTab />}
            {open && tab === 'about' && <AboutContent />}
          </div>
        </div>
      </div>
    </ModalDialog>
  );
}
