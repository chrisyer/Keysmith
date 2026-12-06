import { Suspense, lazy, useEffect, useMemo } from 'react';
import { ToastRegion } from './components/ToastRegion';
import { ensureLocaleLoaded, resolveLocale } from './i18n';
import { isTauriRuntime, tauriClient } from './services/tauriClient';
import { useUiStore } from './stores/uiStore';
import { applyThemeMode, subscribeThemeChanges } from './utils/theme';

const MainWorkspaceApp = lazy(() =>
  import('./features/workspace/MainWorkspaceApp').then((m) => ({ default: m.MainWorkspaceApp })),
);
const GeneratorWindow = lazy(() =>
  import('./features/windows/GeneratorWindow').then((m) => ({ default: m.GeneratorWindow })),
);
const LargeTypeWindow = lazy(() =>
  import('./features/windows/LargeTypeWindow').then((m) => ({ default: m.LargeTypeWindow })),
);
const QuickAccessWindow = lazy(() =>
  import('./features/windows/QuickAccessWindow').then((m) => ({ default: m.QuickAccessWindow })),
);

export function App() {
  const windowKind = useMemo(() => {
    if (typeof window === 'undefined') return null;
    return new URLSearchParams(window.location.search).get('window');
  }, []);

  useEffect(() => {
    if (typeof document === 'undefined' || !isTauriRuntime()) return;
    const onContextMenu = (e: MouseEvent) => {
      if (import.meta.env.DEV && e.shiftKey) return;
      const target = e.target as HTMLElement | null;
      if (!target) {
        e.preventDefault();
        return;
      }
      if (target.closest('input, textarea, [contenteditable="true"]')) {
        return;
      }
      if (target.closest('[data-selectable="true"]')) {
        const sel = window.getSelection()?.toString().trim();
        if (sel) return;
      }
      e.preventDefault();
    };
    window.addEventListener('contextmenu', onContextMenu);
    return () => window.removeEventListener('contextmenu', onContextMenu);
  }, []);

  useEffect(() => {
    if (typeof document === 'undefined') return;
    if (windowKind === 'quick-access' || windowKind === 'large-type' || windowKind === 'generator') {
      document.documentElement.classList.add('ks-floating-window');
      const initialUi = useUiStore.getState();
      applyThemeMode(initialUi.themeMode);
      const unsubTheme = subscribeThemeChanges(
        (dark) => useUiStore.getState().setSystemPrefersDark(dark),
        (mode) => useUiStore.getState().setThemeMode(mode, false),
      );
      void tauriClient
        .appSettingsGet()
        .then((s) => {
          const ui = useUiStore.getState();
          if (s.language) {
            void ensureLocaleLoaded(resolveLocale(s.language)).catch(() => {});
            ui.setLanguageMode(s.language, false);
          }
          if (s.theme) ui.setThemeMode(s.theme, false);
        })
        .catch(() => {});
      const unsub = tauriClient.onEvent('ui:settings_changed', (s) => {
        const ui = useUiStore.getState();
        if (s.language) ui.setLanguageMode(s.language, false);
        if (s.theme) ui.setThemeMode(s.theme, false);
      });
      return () => {
        document.documentElement.classList.remove('ks-floating-window');
        unsubTheme();
        unsub();
      };
    }
    return undefined;
  }, [windowKind]);

  if (windowKind === 'large-type') {
    return (
      <>
        <Suspense fallback={null}>
          <LargeTypeWindow />
        </Suspense>
        <ToastRegion />
      </>
    );
  }

  if (windowKind === 'quick-access') {
    return (
      <>
        <Suspense fallback={null}>
          <QuickAccessWindow />
        </Suspense>
        <ToastRegion />
      </>
    );
  }

  if (windowKind === 'generator') {
    return (
      <>
        <Suspense fallback={null}>
          <GeneratorWindow />
        </Suspense>
        <ToastRegion />
      </>
    );
  }

  return (
    <Suspense fallback={<div className="h-dvh w-full bg-[var(--bg-sidebar)]" />}>
      <MainWorkspaceApp />
    </Suspense>
  );
}

export default App;
