import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { AppErrorBoundary } from './components/AppErrorBoundary';
import { ensureLocaleLoaded, readStoredLanguage, resolveLocale } from './i18n';
import './index.css';

if (typeof window !== 'undefined') {
  window.addEventListener('error', (event) => {
    console.error('[Keysmith] Global window error:', event.error ?? event.message);
  });
  window.addEventListener('unhandledrejection', (event) => {
    console.error('[Keysmith] Unhandled promise rejection:', event.reason);
  });
}

async function bootstrap() {
  try {
    await ensureLocaleLoaded(resolveLocale(readStoredLanguage()));
  } catch {
    // Fallback cleanly to built-in English if dynamic chunk load fails
  }
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <AppErrorBoundary>
        <App />
      </AppErrorBoundary>
    </StrictMode>,
  );
}

void bootstrap();
