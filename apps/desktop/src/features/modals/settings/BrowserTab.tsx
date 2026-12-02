import { Check, Copy, FolderOpen, Mail, RefreshCw } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useI18n } from '../../../i18n';
import { isLocalMode, tauriClient } from '../../../services/tauriClient';
import { useSessionStore } from '../../../stores/sessionStore';
import { useUiStore } from '../../../stores/uiStore';
import type { BrowserIntegrationStatus, MaskedEmailProvider } from '../../../types/domain';

export function BrowserTab() {
  const { dict, fmt } = useI18n();
  const showToast = useUiStore((s) => s.showToast);

  const mode = useSessionStore((s) => s.mode);
  const localMode = isLocalMode(mode);
  const appSettings = useSessionStore((s) => s.appSettings);
  const updateAppSettings = useSessionStore((s) => s.updateAppSettings);

  const [browserStatus, setBrowserStatus] = useState<BrowserIntegrationStatus | null>(null);
  const [browserBusy, setBrowserBusy] = useState(false);
  const [extraExtId, setExtraExtId] = useState('');
  const [copiedExtId, setCopiedExtId] = useState(false);
  const [copiedExtDir, setCopiedExtDir] = useState(false);
  const [maskedProvider, setMaskedProvider] = useState<MaskedEmailProvider>('catch_all');
  const [maskedDomain, setMaskedDomain] = useState('');
  const [maskedApiKey, setMaskedApiKey] = useState('');
  const [maskedBusy, setMaskedBusy] = useState(false);
  const [equivDomainsDraft, setEquivDomainsDraft] = useState('');
  const [disabledDomainsDraft, setDisabledDomainsDraft] = useState('');

  useEffect(() => {
    setMaskedProvider(appSettings.maskedEmail?.provider ?? 'catch_all');
    setMaskedDomain(appSettings.maskedEmail?.domain ?? '');
    setMaskedApiKey(appSettings.maskedEmail?.apiKey ?? '');
    setEquivDomainsDraft(
      (appSettings.customEquivalentDomains ?? []).map((g) => g.join(', ')).join('\n'),
    );
    setDisabledDomainsDraft((appSettings.disabledAutofillDomains ?? []).join('\n'));
  }, [appSettings]);

  useEffect(() => {
    let active = true;
    void tauriClient
      .browserIntegrationStatus()
      .then((res) => {
        if (active) setBrowserStatus(res);
      })
      .catch(() => {
        if (active) setBrowserStatus(null);
      });
    return () => {
      active = false;
    };
  }, []);

  return (
              <div className="flex flex-col gap-4 text-[13px]">
                <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                        {dict.settings.browserSection.title}
                      </h2>
                      <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                        {dict.settings.browserSection.desc}
                      </p>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={async () => {
                        try {
                          await tauriClient.browserOpenExtensionFolder();
                          showToast({
                            label: dict.settings.tabs.browser,
                            text: dict.settings.browserSection.openedFolderToast,
                            kind: 'info',
                          });
                        } catch (err) {
                          showToast({
                            label: dict.settings.tabs.browser,
                            text: err instanceof Error ? err.message : String(err),
                            kind: 'warning',
                          });
                        }
                      }}
                      className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] text-white text-[13px] font-medium cursor-pointer"
                    >
                      <FolderOpen size={14} />
                      {dict.settings.browserSection.openFolderBtn}
                    </button>
                    <button
                      type="button"
                      disabled={browserBusy}
                      onClick={async () => {
                        setBrowserBusy(true);
                        try {
                          const res = await tauriClient.browserIntegrationConfigure(extraExtId);
                          setBrowserStatus(res);
                          showToast({
                            label: dict.settings.tabs.browser,
                            text: dict.settings.browserSection.configuredToast,
                            kind: 'info',
                          });
                        } finally {
                          setBrowserBusy(false);
                        }
                      }}
                      className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[13px] font-medium text-[var(--text-primary)] cursor-pointer"
                    >
                      <RefreshCw size={13} className={browserBusy ? 'animate-spin' : ''} />
                      {dict.settings.browserSection.reconfigureBtn}
                    </button>
                  </div>
                </div>

                {browserStatus && (
                  <>
                    <div className="rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] divide-y divide-[var(--border-subtle)]">
                      {browserStatus.browsers.map((b) => (
                        <div key={b.id} className="px-3.5 py-2.5 flex flex-col gap-1.5">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-medium text-[var(--text-primary)]">{b.label}</span>
                            <span
                              className={`px-2 py-0.5 rounded-full text-[10.5px] font-medium shrink-0 ${
                                b.configured
                                  ? 'bg-[var(--status-success)]/12 text-[var(--status-success)]'
                                  : b.detected
                                    ? 'bg-[var(--status-warning)]/12 text-[var(--status-warning)]'
                                    : 'bg-[var(--bg-detail)] text-[var(--text-muted)] border border-[var(--border-subtle)]'
                              }`}
                            >
                              {b.configured
                                ? dict.settings.browserSection.configuredBadge
                                : b.detected
                                  ? dict.settings.browserSection.detectedUnconfiguredBadge
                                  : dict.settings.browserSection.notDetectedBadge}
                            </span>
                          </div>
                          {b.detected && (
                            <code
                              title={b.manifestPath}
                              className="block w-full font-mono-tabular text-[11px] leading-relaxed text-[var(--text-muted)] break-all select-all"
                            >
                              {b.manifestPath}
                            </code>
                          )}
                        </div>
                      ))}
                    </div>

                    <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2.5">
                      {browserStatus.extensionVersion && (
                        <div className="flex items-center justify-between gap-2 text-[11px]">
                          <span className="text-[var(--text-secondary)]">
                            {dict.settings.browserSection.extensionVersionLabel}
                          </span>
                          <span className="font-mono-tabular font-medium text-[var(--text-primary)] px-2 py-0.5 rounded bg-[var(--bg-detail)] border border-[var(--border-subtle)]">
                            v{browserStatus.extensionVersion}
                          </span>
                        </div>
                      )}
                      <div className="flex flex-col gap-1">
                        <span className="text-[11px] text-[var(--text-secondary)]">
                          {dict.settings.browserSection.extensionIdLabel}
                        </span>
                        <div className="flex items-start gap-1.5 min-w-0">
                          <code
                            title={browserStatus.extensionId}
                            className="flex-1 min-w-0 font-mono-tabular text-[11px] leading-snug px-2 py-1 rounded bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-[var(--text-primary)] break-all select-all"
                          >
                            {browserStatus.extensionId}
                          </code>
                          <button
                            type="button"
                            onClick={() => {
                              void tauriClient.clipboardCopySecret(
                                browserStatus.extensionId,
                                dict.settings.browserSection.extensionIdLabel,
                                false,
                              );
                              setCopiedExtId(true);
                              setTimeout(() => setCopiedExtId(false), 1500);
                            }}
                            aria-label={dict.common.copy}
                            className="p-1.5 rounded hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] cursor-pointer shrink-0"
                          >
                            {copiedExtId ? (
                              <Check size={12} className="text-[var(--status-success)]" />
                            ) : (
                              <Copy size={12} />
                            )}
                          </button>
                        </div>
                      </div>
                      {browserStatus.extensionDir && (
                        <div className="flex flex-col gap-1">
                          <span className="text-[11px] text-[var(--text-secondary)]">
                            {dict.settings.browserSection.extensionDirLabel}
                          </span>
                          <div className="flex items-start gap-1.5 min-w-0">
                            <code
                              title={browserStatus.extensionDir}
                              className="flex-1 min-w-0 font-mono-tabular text-[10.5px] leading-snug px-2 py-1 rounded bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-[var(--text-muted)] break-all select-all"
                            >
                              {browserStatus.extensionDir}
                            </code>
                            <button
                              type="button"
                              onClick={() => {
                                void tauriClient.clipboardCopySecret(
                                  browserStatus.extensionDir!,
                                  dict.settings.browserSection.extensionDirLabel,
                                  false,
                                );
                                setCopiedExtDir(true);
                                setTimeout(() => setCopiedExtDir(false), 1500);
                              }}
                              aria-label={dict.common.copy}
                              className="p-1.5 rounded hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] cursor-pointer shrink-0"
                            >
                              {copiedExtDir ? (
                                <Check size={12} className="text-[var(--status-success)]" />
                              ) : (
                                <Copy size={12} />
                              )}
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  </>
                )}

                <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-1.5">
                  <div className="font-semibold text-[var(--text-primary)]">
                    {dict.settings.browserSection.stepsTitle}
                  </div>
                  <div className="text-[11px] text-[var(--text-secondary)]">
                    {dict.settings.browserSection.step1}
                  </div>
                  <div className="text-[11px] text-[var(--text-secondary)]">
                    {dict.settings.browserSection.step2}
                  </div>
                </div>

                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    setBrowserBusy(true);
                    try {
                      const res = await tauriClient.browserIntegrationConfigure(extraExtId);
                      setBrowserStatus(res);
                      showToast({
                        label: dict.settings.tabs.browser,
                        text: dict.settings.browserSection.configuredToast,
                        kind: 'info',
                      });
                    } finally {
                      setBrowserBusy(false);
                    }
                  }}
                  className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2"
                >
                  <label
                    htmlFor="extra-browser-ext-id"
                    className="text-[11px] font-medium text-[var(--text-secondary)]"
                  >
                    {dict.settings.browserSection.customIdTitle}
                  </label>
                  <div className="flex items-center gap-2">
                    <input
                      id="extra-browser-ext-id"
                      type="text"
                      value={extraExtId}
                      onChange={(e) => setExtraExtId(e.target.value)}
                      placeholder={dict.settings.browserSection.customIdPlaceholder}
                      className="ks-input flex-1 font-mono-tabular border-[var(--border-strong)]"
                    />
                    <button
                      type="submit"
                      disabled={browserBusy || !extraExtId.trim()}
                      className="min-h-[34px] px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] disabled:opacity-45 border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer shrink-0"
                    >
                      {dict.settings.browserSection.applyExtraBtn}
                    </button>
                  </div>
                </form>

                {/* Auto-copy 2FA on autofill */}
                <label className="flex items-center justify-between gap-4 p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] cursor-pointer">
                  <div>
                    <div className="font-medium text-[var(--text-primary)]">{dict.settings.autoCopyTotpTitle}</div>
                    <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.autoCopyTotpDesc}</div>
                  </div>
                  <input
                    type="checkbox"
                    checked={appSettings.autoCopyTotpOnFill ?? true}
                    onChange={(e) => void updateAppSettings({ autoCopyTotpOnFill: e.target.checked })}
                    className="ks-checkbox"
                  />
                </label>

                {/* Masked Email Generator Settings */}
                <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2.5">
                  <div className="flex items-start gap-2">
                    <Mail size={15} className="text-[var(--accent-primary)] shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold text-[var(--text-primary)]">{dict.settings.maskedEmailTitle}</div>
                      <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.maskedEmailDesc}</div>
                    </div>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                    <select
                      aria-label={dict.settings.maskedEmailProviderLabel}
                      value={maskedProvider}
                      onChange={(e) => setMaskedProvider(e.target.value as MaskedEmailProvider)}
                      className="ks-select w-full"
                    >
                      <option value="catch_all">Catch-All (@domain)</option>
                      <option value="simple_login">SimpleLogin</option>
                      <option value="addy_io">addy.io (AnonAddy)</option>
                      <option value="fastmail">Fastmail Masked Email</option>
                      <option value="duck_duck_go">DuckDuckGo (@duck.com)</option>
                    </select>
                    <input
                      type="text"
                      value={maskedDomain}
                      onChange={(e) => setMaskedDomain(e.target.value)}
                      placeholder={dict.settings.maskedEmailDomainPlaceholder}
                      className="ks-input w-full border-[var(--border-strong)] font-mono-tabular"
                    />
                  </div>
                  {maskedProvider !== 'catch_all' && (
                    <input
                      type="password"
                      value={maskedApiKey}
                      onChange={(e) => setMaskedApiKey(e.target.value)}
                      placeholder={dict.settings.maskedEmailApiKeyPlaceholder}
                      className="ks-input w-full border-[var(--border-strong)] font-mono-tabular"
                    />
                  )}
                  <div className="flex items-center justify-end gap-2">
                    <button
                      type="button"
                      disabled={maskedBusy}
                      onClick={async () => {
                        setMaskedBusy(true);
                        try {
                          await updateAppSettings({
                            maskedEmail: {
                              provider: maskedProvider,
                              domain: maskedDomain.trim(),
                              apiKey: maskedApiKey.trim(),
                            },
                          });
                          const alias = await tauriClient.generatorGenerateMaskedEmail('example.com');
                          await tauriClient.clipboardCopySecret(alias, 'Masked Email', false);
                          showToast({
                            label: dict.settings.maskedEmailTitle,
                            text: alias,
                            kind: 'info',
                          });
                        } catch (err) {
                          showToast({
                            label: dict.settings.maskedEmailTitle,
                            text: err instanceof Error ? err.message : String(err),
                            kind: 'warning',
                          });
                        } finally {
                          setMaskedBusy(false);
                        }
                      }}
                      className="px-3 py-1.5 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-xs font-medium text-[var(--text-primary)] cursor-pointer"
                    >
                      {dict.settings.maskedEmailTestBtn}
                    </button>
                    <button
                      type="button"
                      disabled={maskedBusy}
                      onClick={async () => {
                        await updateAppSettings({
                          maskedEmail: {
                            provider: maskedProvider,
                            domain: maskedDomain.trim(),
                            apiKey: maskedApiKey.trim(),
                          },
                        });
                        showToast({
                          label: dict.settings.maskedEmailTitle,
                          text: dict.common.save,
                          kind: 'info',
                        });
                      }}
                      className="px-3 py-1.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] text-white text-xs font-medium cursor-pointer"
                    >
                      {dict.settings.maskedEmailSaveBtn}
                    </button>
                  </div>
                </div>

                {/* Equivalent Domains & Disabled Autofill Domains */}
                <div className="p-3.5 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3">
                  <div>
                    <div className="flex items-center justify-between gap-2 flex-wrap">
                      <div className="font-semibold text-[var(--text-primary)]">{dict.settings.equivDomainsTitle}</div>
                      {!localMode && (appSettings.syncedGlobalEquivalentDomains?.length ?? 0) > 0 && (
                        <span className="px-2 py-0.5 rounded-full bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[10.5px] font-medium">
                          {fmt(dict.settings.equivDomainsSyncedBadge, {
                            count: appSettings.syncedGlobalEquivalentDomains?.length ?? 0,
                          })}
                        </span>
                      )}
                    </div>
                    <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.equivDomainsDesc}</div>
                    <textarea
                      rows={3}
                      value={equivDomainsDraft}
                      onChange={(e) => setEquivDomainsDraft(e.target.value)}
                      placeholder="example.com, example.net&#10;mycorp.io, mycorp-internal.com"
                      className="mt-1.5 w-full rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] px-2.5 py-2 font-mono-tabular text-xs text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                    />
                  </div>
                  <div>
                    <div className="font-semibold text-[var(--text-primary)]">{dict.settings.disabledDomainsTitle}</div>
                    <div className="text-xs text-[var(--text-secondary)] mt-0.5">{dict.settings.disabledDomainsDesc}</div>
                    <textarea
                      rows={2}
                      value={disabledDomainsDraft}
                      onChange={(e) => setDisabledDomainsDraft(e.target.value)}
                      placeholder="localhost&#10;internal.admin.local"
                      className="mt-1.5 w-full rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] px-2.5 py-2 font-mono-tabular text-xs text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
                    />
                  </div>

                  <div className="flex justify-end">
                    <button
                      type="button"
                      onClick={async () => {
                        const customEquivalentDomains = equivDomainsDraft
                          .split('\n')
                          .map((line) =>
                            line
                              .split(',')
                              .map((d) => d.trim().toLowerCase())
                              .filter(Boolean),
                          )
                          .filter((group) => group.length >= 2);
                        const disabledAutofillDomains = disabledDomainsDraft
                          .split(/[\n,]+/)
                          .map((d) => d.trim().toLowerCase())
                          .filter(Boolean);
                        await updateAppSettings({
                          customEquivalentDomains,
                          disabledAutofillDomains,
                        });
                        showToast({
                          label: dict.settings.tabs.browser,
                          text: dict.common.save,
                          kind: 'info',
                        });
                      }}
                      className="px-3 py-1.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] text-white text-xs font-medium cursor-pointer"
                    >
                      {dict.settings.saveRulesBtn}
                    </button>
                  </div>
                </div>
              </div>

  );
}
