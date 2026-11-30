import { AlertTriangle, FileText, FileWarning, KeyRound, Loader2, RefreshCw, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import { KeyFileInput, type KeyFileSelection } from '../../components/KeyFileInput';
import { ModalDialog } from '../../components/ModalDialog';
import { useI18n } from '../../i18n';
import { tauriClient } from '../../services/tauriClient';
import { useSessionStore } from '../../stores/sessionStore';
import { useUiStore } from '../../stores/uiStore';
import { useVaultStore } from '../../stores/vaultStore';
import { saveExportResult } from '../../utils/files';
import { formatLocalVaultError } from '../../utils/localErrors';

const EMPTY_KEY_FILE: KeyFileSelection = { path: '' };

export function ConflictCopiesModal() {
  const { dict, fmt } = useI18n();
  const open = useUiStore((s) => s.conflictCopiesModalOpen);
  const setOpen = useUiStore((s) => s.setConflictCopiesModalOpen);
  const getFilter = useUiStore((s) => s.getFilter);
  const showToast = useUiStore((s) => s.showToast);

  const conflictCopies = useVaultStore((s) => s.conflictCopies);
  const refreshConflictCopies = useVaultStore((s) => s.refreshConflictCopies);
  const mergeLocalConflictCopies = useVaultStore((s) => s.mergeLocalConflictCopies);

  const [selectedPaths, setSelectedPaths] = useState<string[]>([]);
  const [useDiffCreds, setUseDiffCreds] = useState(false);
  const [conflictPassword, setConflictPassword] = useState('');
  const [conflictKeyFile, setConflictKeyFile] = useState<KeyFileSelection>(EMPTY_KEY_FILE);
  const [scanning, setScanning] = useState(false);
  const [merging, setMerging] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setError(null);
    setConflictPassword('');
    setConflictKeyFile(EMPTY_KEY_FILE);
    setUseDiffCreds(false);
    setScanning(true);
    void refreshConflictCopies()
      .then((copies) => {
        setSelectedPaths(copies);
      })
      .finally(() => setScanning(false));
  }, [open, refreshConflictCopies]);

  const togglePath = (path: string) => {
    setSelectedPaths((prev) =>
      prev.includes(path) ? prev.filter((p) => p !== path) : [...prev, path],
    );
  };

  const handleMerge = async (e: React.FormEvent) => {
    e.preventDefault();
    if (selectedPaths.length === 0) return;
    setMerging(true);
    setError(null);
    try {
      const res = await mergeLocalConflictCopies(
        selectedPaths,
        getFilter(),
        useDiffCreds
          ? {
              conflictPassword: conflictPassword || undefined,
              conflictKeyFilePath: conflictKeyFile.path.trim() || undefined,
              conflictKeyFileBytesBase64: conflictKeyFile.bytesBase64 || undefined,
            }
          : undefined,
      );
      showToast({
        label: dict.localVault.conflictModalTitle,
        text: fmt(dict.localVault.conflictMergedToast, {
          revision: res.revision,
          conflicts: res.conflictCount,
        }),
        kind: res.conflictCount > 0 ? 'warning' : 'info',
      });
      setOpen(false);
    } catch (err) {
      setError(formatLocalVaultError(err, dict));
    } finally {
      setMerging(false);
    }
  };

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      ariaLabelledBy="conflict-copies-title"
      closedBy="any"
      className="rounded-2xl w-[min(500px,92vw)] shadow-2xl"
    >
      <form onSubmit={(e) => void handleMerge(e)} className="p-5 flex flex-col gap-4 text-[13px]">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-amber-500/15 text-amber-600 dark:text-amber-400 flex items-center justify-center shrink-0 mt-0.5">
              <FileWarning size={17} />
            </div>
            <div>
              <h1 id="conflict-copies-title" className="text-sm font-semibold text-[var(--text-primary)]">
                {dict.localVault.conflictModalTitle}
              </h1>
              <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                {dict.localVault.conflictModalDesc}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setOpen(false)}
            aria-label={dict.common.close}
            className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--text-muted)] cursor-pointer"
          >
            <X size={15} />
          </button>
        </div>

        <div className="flex items-center justify-between">
          <span className="text-xs font-medium text-[var(--text-secondary)]">
            {fmt(dict.localVault.syncStateConflictCopies, { count: conflictCopies.length })}
          </span>
          <button
            type="button"
            disabled={scanning}
            onClick={() => {
              setScanning(true);
              void refreshConflictCopies()
                .then((copies) => setSelectedPaths(copies))
                .finally(() => setScanning(false));
            }}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-[var(--bg-card)] hover:bg-[var(--bg-hover)] border border-[var(--border-subtle)] text-xs text-[var(--text-primary)] cursor-pointer"
          >
            <RefreshCw size={12} className={scanning ? 'animate-spin' : ''} />
            {dict.localVault.conflictModalScanBtn}
          </button>
        </div>

        {conflictCopies.length === 0 ? (
          <div className="p-4 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs text-center text-[var(--text-muted)]">
            {dict.localVault.conflictModalEmpty}
          </div>
        ) : (
          <div className="max-h-44 overflow-y-auto ks-scroll rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] divide-y divide-[var(--border-subtle)]">
            {conflictCopies.map((path) => {
              const checked = selectedPaths.includes(path);
              const fileName = path.split(/[/\\]/).pop() || path;
              return (
                <label
                  key={path}
                  className="px-3.5 py-2.5 flex items-start gap-2.5 hover:bg-[var(--bg-hover)] cursor-pointer"
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() => togglePath(path)}
                    className="ks-checkbox mt-0.5 shrink-0"
                  />
                  <div className="min-w-0 flex-1">
                    <div className="font-medium text-[var(--text-primary)] truncate">{fileName}</div>
                    <div
                      title={path}
                      className="text-[11px] font-mono-tabular text-[var(--text-muted)] truncate"
                    >
                      {path}
                    </div>
                  </div>
                </label>
              );
            })}
          </div>
        )}

        {conflictCopies.length > 0 && (
          <div className="flex flex-col gap-2.5">
            <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)] cursor-pointer">
              <input
                type="checkbox"
                checked={useDiffCreds}
                onChange={(e) => setUseDiffCreds(e.target.checked)}
                className="ks-checkbox"
              />
              <span>{dict.localVault.conflictModalDiffCreds}</span>
            </label>
            {useDiffCreds && (
              <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-2.5">
                <input
                  type="password"
                  value={conflictPassword}
                  onChange={(e) => setConflictPassword(e.target.value)}
                  placeholder={dict.auth.masterPassword}
                  className="ks-input w-full border-[var(--border-strong)] font-mono-tabular"
                />
                <KeyFileInput
                  compact
                  value={conflictKeyFile}
                  onChange={setConflictKeyFile}
                  onHint={(m) => setError(m)}
                />
              </div>
            )}
          </div>
        )}

        {error && (
          <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/25 text-xs text-[var(--status-danger)]">
            {error}
          </div>
        )}

        <div className="flex justify-end gap-2 pt-1">
          <button
            type="button"
            onClick={() => setOpen(false)}
            className="px-3.5 py-2 rounded-lg border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-xs font-medium text-[var(--text-secondary)] cursor-pointer"
          >
            {dict.common.cancel}
          </button>
          <button
            type="submit"
            disabled={merging || selectedPaths.length === 0}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-50 text-xs font-semibold text-white cursor-pointer"
          >
            {merging && <Loader2 size={13} className="animate-spin" />}
            {fmt(dict.localVault.conflictModalMergeBtn, { count: selectedPaths.length })}
          </button>
        </div>
      </form>
    </ModalDialog>
  );
}

export function NeedsPasswordModal() {
  const { dict } = useI18n();
  const open = useUiStore((s) => s.needsPasswordModalOpen);
  const setOpen = useUiStore((s) => s.setNeedsPasswordModalOpen);
  const getFilter = useUiStore((s) => s.getFilter);
  const showToast = useUiStore((s) => s.showToast);

  const local = useSessionStore((s) => s.local);
  const syncNow = useVaultStore((s) => s.syncNow);

  const [password, setPassword] = useState('');
  const [useKeyFile, setUseKeyFile] = useState(false);
  const [keyFile, setKeyFile] = useState<KeyFileSelection>(EMPTY_KEY_FILE);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setPassword('');
    setUseKeyFile(Boolean(local?.requiresKeyFile));
    setKeyFile(EMPTY_KEY_FILE);
    setError(null);
  }, [open, local?.requiresKeyFile]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!password) return;
    setBusy(true);
    setError(null);
    try {
      await syncNow(getFilter(), {
        remotePassword: password,
        remoteKeyFilePath: useKeyFile ? keyFile.path.trim() || undefined : undefined,
        remoteKeyFileBytesBase64: useKeyFile ? keyFile.bytesBase64 || undefined : undefined,
      });
      showToast({
        label: dict.localVault.needsPwModalTitle,
        text: dict.localVault.needsPwResolvedToast,
        kind: 'info',
      });
      setOpen(false);
    } catch (err) {
      setError(formatLocalVaultError(err, dict));
    } finally {
      setBusy(false);
    }
  };

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      ariaLabelledBy="needs-pw-title"
      closedBy="any"
      className="rounded-2xl w-[min(460px,92vw)] shadow-2xl"
    >
      <form onSubmit={(e) => void handleSubmit(e)} className="p-5 flex flex-col gap-4 text-[13px]">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <div className="w-8 h-8 rounded-lg bg-[var(--status-danger)]/12 text-[var(--status-danger)] flex items-center justify-center shrink-0 mt-0.5">
              <AlertTriangle size={17} />
            </div>
            <div>
              <h1 id="needs-pw-title" className="text-sm font-semibold text-[var(--text-primary)]">
                {dict.localVault.needsPwModalTitle}
              </h1>
              <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                {dict.localVault.needsPwModalDesc}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setOpen(false)}
            aria-label={dict.common.close}
            className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--text-muted)] cursor-pointer"
          >
            <X size={15} />
          </button>
        </div>

        {local?.targetPath && (
          <div className="px-3 py-2 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[11px] font-mono-tabular text-[var(--text-secondary)] truncate" title={local.targetPath}>
            {local.targetPath}
          </div>
        )}

        <div>
          <label htmlFor="needs-pw-input" className="block text-xs font-medium text-[var(--text-secondary)] mb-1">
            {dict.localVault.needsPwModalNewPwLabel}
          </label>
          <div className="relative flex items-center">
            <KeyRound size={14} className="absolute left-3 text-[var(--text-muted)]" />
            <input
              id="needs-pw-input"
              type="password"
              required
              autoFocus
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder={dict.localVault.needsPwModalNewPwLabel}
              className="w-full pl-9 pr-3 py-2 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] font-mono-tabular text-[13px] text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
            />
          </div>
        </div>

        <label className="flex items-center gap-2 text-xs text-[var(--text-secondary)] cursor-pointer">
          <input
            type="checkbox"
            checked={useKeyFile}
            onChange={(e) => setUseKeyFile(e.target.checked)}
            className="ks-checkbox"
          />
          <span>{dict.localVault.useOptionalKeyFile}</span>
        </label>

        {useKeyFile && (
          <KeyFileInput
            compact
            value={keyFile}
            onChange={setKeyFile}
            onHint={(m) => setError(m)}
          />
        )}

        {error && (
          <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/25 text-xs text-[var(--status-danger)]">
            {error}
          </div>
        )}

        <div className="flex justify-end gap-2 pt-1">
          <button
            type="button"
            onClick={() => setOpen(false)}
            className="px-3.5 py-2 rounded-lg border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-xs font-medium text-[var(--text-secondary)] cursor-pointer"
          >
            {dict.common.cancel}
          </button>
          <button
            type="submit"
            disabled={busy || !password}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-50 text-xs font-semibold text-white cursor-pointer"
          >
            {busy && <Loader2 size={13} className="animate-spin" />}
            {dict.localVault.needsPwModalSubmitBtn}
          </button>
        </div>
      </form>
    </ModalDialog>
  );
}

export function EmergencyKitPromptModal() {
  const { dict } = useI18n();
  const open = useUiStore((s) => s.emergencyKitPromptOpen);
  const setOpen = useUiStore((s) => s.setEmergencyKitPromptOpen);
  const showToast = useUiStore((s) => s.showToast);
  const local = useSessionStore((s) => s.local);
  const [busy, setBusy] = useState(false);

  const handleExport = async () => {
    setBusy(true);
    try {
      const res = await tauriClient.localVaultExportEmergencyKit();
      const saved = await saveExportResult(res, {
        mimeType: 'application/pdf',
        isBase64: true,
        title: dict.settings.emergencyKitTitle,
        extensions: ['pdf'],
      });
      if (!saved.saved) return;
      showToast({
        label: dict.settings.emergencyKitTitle,
        text: saved.path ?? res.fileName,
        kind: 'info',
      });
      setOpen(false);
    } catch (err) {
      showToast({
        label: dict.settings.emergencyKitTitle,
        text: err instanceof Error ? err.message : String(err),
        kind: 'warning',
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <ModalDialog
      open={open}
      onClose={() => setOpen(false)}
      ariaLabelledBy="ek-prompt-title"
      closedBy="any"
      className="rounded-2xl w-[min(440px,92vw)] shadow-2xl"
    >
      <div className="p-5 flex flex-col gap-4 text-[13px]">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-start gap-2.5">
            <div className="w-9 h-9 rounded-xl bg-[var(--accent-soft)] text-[var(--accent-primary)] flex items-center justify-center shrink-0">
              <FileText size={18} />
            </div>
            <div>
              <h1 id="ek-prompt-title" className="text-sm font-semibold text-[var(--text-primary)]">
                {dict.settings.emergencyKitTitle}
              </h1>
              <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                {dict.localVault.createSuccessEmergencyHint}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setOpen(false)}
            aria-label={dict.common.close}
            className="p-1.5 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--text-muted)] cursor-pointer"
          >
            <X size={15} />
          </button>
        </div>

        {local && (
          <div className="p-3 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs flex flex-col gap-1">
            <div className="font-medium text-[var(--text-primary)]">{local.displayName}</div>
            <div className="font-mono-tabular text-[11px] text-[var(--text-muted)] truncate" title={local.targetPath}>
              {local.targetPath}
            </div>
          </div>
        )}

        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={() => setOpen(false)}
            className="px-3.5 py-2 rounded-lg border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-xs font-medium text-[var(--text-secondary)] cursor-pointer"
          >
            {dict.common.close}
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleExport()}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-50 text-xs font-semibold text-white cursor-pointer"
          >
            {busy ? <Loader2 size={13} className="animate-spin" /> : <FileText size={13} />}
            {dict.localVault.exportEmergencyNowBtn}
          </button>
        </div>
      </div>
    </ModalDialog>
  );
}
