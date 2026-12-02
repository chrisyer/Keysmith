import {
  AlertTriangle,
  ArrowDownToLine,
  ArrowLeft,
  ArrowUpFromLine,
  Eye,
  EyeOff,
  FolderOpen,
  History,
  Loader2,
  Plus,
  Trash2,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { ImportPreviewPanel } from '../../../components/ImportPreviewPanel';
import { KeyFileInput, type KeyFileSelection } from '../../../components/KeyFileInput';
import { useI18n } from '../../../i18n';
import {
  type ExtendedExportFormat,
  type ExtendedImportFormat,
  isLocalMode,
  tauriClient,
} from '../../../services/tauriClient';
import { useSessionStore } from '../../../stores/sessionStore';
import { useUiStore } from '../../../stores/uiStore';
import { useVaultStore } from '../../../stores/vaultStore';
import type { ImportPreviewResult, ImportSummary, LocalSnapshotInfo } from '../../../types/domain';
import { readFileAsBase64, readFileAsText, saveExportResult } from '../../../utils/files';
import { formatDateTime } from '../../../utils/format';
import { formatLocalVaultError } from '../../../utils/localErrors';
import type { EscapeInterceptorRef } from './types';

interface ImportExportTabProps {
  initialImportFormat: ExtendedImportFormat | null;
  onConsumeInitialImportFormat: () => void;
  escapeInterceptorRef: EscapeInterceptorRef;
}

export function ImportExportTab({
  initialImportFormat,
  onConsumeInitialImportFormat,
  escapeInterceptorRef,
}: ImportExportTabProps) {
  const { dict, fmt } = useI18n();
  const getFilter = useUiStore((s) => s.getFilter);
  const showToast = useUiStore((s) => s.showToast);

  const mode = useSessionStore((s) => s.mode);
  const local = useSessionStore((s) => s.local);
  const email = useSessionStore((s) => s.email);
  const serverUrl = useSessionStore((s) => s.serverUrl);
  const localMode = isLocalMode(mode);
  const appSettings = useSessionStore((s) => s.appSettings);
  const updateAppSettings = useSessionStore((s) => s.updateAppSettings);

  const vaults = useVaultStore((s) => s.vaults);
  const refreshAll = useVaultStore((s) => s.refreshAll);

  const [ioMode, setIoMode] = useState<'import' | 'export'>('import');
  const [importDragActive, setImportDragActive] = useState(false);
  const [importFormat, setImportFormat] = useState<ExtendedImportFormat>('kdbx');
  const [importTargetVaultId, setImportTargetVaultId] = useState('');
  const [importFile, setImportFile] = useState<File | null>(null);
  const importFileInputRef = useRef<HTMLInputElement>(null);
  const importPassphraseRef = useRef<HTMLInputElement>(null);
  const [importPassphrase, setImportPassphrase] = useState('');
  const [importPassphraseShow, setImportPassphraseShow] = useState(false);
  const [importKdbxKeyFile, setImportKdbxKeyFile] = useState<KeyFileSelection>({ path: '' });
  const [previewingImport, setPreviewingImport] = useState(false);
  const [importPreview, setImportPreview] = useState<ImportPreviewResult | null>(null);
  const [selectedImportIndices, setSelectedImportIndices] = useState<Set<number>>(() => new Set());
  const [importError, setImportError] = useState<string | null>(null);
  const [importing, setImporting] = useState(false);
  const [importResult, setImportResult] = useState<ImportSummary | null>(null);

  const [exportStep, setExportStep] = useState<'config' | 'verify'>('config');
  const [exportFormat, setExportFormat] = useState<ExtendedExportFormat>('keysmith');
  const [selectedExportVaultIds, setSelectedExportVaultIds] = useState<Set<string>>(() => new Set());
  const [exportVaultSelectionTouched, setExportVaultSelectionTouched] = useState(false);
  const [exportMasterPw, setExportMasterPw] = useState('');
  const [exportMasterPwShow, setExportMasterPwShow] = useState(false);
  const exportMasterPwRef = useRef<HTMLInputElement>(null);
  const [verifyKeyFile, setVerifyKeyFile] = useState<KeyFileSelection>({ path: '' });
  const [exportPassphrase, setExportPassphrase] = useState('');
  const [exportPassphraseShow, setExportPassphraseShow] = useState(false);
  const [exportKdbxKeyFile, setExportKdbxKeyFile] = useState<KeyFileSelection>({ path: '' });
  const [exportError, setExportError] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);

  const [snapshots, setSnapshots] = useState<LocalSnapshotInfo[]>([]);
  const [snapshotBusy, setSnapshotBusy] = useState(false);
  const [confirmRestoreSnapId, setConfirmRestoreSnapId] = useState<string | null>(null);

  useEffect(() => {
    escapeInterceptorRef.current = () => {
      if (confirmRestoreSnapId !== null) {
        setConfirmRestoreSnapId(null);
        return true;
      }
      return false;
    };
    return () => {
      escapeInterceptorRef.current = null;
    };
  }, [escapeInterceptorRef, confirmRestoreSnapId]);

  useEffect(() => {
    let active = true;
    void tauriClient
      .snapshotList()
      .then((list) => {
        if (active) setSnapshots(list);
      })
      .catch(() => {
        if (active) setSnapshots([]);
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (initialImportFormat) {
      setIoMode('import');
      setImportFormat(initialImportFormat);
      onConsumeInitialImportFormat();
    }
  }, [initialImportFormat, onConsumeInitialImportFormat]);

  useEffect(() => {
    if (
      ioMode === 'import' &&
      importFile &&
      !importPreview &&
      (importFormat === 'kdbx' || importFormat === 'keysmith_encrypted_json')
    ) {
      const raf = requestAnimationFrame(() => importPassphraseRef.current?.focus());
      return () => cancelAnimationFrame(raf);
    }
  }, [ioMode, importFile, importPreview, importFormat]);

  useEffect(() => {
    if (ioMode === 'export' && exportStep === 'verify') {
      const raf = requestAnimationFrame(() => exportMasterPwRef.current?.focus());
      return () => cancelAnimationFrame(raf);
    }
  }, [ioMode, exportStep]);

  useEffect(() => {
    setImportDragActive(false);
    setImportResult(null);
    setImportPreview(null);
    setSelectedImportIndices(new Set());
    setImportFile(null);
    if (importFileInputRef.current) {
      importFileInputRef.current.value = '';
    }
    setImportPassphrase('');
    setImportPassphraseShow(false);
    setImportKdbxKeyFile({ path: '' });
    setImportError(null);
    setExportStep('config');
    setExportMasterPw('');
    setExportMasterPwShow(false);
    setVerifyKeyFile({ path: '' });
    setExportPassphrase('');
    setExportPassphraseShow(false);
    setExportKdbxKeyFile({ path: '' });
    setExportError(null);
    setExportVaultSelectionTouched(false);
    setConfirmRestoreSnapId(null);
  }, [mode, local?.vaultId, email, serverUrl]);

  useEffect(() => {
    setSelectedExportVaultIds((prev) => {
      if (!exportVaultSelectionTouched) {
        return new Set(vaults.map((v) => v.id));
      }
      const validIds = new Set(vaults.map((v) => v.id));
      const next = new Set<string>();
      for (const id of prev) {
        if (validIds.has(id)) next.add(id);
      }
      return next;
    });
  }, [vaults, exportVaultSelectionTouched]);

  const hasImportKdbxKeyFile = Boolean(
    importKdbxKeyFile.path.trim() || importKdbxKeyFile.bytesBase64?.trim(),
  );

  const runPreviewImport = async (
    targetFile: File,
    targetFormat: ExtendedImportFormat,
    passphrase: string,
    keyFile: KeyFileSelection,
  ) => {
    setPreviewingImport(true);
    setImportError(null);
    setImportResult(null);
    try {
      const isBinary = targetFormat === '1pux' || targetFormat === 'kdbx';
      const data = isBinary
        ? await readFileAsBase64(targetFile)
        : await readFileAsText(targetFile);
      const hasKf = Boolean(keyFile.path.trim() || keyFile.bytesBase64?.trim());
      const preview = await tauriClient.vaultImportPreview(
        targetFormat,
        data,
        isBinary,
        targetFormat === 'keysmith_encrypted_json' || targetFormat === 'kdbx'
          ? passphrase
          : undefined,
        targetFormat === 'kdbx' && hasKf
          ? {
              importKeyFilePath: keyFile.path.trim() || undefined,
              importKeyFileBytesBase64: keyFile.bytesBase64 || undefined,
            }
          : undefined,
      );
      setImportPreview(preview);
      setSelectedImportIndices(new Set(preview.items.map((i) => i.index)));
    } catch (err) {
      const msg = formatLocalVaultError(err, dict);
      setImportError(msg);
      showToast({
        label: dict.settings.tabs.import_export,
        text: msg,
        kind: 'warning',
      });
    } finally {
      setPreviewingImport(false);
    }
  };

  const processSelectedImportFile = async (file: File) => {
    setImportFile(file);
    setImportPreview(null);
    setSelectedImportIndices(new Set());
    setImportError(null);
    setImportResult(null);
    setImportPassphrase('');
    setImportPassphraseShow(false);
    setImportKdbxKeyFile({ path: '' });

    const lower = file.name.toLowerCase();
    let detectedFormat: ExtendedImportFormat = importFormat;
    if (lower.endsWith('.kdbx')) {
      detectedFormat = 'kdbx';
    } else if (lower.endsWith('.1pux')) {
      detectedFormat = '1pux';
    } else if (lower.endsWith('.json')) {
      try {
        const text = await readFileAsText(file);
        const parsed = JSON.parse(text) as { schema?: unknown } | null;
        detectedFormat =
          parsed?.schema === 'keysmith.export.v1'
            ? 'keysmith_encrypted_json'
            : 'bitwarden_json';
      } catch {
        detectedFormat = 'bitwarden_json';
      }
    } else if (lower.endsWith('.csv')) {
      try {
        const text = await readFileAsText(file);
        const firstLine = (text.split(/\r?\n/, 1)[0] ?? '').trim().toLowerCase();
        detectedFormat = firstLine.startsWith('folder,favorite,type,name')
          ? 'bitwarden_csv'
          : 'chrome_csv';
      } catch {
        detectedFormat = 'chrome_csv';
      }
    }

    setImportFormat(detectedFormat);
    if (detectedFormat !== 'kdbx' && detectedFormat !== 'keysmith_encrypted_json') {
      await runPreviewImport(file, detectedFormat, '', { path: '' });
    }
  };

  const handleSelectImportSource = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    void processSelectedImportFile(file);
  };

  const handlePreviewImport = async () => {
    if (!importFile) return;
    await runPreviewImport(importFile, importFormat, importPassphrase, importKdbxKeyFile);
  };

  const handleExecuteImport = async (useSelectedIndices: boolean) => {
    if (!importFile) return;
    setImporting(true);
    setImportError(null);
    setImportResult(null);
    try {
      const isBinary = importFormat === '1pux' || importFormat === 'kdbx';
      const data = isBinary ? await readFileAsBase64(importFile) : await readFileAsText(importFile);
      const summary = await tauriClient.vaultImport(
        importFormat,
        data,
        isBinary,
        importTargetVaultId || null,
        importFormat === 'keysmith_encrypted_json' || importFormat === 'kdbx'
          ? importPassphrase
          : undefined,
        {
          ...(importFormat === 'kdbx' && hasImportKdbxKeyFile
            ? {
                importKeyFilePath: importKdbxKeyFile.path.trim() || undefined,
                importKeyFileBytesBase64: importKdbxKeyFile.bytesBase64 || undefined,
              }
            : {}),
          ...(useSelectedIndices ? { selectedIndices: Array.from(selectedImportIndices) } : {}),
        },
      );
      setImportResult(summary);
      setImportFile(null);
      setImportPreview(null);
      setSelectedImportIndices(new Set());
      setImportPassphrase('');
      setImportKdbxKeyFile({ path: '' });
      await refreshAll(getFilter());
      showToast({
        label: dict.settings.tabs.import_export,
        text: fmt(dict.settings.importSummary, {
          vaults: summary.importedVaults,
          items: summary.importedItems,
          skipped: summary.skippedItems,
        }),
        kind: 'info',
      });
    } catch (err) {
      const msg = formatLocalVaultError(err, dict);
      setImportError(msg);
      showToast({
        label: dict.settings.tabs.import_export,
        text: msg,
        kind: 'warning',
      });
    } finally {
      setImporting(false);
    }
  };

  const handleExportSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setExportError(null);
    if (selectedExportVaultIds.size === 0) {
      const msg = dict.settings.exportNoVaultSelectedErr;
      setExportError(msg);
      showToast({ label: dict.settings.tabs.import_export, text: msg, kind: 'warning' });
      return;
    }
    if (!exportMasterPw) return;
    setExporting(true);
    try {
      const vaultIds =
        selectedExportVaultIds.size === vaults.length
          ? undefined
          : Array.from(selectedExportVaultIds);
      const result = await tauriClient.vaultExport(
        exportFormat,
        exportMasterPw,
        exportFormat === 'keysmith' ||
        exportFormat === 'keysmith_encrypted_json' ||
        exportFormat === 'kdbx'
          ? exportPassphrase || undefined
          : undefined,
        {
          vaultIds,
          verifyKeyFilePath:
            localMode && local?.requiresKeyFile ? verifyKeyFile.path.trim() || undefined : undefined,
          verifyKeyFileBytesBase64:
            localMode && local?.requiresKeyFile ? verifyKeyFile.bytesBase64 || undefined : undefined,
          exportKeyFilePath:
            exportFormat === 'kdbx' || exportFormat === 'keysmith'
              ? exportKdbxKeyFile.path.trim() || undefined
              : undefined,
          exportKeyFileBytesBase64:
            exportFormat === 'kdbx' || exportFormat === 'keysmith'
              ? exportKdbxKeyFile.bytesBase64 || undefined
              : undefined,
        },
      );
      const isBinaryExport = exportFormat === 'kdbx' || exportFormat === 'keysmith';
      const saved = await saveExportResult(result, {
        mimeType:
          exportFormat === 'csv'
            ? 'text/csv;charset=utf-8'
            : isBinaryExport
              ? 'application/octet-stream'
              : 'application/json;charset=utf-8',
        isBase64: isBinaryExport,
        title: dict.settings.exportBtn,
        extensions:
          exportFormat === 'keysmith'
            ? ['keysmith']
            : exportFormat === 'kdbx'
              ? ['kdbx']
              : exportFormat === 'csv'
                ? ['csv']
                : ['json'],
      });
      if (!saved.saved) return;
      setExportStep('config');
      setExportMasterPw('');
      setVerifyKeyFile({ path: '' });
      setExportPassphrase('');
      setExportKdbxKeyFile({ path: '' });
      showToast({
        label: dict.settings.tabs.import_export,
        text: saved.path ?? result.fileName,
        kind: 'info',
      });
    } catch (err) {
      const msg = formatLocalVaultError(err, dict);
      setExportError(msg);
      showToast({
        label: dict.settings.tabs.import_export,
        text: msg,
        kind: 'warning',
      });
    } finally {
      setExporting(false);
    }
  };

              const formatLabel = (fmtId: ExtendedExportFormat): string => {
                switch (fmtId) {
                  case 'keysmith':
                    return dict.settings.keysmithVaultFormat;
                  case 'kdbx':
                    return 'KeePass (.kdbx)';
                  case 'keysmith_encrypted_json':
                    return dict.settings.encryptedJson;
                  case 'bitwarden_json':
                    return dict.settings.bwJson;
                  case 'csv':
                    return dict.settings.csvPlain;
                }
              };
              const isEncryptedImport =
                importFormat === 'kdbx' || importFormat === 'keysmith_encrypted_json';
              const resetImportToFileStep = () => {
                setImportFile(null);
                setImportPreview(null);
                setSelectedImportIndices(new Set());
                setImportError(null);
                setImportPassphrase('');
                setImportPassphraseShow(false);
                setImportKdbxKeyFile({ path: '' });
                if (importFileInputRef.current) {
                  importFileInputRef.current.value = '';
                }
              };

              return (
              <div className="flex flex-col gap-4 text-[13px]">
                {/* Segmented Switcher: Import | Export */}
                <div
                  role="tablist"
                  aria-label={dict.settings.tabs.import_export}
                  className="grid grid-cols-2 gap-1 p-1 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)]"
                >
                  <button
                    type="button"
                    role="tab"
                    aria-selected={ioMode === 'import'}
                    onClick={() => {
                      setIoMode('import');
                      setExportError(null);
                    }}
                    className={`py-2 px-3 rounded-lg text-[13px] flex items-center justify-center gap-1.5 border transition-colors cursor-pointer ${
                      ioMode === 'import'
                        ? 'bg-[var(--bg-selected)] text-[var(--accent-primary)] border-[var(--accent-primary)]/35 font-semibold'
                        : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] font-medium'
                    }`}
                  >
                    <ArrowDownToLine size={14} className="shrink-0" />
                    <span>{dict.settings.importTitle}</span>
                  </button>
                  <button
                    type="button"
                    role="tab"
                    aria-selected={ioMode === 'export'}
                    onClick={() => {
                      setIoMode('export');
                      setImportError(null);
                    }}
                    className={`py-2 px-3 rounded-lg text-[13px] flex items-center justify-center gap-1.5 border transition-colors cursor-pointer ${
                      ioMode === 'export'
                        ? 'bg-[var(--bg-selected)] text-[var(--accent-primary)] border-[var(--accent-primary)]/35 font-semibold'
                        : 'border-transparent text-[var(--text-secondary)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] font-medium'
                    }`}
                  >
                    <ArrowUpFromLine size={14} className="shrink-0" />
                    <span>{dict.settings.exportTitle}</span>
                  </button>
                </div>

                {/* Import Flow (3-Step Progressive Disclosure) */}
                {ioMode === 'import' && (
                  <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3.5">
                    <input
                      ref={importFileInputRef}
                      type="file"
                      accept=".kdbx,.1pux,.json,.csv"
                      onChange={handleSelectImportSource}
                      className="hidden"
                    />

                    {/* Step 1: Choose / Drop Source File */}
                    {!importFile && (
                      <>
                        <button
                          type="button"
                          disabled={previewingImport || importing}
                          onClick={() => importFileInputRef.current?.click()}
                          onDragOver={(e) => {
                            e.preventDefault();
                            if (!importDragActive) setImportDragActive(true);
                          }}
                          onDragLeave={(e) => {
                            e.preventDefault();
                            setImportDragActive(false);
                          }}
                          onDrop={(e) => {
                            e.preventDefault();
                            setImportDragActive(false);
                            const file = e.dataTransfer.files?.[0];
                            if (file) void processSelectedImportFile(file);
                          }}
                          className={`w-full px-4 py-8 rounded-xl border-2 border-dashed flex flex-col items-center text-center gap-2 transition-colors cursor-pointer ${
                            importDragActive
                              ? 'border-[var(--accent-primary)] bg-[var(--accent-soft)]/50'
                              : 'border-[var(--border-strong)] bg-[var(--bg-detail)]/40 hover:bg-[var(--bg-hover)]'
                          }`}
                        >
                          <div className="w-10 h-10 rounded-full bg-[var(--accent-soft)] text-[var(--accent-primary)] flex items-center justify-center">
                            <FolderOpen size={18} />
                          </div>
                          <div className="text-[13px] font-medium text-[var(--text-primary)]">
                            {dict.settings.importChooseSourceBtn}
                          </div>
                          <p className="text-[11.5px] text-[var(--text-muted)] max-w-md leading-relaxed">
                            {dict.settings.importDropzoneHint}
                          </p>
                        </button>

                        {importError && (
                          <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/30 text-xs text-[var(--status-danger)] flex items-start gap-2">
                            <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                            <span className="break-words">{importError}</span>
                          </div>
                        )}

                        {importResult && (
                          <div className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-xs flex flex-col gap-1">
                            <div className="font-medium text-[var(--text-primary)]">
                              {fmt(dict.settings.importSummary, {
                                vaults: importResult.importedVaults,
                                items: importResult.importedItems,
                                skipped: importResult.skippedItems,
                              })}
                            </div>
                            {importResult.warnings.length > 0 && (
                              <ul className="list-disc pl-4 text-[11px] text-amber-700 dark:text-amber-300 space-y-0.5">
                                {importResult.warnings.map((w, wi) => (
                                  <li key={wi}>{w}</li>
                                ))}
                              </ul>
                            )}
                          </div>
                        )}
                      </>
                    )}

                    {/* Step 2: Format Confirmation & Decryption Credentials */}
                    {importFile && !importPreview && (
                      <form
                        onSubmit={(e) => {
                          e.preventDefault();
                          void handlePreviewImport();
                        }}
                        className="flex flex-col gap-3.5"
                      >
                        <div className="flex items-center justify-between gap-2 pb-2 border-b border-[var(--border-subtle)]">
                          <button
                            type="button"
                            disabled={previewingImport}
                            onClick={resetImportToFileStep}
                            className="inline-flex items-center gap-1 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
                          >
                            <ArrowLeft size={13} />
                            <span>{dict.settings.importChangeFileBtn}</span>
                          </button>
                          <span
                            title={importFile.name}
                            className="px-2.5 py-1 rounded-md bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-[11.5px] font-mono-tabular text-[var(--text-primary)] truncate max-w-[260px]"
                          >
                            {importFile.name} ({Math.max(1, Math.round(importFile.size / 1024))} KB)
                          </span>
                        </div>

                        <label className="flex flex-col gap-1">
                          <span className="text-xs font-medium text-[var(--text-secondary)]">
                            {dict.settings.importFormatLabel}
                          </span>
                          <select
                            value={importFormat}
                            onChange={(e) => {
                              setImportFormat(e.target.value as ExtendedImportFormat);
                              setImportError(null);
                            }}
                            className="ks-select w-full"
                          >
                            <option value="kdbx">KeePass (.kdbx)</option>
                            <option value="1pux">1Password (.1pux)</option>
                            <option value="keysmith_encrypted_json">{dict.settings.encryptedJson}</option>
                            <option value="bitwarden_json">Bitwarden / Vaultwarden JSON</option>
                            <option value="bitwarden_csv">Bitwarden CSV</option>
                            <option value="chrome_csv">Chrome / Safari CSV</option>
                          </select>
                        </label>

                        {importFormat === 'kdbx' && (
                          <div className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] flex flex-col gap-2.5 text-xs">
                            <p className="text-[11px] text-[var(--text-secondary)] leading-relaxed">
                              {dict.settings.importKdbxCredsHint}
                            </p>
                            <div className="flex flex-col gap-1">
                              <label
                                htmlFor="settings-import-kdbx-pw"
                                className="font-medium text-[var(--text-secondary)]"
                              >
                                {dict.settings.importKdbxPasswordLabel}
                              </label>
                              <div className="relative flex items-center">
                                <input
                                  ref={importPassphraseRef}
                                  id="settings-import-kdbx-pw"
                                  type={importPassphraseShow ? 'text' : 'password'}
                                  value={importPassphrase}
                                  onChange={(e) => {
                                    setImportPassphrase(e.target.value);
                                    setImportError(null);
                                  }}
                                  autoComplete="off"
                                  autoCorrect="off"
                                  autoCapitalize="off"
                                  spellCheck={false}
                                  placeholder={dict.settings.importKdbxPasswordPlaceholder}
                                  className="ks-input w-full !pr-9 border-[var(--border-strong)] font-mono-tabular"
                                />
                                <button
                                  type="button"
                                  onClick={() => setImportPassphraseShow((v) => !v)}
                                  aria-label={importPassphraseShow ? dict.common.hide : dict.common.show}
                                  className="absolute right-2 p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                                >
                                  {importPassphraseShow ? <EyeOff size={14} /> : <Eye size={14} />}
                                </button>
                              </div>
                            </div>

                            <KeyFileInput
                              compact
                              label={dict.settings.importKdbxKeyFileLabel}
                              value={importKdbxKeyFile}
                              onChange={(next) => {
                                setImportKdbxKeyFile(next);
                                setImportError(null);
                              }}
                              onHint={(msg) => {
                                setImportError(msg);
                                showToast({
                                  label: dict.settings.tabs.import_export,
                                  text: msg,
                                  kind: 'warning',
                                });
                              }}
                            />
                          </div>
                        )}

                        {importFormat === 'keysmith_encrypted_json' && (
                          <div className="flex flex-col gap-1">
                            <label
                              htmlFor="settings-import-backup-pw"
                              className="text-xs font-medium text-[var(--text-secondary)]"
                            >
                              {dict.localVault.createImportBackupPwLabel}
                            </label>
                            <div className="relative flex items-center">
                              <input
                                ref={importPassphraseRef}
                                id="settings-import-backup-pw"
                                type={importPassphraseShow ? 'text' : 'password'}
                                value={importPassphrase}
                                onChange={(e) => {
                                  setImportPassphrase(e.target.value);
                                  setImportError(null);
                                }}
                                autoComplete="off"
                                autoCorrect="off"
                                autoCapitalize="off"
                                spellCheck={false}
                                placeholder={dict.settings.importPassphrasePlaceholder}
                                className="ks-input w-full !pr-9 border-[var(--border-strong)] font-mono-tabular"
                              />
                              <button
                                type="button"
                                onClick={() => setImportPassphraseShow((v) => !v)}
                                aria-label={importPassphraseShow ? dict.common.hide : dict.common.show}
                                className="absolute right-2 p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                              >
                                {importPassphraseShow ? <EyeOff size={14} /> : <Eye size={14} />}
                              </button>
                            </div>
                          </div>
                        )}

                        {importError && (
                          <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/30 text-xs text-[var(--status-danger)] flex items-start gap-2">
                            <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                            <span className="break-words">{importError}</span>
                          </div>
                        )}

                        <div className="flex justify-end pt-0.5">
                          <button
                            type="submit"
                            disabled={
                              previewingImport ||
                              (importFormat === 'kdbx' && !importPassphrase && !hasImportKdbxKeyFile)
                            }
                            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-45 text-white text-[13px] font-medium cursor-pointer shrink-0"
                          >
                            {previewingImport ? (
                              <Loader2 size={14} className="animate-spin" />
                            ) : (
                              <ArrowDownToLine size={14} />
                            )}
                            {previewingImport
                              ? dict.settings.importParsingBtn
                              : dict.settings.importParseSelectBtn}
                          </button>
                        </div>
                      </form>
                    )}

                    {/* Step 3: Preview & Confirm Import */}
                    {importFile && importPreview && (
                      <div className="flex flex-col gap-3.5">
                        <div className="flex items-center justify-between gap-2 pb-2 border-b border-[var(--border-subtle)]">
                          <button
                            type="button"
                            disabled={importing}
                            onClick={() => {
                              if (isEncryptedImport) {
                                setImportPreview(null);
                                setSelectedImportIndices(new Set());
                                setImportError(null);
                              } else {
                                resetImportToFileStep();
                              }
                            }}
                            className="inline-flex items-center gap-1 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
                          >
                            <ArrowLeft size={13} />
                            <span>
                              {isEncryptedImport
                                ? dict.settings.importBackToCredsBtn
                                : dict.settings.importChangeFileBtn}
                            </span>
                          </button>
                          <div className="flex items-center gap-2 min-w-0">
                            <span
                              title={importFile.name}
                              className="px-2.5 py-1 rounded-md bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-[11.5px] font-mono-tabular text-[var(--text-primary)] truncate max-w-[200px]"
                            >
                              {importFile.name}
                            </span>
                            {isEncryptedImport && (
                              <button
                                type="button"
                                disabled={importing}
                                onClick={resetImportToFileStep}
                                className="text-[11px] font-medium text-[var(--accent-primary)] hover:underline cursor-pointer shrink-0"
                              >
                                {dict.settings.importChangeFileBtn}
                              </button>
                            )}
                          </div>
                        </div>

                        <label className="flex flex-col gap-1">
                          <span className="text-xs font-medium text-[var(--text-secondary)]">
                            {dict.settings.importTargetVaultLabel}
                          </span>
                          <select
                            value={importTargetVaultId}
                            onChange={(e) => setImportTargetVaultId(e.target.value)}
                            className="ks-select w-full"
                          >
                            <option value="">{dict.settings.importPreserveGroupsOption}</option>
                            {vaults
                              .filter((v) => !v.isOrganization)
                              .map((v) => (
                                <option key={v.id} value={v.id}>
                                  {v.name}
                                </option>
                              ))}
                          </select>
                        </label>

                        <ImportPreviewPanel
                          preview={importPreview}
                          selectedIndices={selectedImportIndices}
                          onChangeSelected={setSelectedImportIndices}
                        />

                        {importError && (
                          <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/30 text-xs text-[var(--status-danger)] flex items-start gap-2">
                            <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                            <span className="break-words">{importError}</span>
                          </div>
                        )}

                        <div className="flex justify-end pt-0.5">
                          <button
                            type="button"
                            disabled={importing || selectedImportIndices.size === 0}
                            onClick={() => void handleExecuteImport(true)}
                            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-45 text-white text-[13px] font-medium cursor-pointer shrink-0"
                          >
                            {importing ? (
                              <Loader2 size={14} className="animate-spin" />
                            ) : (
                              <ArrowDownToLine size={14} />
                            )}
                            {importing
                              ? dict.settings.importing
                              : fmt(dict.settings.importConfirmSelectedBtn, {
                                  count: selectedImportIndices.size,
                                })}
                          </button>
                        </div>
                      </div>
                    )}
                  </div>
                )}

                {/* Export Flow (2-Step: Configure Options -> Verify Identity) */}
                {ioMode === 'export' && exportStep === 'config' && (
                  <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3.5">
                    <label className="flex flex-col gap-1">
                      <span className="text-xs font-medium text-[var(--text-secondary)]">
                        {dict.settings.exportFormatLabel}
                      </span>
                      <select
                        value={exportFormat}
                        onChange={(e) => {
                          setExportFormat(e.target.value as ExtendedExportFormat);
                          setExportError(null);
                        }}
                        className="ks-select w-full"
                      >
                        <option value="keysmith">{dict.settings.keysmithVaultFormat}</option>
                        <option value="kdbx">KeePass (.kdbx)</option>
                        <option value="keysmith_encrypted_json">{dict.settings.encryptedJson}</option>
                        <option value="bitwarden_json">{dict.settings.bwJson}</option>
                        <option value="csv">{dict.settings.csvPlain}</option>
                      </select>
                    </label>

                    <div className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] flex flex-col gap-2 text-xs">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-medium text-[var(--text-secondary)]">
                            {dict.settings.exportVaultsLabel}
                          </span>
                          <span className="px-1.5 py-0.2 rounded bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[10.5px] font-mono-tabular">
                            {fmt(dict.settings.exportVaultsSelectedBadge, {
                              selected: selectedExportVaultIds.size,
                              total: vaults.length,
                            })}
                          </span>
                        </div>
                        <div className="flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => {
                              setExportVaultSelectionTouched(true);
                              setSelectedExportVaultIds(new Set(vaults.map((v) => v.id)));
                              setExportError(null);
                            }}
                            disabled={
                              vaults.length === 0 || selectedExportVaultIds.size === vaults.length
                            }
                            className="px-2 py-0.5 rounded bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] disabled:opacity-45 border border-[var(--border-subtle)] text-[11px] font-medium text-[var(--text-primary)] cursor-pointer"
                          >
                            {dict.settings.importSelectAllBtn}
                          </button>
                          <button
                            type="button"
                            onClick={() => {
                              setExportVaultSelectionTouched(true);
                              setSelectedExportVaultIds(new Set());
                            }}
                            disabled={selectedExportVaultIds.size === 0}
                            className="px-2 py-0.5 rounded bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] disabled:opacity-45 border border-[var(--border-subtle)] text-[11px] font-medium text-[var(--text-secondary)] cursor-pointer"
                          >
                            {dict.settings.importSelectNoneBtn}
                          </button>
                        </div>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 max-h-[160px] overflow-y-auto ks-scroll">
                        {vaults.map((v) => {
                          const checked = selectedExportVaultIds.has(v.id);
                          return (
                            <label
                              key={v.id}
                              className="px-2.5 py-1.5 rounded-md bg-[var(--bg-card)] border border-[var(--border-subtle)] flex items-center justify-between gap-2 cursor-pointer"
                            >
                              <span className="inline-flex items-center gap-1.5 min-w-0 text-[var(--text-primary)]">
                                <input
                                  type="checkbox"
                                  checked={checked}
                                  onChange={(e) => {
                                    setExportVaultSelectionTouched(true);
                                    setExportError(null);
                                    setSelectedExportVaultIds((prev) => {
                                      const next = new Set(prev);
                                      if (e.target.checked) {
                                        next.add(v.id);
                                      } else {
                                        next.delete(v.id);
                                      }
                                      return next;
                                    });
                                  }}
                                  className="ks-checkbox shrink-0"
                                />
                                <span
                                  className="w-2 h-2 rounded-full shrink-0"
                                  style={{ backgroundColor: v.color }}
                                />
                                <span className="truncate font-medium">{v.name}</span>
                              </span>
                              <span className="text-[11px] font-mono-tabular text-[var(--text-muted)] shrink-0">
                                {v.itemCount}
                              </span>
                            </label>
                          );
                        })}
                      </div>
                    </div>

                    {exportFormat === 'keysmith' ||
                    exportFormat === 'keysmith_encrypted_json' ||
                    exportFormat === 'kdbx' ? (
                      <div className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] flex flex-col gap-2.5 text-xs">
                        <div className="flex flex-col gap-1">
                          <label
                            htmlFor="settings-export-passphrase"
                            className="font-medium text-[var(--text-secondary)]"
                          >
                            {exportFormat === 'keysmith'
                              ? dict.settings.exportKeysmithPwLabel
                              : exportFormat === 'kdbx'
                                ? dict.settings.exportKdbxPwLabel
                                : dict.settings.optionalPassphrase}
                          </label>
                          <div className="relative flex items-center">
                            <input
                              id="settings-export-passphrase"
                              type={exportPassphraseShow ? 'text' : 'password'}
                              value={exportPassphrase}
                              onChange={(e) => {
                                setExportPassphrase(e.target.value);
                                setExportError(null);
                              }}
                              autoComplete="off"
                              autoCorrect="off"
                              autoCapitalize="off"
                              spellCheck={false}
                              placeholder={
                                exportFormat === 'keysmith'
                                  ? dict.settings.exportKeysmithPwPlaceholder
                                  : exportFormat === 'kdbx'
                                    ? dict.settings.exportKdbxPwPlaceholder
                                    : dict.settings.optionalPassphrase
                              }
                              className="ks-input w-full !pr-9 border-[var(--border-strong)] font-mono-tabular"
                            />
                            <button
                              type="button"
                              onClick={() => setExportPassphraseShow((v) => !v)}
                              aria-label={exportPassphraseShow ? dict.common.hide : dict.common.show}
                              className="absolute right-2 p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                            >
                              {exportPassphraseShow ? <EyeOff size={14} /> : <Eye size={14} />}
                            </button>
                          </div>
                        </div>

                        {(exportFormat === 'keysmith' || exportFormat === 'kdbx') && (
                          <KeyFileInput
                            compact
                            label={
                              exportFormat === 'keysmith'
                                ? dict.settings.exportKeysmithKeyFileLabel
                                : dict.settings.exportKdbxKeyFileLabel
                            }
                            value={exportKdbxKeyFile}
                            onChange={(next) => {
                              setExportKdbxKeyFile(next);
                              setExportError(null);
                            }}
                            onHint={(msg) => {
                              setExportError(msg);
                              showToast({
                                label: dict.settings.tabs.import_export,
                                text: msg,
                                kind: 'warning',
                              });
                            }}
                          />
                        )}
                      </div>
                    ) : (
                      <div className="px-3 py-2.5 rounded-lg bg-amber-500/10 border border-amber-500/35 text-xs text-amber-800 dark:text-amber-300 flex items-start gap-2">
                        <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                        <span className="leading-relaxed">{dict.settings.exportPlaintextWarn}</span>
                      </div>
                    )}

                    {exportError && (
                      <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/30 text-xs text-[var(--status-danger)] flex items-start gap-2">
                        <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                        <span className="break-words">{exportError}</span>
                      </div>
                    )}

                    <div className="flex justify-end">
                      <button
                        type="button"
                        disabled={selectedExportVaultIds.size === 0}
                        onClick={() => {
                          setExportError(null);
                          setExportStep('verify');
                        }}
                        className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-45 text-white text-[13px] font-medium cursor-pointer shrink-0"
                      >
                        <span>{dict.settings.exportNextVerifyBtn}</span>
                      </button>
                    </div>
                  </div>
                )}

                {ioMode === 'export' && exportStep === 'verify' && (
                  <form
                    onSubmit={(e) => void handleExportSubmit(e)}
                    className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3.5"
                  >
                    <div className="flex items-center justify-between gap-2 pb-2 border-b border-[var(--border-subtle)]">
                      <button
                        type="button"
                        disabled={exporting}
                        onClick={() => {
                          setExportStep('config');
                          setExportError(null);
                        }}
                        className="inline-flex items-center gap-1 text-xs font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
                      >
                        <ArrowLeft size={13} />
                        <span>{dict.settings.exportBackToConfigBtn}</span>
                      </button>
                      <span className="text-xs font-semibold text-[var(--text-primary)] truncate">
                        {dict.settings.exportStepVerifyTitle}
                      </span>
                    </div>

                    <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-xs">
                      <span className="font-medium text-[var(--text-primary)] truncate">
                        {formatLabel(exportFormat)}
                      </span>
                      <span className="px-1.5 py-0.2 rounded bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[10.5px] font-mono-tabular shrink-0">
                        {fmt(dict.settings.exportVaultsSelectedBadge, {
                          selected: selectedExportVaultIds.size,
                          total: vaults.length,
                        })}
                      </span>
                    </div>

                    <div className="flex flex-col gap-2.5">
                      <div className="flex flex-col gap-1">
                        <label
                          htmlFor="settings-export-master-pw"
                          className="text-xs font-medium text-[var(--text-secondary)]"
                        >
                          {dict.settings.exportCurrentPwLabel}
                        </label>
                        <div className="relative flex items-center">
                          <input
                            ref={exportMasterPwRef}
                            id="settings-export-master-pw"
                            type={exportMasterPwShow ? 'text' : 'password'}
                            required
                            value={exportMasterPw}
                            onChange={(e) => {
                              setExportMasterPw(e.target.value);
                              setExportError(null);
                            }}
                            autoComplete="off"
                            autoCorrect="off"
                            autoCapitalize="off"
                            spellCheck={false}
                            placeholder={dict.settings.exportCurrentPwPlaceholder}
                            className="ks-input w-full !pr-9 border-[var(--border-strong)] font-mono-tabular"
                          />
                          <button
                            type="button"
                            onClick={() => setExportMasterPwShow((v) => !v)}
                            aria-label={exportMasterPwShow ? dict.common.hide : dict.common.show}
                            className="absolute right-2 p-1 text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                          >
                            {exportMasterPwShow ? <EyeOff size={14} /> : <Eye size={14} />}
                          </button>
                        </div>
                      </div>

                      {localMode && local?.requiresKeyFile && (
                        <KeyFileInput
                          compact
                          label={dict.localVault.keyFileSectionLabel}
                          value={verifyKeyFile}
                          onChange={(next) => {
                            setVerifyKeyFile(next);
                            setExportError(null);
                          }}
                          onHint={(msg) => {
                            setExportError(msg);
                            showToast({
                              label: dict.settings.tabs.import_export,
                              text: msg,
                              kind: 'warning',
                            });
                          }}
                        />
                      )}
                    </div>

                    {exportError && (
                      <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/30 text-xs text-[var(--status-danger)] flex items-start gap-2">
                        <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                        <span className="break-words">{exportError}</span>
                      </div>
                    )}

                    <div className="flex justify-end">
                      <button
                        type="submit"
                        disabled={exporting || !exportMasterPw || selectedExportVaultIds.size === 0}
                        className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-45 text-white text-[13px] font-medium cursor-pointer shrink-0"
                      >
                        {exporting ? (
                          <Loader2 size={14} className="animate-spin" />
                        ) : (
                          <ArrowUpFromLine size={14} />
                        )}
                        {exporting ? dict.settings.exporting : dict.settings.exportConfirmBtn}
                      </button>
                    </div>
                  </form>
                )}

                {/* Local Encrypted Snapshots */}
                <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3">
                  <div className="flex flex-wrap items-start justify-between gap-2">
                    <div className="flex items-start gap-2">
                      <History size={15} className="text-[var(--accent-primary)] shrink-0 mt-0.5" />
                      <div>
                        <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                          {dict.settings.snapshotsTitle}
                        </h2>
                        <p className="text-xs text-[var(--text-secondary)] mt-0.5">
                          {dict.settings.snapshotsDesc}
                        </p>
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={snapshotBusy}
                      onClick={async () => {
                        setSnapshotBusy(true);
                        try {
                          await tauriClient.snapshotCreate();
                          const list = await tauriClient.snapshotList();
                          setSnapshots(list);
                          showToast({
                            label: dict.settings.snapshotsTitle,
                            text: dict.settings.snapshotCreateBtn,
                            kind: 'info',
                          });
                        } catch (err) {
                          showToast({
                            label: dict.settings.snapshotsTitle,
                            text: err instanceof Error ? err.message : String(err),
                            kind: 'warning',
                          });
                        } finally {
                          setSnapshotBusy(false);
                        }
                      }}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-50 text-white text-xs font-medium cursor-pointer shrink-0"
                    >
                      <Plus size={13} />
                      {dict.settings.snapshotCreateBtn}
                    </button>
                  </div>

                  <div className="flex items-center justify-between gap-3 pt-1">
                    <span className="text-xs text-[var(--text-secondary)]">
                      {dict.settings.snapshotIntervalLabel}
                    </span>
                    <select
                      value={appSettings.snapshotIntervalDays ?? 1}
                      onChange={(e) =>
                        void updateAppSettings({ snapshotIntervalDays: Number(e.target.value) })
                      }
                      className="ks-select min-w-[140px]"
                    >
                      <option value={0}>{dict.settings.never}</option>
                      <option value={1}>{dict.settings.days1}</option>
                      <option value={7}>{dict.settings.days7}</option>
                    </select>
                  </div>

                  {snapshots.length === 0 ? (
                    <div className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-xs text-center text-[var(--text-muted)]">
                      {dict.settings.snapshotEmpty}
                    </div>
                  ) : (
                    <div className="divide-y divide-[var(--border-subtle)] rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)]">
                      {snapshots.map((snap) => (
                        <div
                          key={snap.id}
                          className="px-3 py-2 flex flex-col gap-2 text-xs"
                        >
                          <div className="flex items-center justify-between gap-2">
                            <div className="min-w-0">
                              <div className="font-medium text-[var(--text-primary)] truncate">
                                {formatDateTime(snap.createdAt)}
                              </div>
                              <div className="text-[11px] text-[var(--text-muted)] font-mono-tabular">
                                {snap.vaultCount} vaults · {snap.itemCount} items ·{' '}
                                {Math.max(1, Math.round(snap.sizeBytes / 1024))} KB
                              </div>
                            </div>
                            {confirmRestoreSnapId !== snap.id && (
                              <div className="flex items-center gap-1.5 shrink-0">
                                <button
                                  type="button"
                                  disabled={snapshotBusy}
                                  onClick={() => setConfirmRestoreSnapId(snap.id)}
                                  className="px-2.5 py-1 rounded-md bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[11px] font-medium text-[var(--text-primary)] cursor-pointer shrink-0 whitespace-nowrap"
                                >
                                  {dict.settings.snapshotRestoreBtn}
                                </button>
                                <button
                                  type="button"
                                  disabled={snapshotBusy}
                                  onClick={async () => {
                                    await tauriClient.snapshotDelete(snap.id);
                                    setSnapshots((prev) => prev.filter((x) => x.id !== snap.id));
                                  }}
                                  aria-label={dict.common.delete}
                                  className="p-1.5 rounded-md hover:bg-[var(--status-danger)]/10 text-[var(--text-muted)] hover:text-[var(--status-danger)] cursor-pointer shrink-0"
                                >
                                  <Trash2 size={12} />
                                </button>
                              </div>
                            )}
                          </div>
                          {confirmRestoreSnapId === snap.id && (
                            <div className="p-2 rounded-md bg-[var(--status-warning)]/10 border border-[var(--status-warning)]/30 flex flex-wrap items-center justify-between gap-2">
                              <span className="text-[11px] text-[var(--status-warning)] flex-1 min-w-[180px] leading-snug">
                                {dict.settings.confirmRestoreText}
                              </span>
                              <div className="flex items-center gap-1.5 shrink-0">
                                <button
                                  type="button"
                                  disabled={snapshotBusy}
                                  onClick={() => setConfirmRestoreSnapId(null)}
                                  className="px-2.5 py-1 rounded-md bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[11px] text-[var(--text-secondary)] cursor-pointer shrink-0 whitespace-nowrap"
                                >
                                  {dict.common.cancel}
                                </button>
                                <button
                                  type="button"
                                  disabled={snapshotBusy}
                                  onClick={async () => {
                                    setSnapshotBusy(true);
                                    setConfirmRestoreSnapId(null);
                                    try {
                                      const res = await tauriClient.snapshotRestore(snap.id);
                                      await refreshAll(getFilter());
                                      showToast({
                                        label: dict.settings.snapshotsTitle,
                                        text: fmt(dict.settings.importSummary, {
                                          vaults: res.importedVaults,
                                          items: res.importedItems,
                                          skipped: res.skippedItems,
                                        }),
                                        kind: 'info',
                                      });
                                    } catch (err) {
                                      showToast({
                                        label: dict.settings.snapshotsTitle,
                                        text: err instanceof Error ? err.message : String(err),
                                        kind: 'warning',
                                      });
                                    } finally {
                                      setSnapshotBusy(false);
                                    }
                                  }}
                                  className="px-2.5 py-1 rounded-md bg-[var(--status-warning)] hover:opacity-90 text-[11px] font-medium text-white cursor-pointer shrink-0 whitespace-nowrap"
                                >
                                  {dict.common.confirm}
                                </button>
                              </div>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
  );
}
