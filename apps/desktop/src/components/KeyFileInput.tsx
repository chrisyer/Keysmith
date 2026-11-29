import { FileKey2, FolderOpen, X } from 'lucide-react';
import { useRef } from 'react';
import { useI18n } from '../i18n';
import { readFileAsBase64, tryNativePickFilePath } from '../utils/files';

export interface KeyFileSelection {
  path: string;
  bytesBase64?: string;
  loadedFileName?: string;
}

interface KeyFileInputProps {
  value: KeyFileSelection;
  onChange: (next: KeyFileSelection) => void;
  allowBytesFallback?: boolean;
  label?: string;
  placeholder?: string;
  compact?: boolean;
  onHint?: (msg: string) => void;
}

export function KeyFileInput({
  value,
  onChange,
  allowBytesFallback = true,
  label,
  placeholder,
  compact = false,
  onHint,
}: KeyFileInputProps) {
  const { dict } = useI18n();
  const fileInputRef = useRef<HTMLInputElement>(null);

  const handleNativePick = async () => {
    try {
      const picked = await tryNativePickFilePath({
        mode: 'open',
        title: dict.localVault.chooseKeyFile,
        extensions: ['xml', 'key', 'keyx', '*'],
      });
      if (picked) {
        onChange({ path: picked, bytesBase64: undefined, loadedFileName: undefined });
        return;
      }
      if (allowBytesFallback) {
        fileInputRef.current?.click();
      } else {
        onHint?.(dict.localVault.errLocalFileDialogHint);
      }
    } catch (err) {
      onHint?.(err instanceof Error ? err.message : String(err));
    }
  };

  const handleFileChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    try {
      const bytesBase64 = await readFileAsBase64(file);
      onChange({
        path: value.path,
        bytesBase64,
        loadedFileName: file.name,
      });
    } catch (err) {
      onHint?.(err instanceof Error ? err.message : dict.detail.fileReadFailed);
    }
  };

  const hasSelection = Boolean(value.path.trim() || value.bytesBase64);

  return (
    <div className="flex flex-col gap-1.5 w-full text-left">
      {label && (
        <span className="text-[12.5px] font-medium text-[var(--text-secondary)]">{label}</span>
      )}
      <div className="flex items-center gap-1.5">
        <div className="relative flex-1 flex items-center min-w-0">
          <FileKey2 size={14} className="absolute left-2.5 text-[var(--text-muted)] pointer-events-none" />
          <input
            type="text"
            value={value.path}
            onChange={(e) =>
              onChange({
                path: e.target.value,
                bytesBase64: e.target.value.trim() ? undefined : value.bytesBase64,
                loadedFileName: e.target.value.trim() ? undefined : value.loadedFileName,
              })
            }
            placeholder={placeholder ?? dict.localVault.keyFilePathPlaceholder}
            className={`w-full pl-8 pr-3 ${
              compact ? 'py-1.5 text-xs' : 'py-2 text-[13px]'
            } rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none`}
          />
        </div>
        <button
          type="button"
          onClick={() => void handleNativePick()}
          className={`inline-flex items-center gap-1 ${
            compact ? 'px-2.5 py-1.5 text-xs' : 'px-3 py-2 text-xs'
          } rounded-lg bg-[var(--bg-card)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] font-medium text-[var(--text-primary)] cursor-pointer shrink-0`}
        >
          <FolderOpen size={13} />
          {allowBytesFallback ? dict.localVault.keyFilePickFileBtn : dict.localVault.browseBtn}
        </button>
        {hasSelection && (
          <button
            type="button"
            onClick={() => onChange({ path: '', bytesBase64: undefined, loadedFileName: undefined })}
            aria-label={dict.localVault.keyFileClearBtn}
            title={dict.localVault.keyFileClearBtn}
            className="p-2 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
          >
            <X size={13} />
          </button>
        )}
      </div>

      {allowBytesFallback && (
        <input
          ref={fileInputRef}
          type="file"
          className="hidden"
          onChange={(e) => void handleFileChange(e)}
        />
      )}

      {value.loadedFileName && value.bytesBase64 && !value.path.trim() && (
        <div className="text-[11px] text-[var(--status-success)] font-medium">
          {dict.localVault.keyFileLoadedBadge.replace('{name}', value.loadedFileName)}
        </div>
      )}
    </div>
  );
}
