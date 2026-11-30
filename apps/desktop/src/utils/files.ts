import { invokeCore, isCommandMissingError, isTauriRuntime } from '../services/tauriClient';
import type { ExportResult } from '../types/domain';

const KDBX_MAGIC_PREFIX = [0x03, 0xd9, 0xa2, 0x9a];

export async function readFileAsBase64(file: File): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const raw = String(reader.result ?? '');
      const commaIdx = raw.indexOf(',');
      resolve(commaIdx >= 0 ? raw.slice(commaIdx + 1) : raw);
    };
    reader.onerror = () => reject(new Error('Failed to read file'));
    reader.readAsDataURL(file);
  });
}

export async function readFileAsText(file: File): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result ?? ''));
    reader.onerror = () => reject(new Error('Failed to read file'));
    reader.readAsText(file);
  });
}

export async function detectKdbxFileHeader(file: File): Promise<boolean> {
  if (file.name.toLowerCase().endsWith('.kdbx')) {
    return true;
  }
  try {
    const slice = await file.slice(0, 8).arrayBuffer();
    const bytes = new Uint8Array(slice);
    if (bytes.length < 4) return false;
    return KDBX_MAGIC_PREFIX.every((b, idx) => bytes[idx] === b);
  } catch {
    return false;
  }
}

export function downloadExportResult(
  res: ExportResult,
  mimeType = 'application/octet-stream',
  isBase64 = false,
): void {
  let blob: Blob;
  if (isBase64) {
    const clean = res.content.replace(/\s+/g, '');
    const binary = atob(clean);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    blob = new Blob([bytes], { type: mimeType });
  } else {
    blob = new Blob([res.content], { type: mimeType });
  }
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = res.fileName;
  a.click();
  URL.revokeObjectURL(url);
}

export async function saveExportResult(
  res: ExportResult,
  options?: {
    mimeType?: string;
    isBase64?: boolean;
    title?: string;
    extensions?: string[];
  },
): Promise<{ saved: boolean; path?: string }> {
  const mimeType = options?.mimeType ?? 'application/octet-stream';
  const isBase64 = Boolean(options?.isBase64);
  const inferredExt = res.fileName.includes('.')
    ? [res.fileName.split('.').pop()!.toLowerCase()]
    : undefined;
  const extensions = options?.extensions ?? inferredExt;

  if (isTauriRuntime()) {
    try {
      let picked: string | null = null;
      let missingNativeDialog = false;
      try {
        picked = await tryNativePickFilePath({
          mode: 'save',
          title: options?.title,
          defaultName: res.fileName,
          extensions,
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        if (msg.includes('NO_NATIVE_FILE_DIALOG')) {
          missingNativeDialog = true;
        } else {
          throw err;
        }
      }

      if (missingNativeDialog) {
        const writtenPath = await invokeCore<string>('save_export_file_to_downloads', {
          fileName: res.fileName,
          content: res.content,
          isBase64,
        });
        return { saved: true, path: writtenPath };
      }

      if (!picked) {
        return { saved: false };
      }
      const writtenPath = await invokeCore<string>('save_export_file', {
        path: picked,
        content: res.content,
        isBase64,
      });
      return { saved: true, path: writtenPath || picked };
    } catch (err) {
      if (!isCommandMissingError(err)) {
        throw err;
      }
    }
  }

  downloadExportResult(res, mimeType, isBase64);
  return { saved: true, path: res.fileName };
}

/**
 * Attempts a native Tauri file dialog command if registered by the backend;
 * returns null if unavailable so the UI cleanly falls back to path input or browser file input.
 */
export async function tryNativePickFilePath(options: {
  mode: 'open' | 'save';
  title?: string;
  extensions?: string[];
  defaultName?: string;
}): Promise<string | null> {
  if (!isTauriRuntime()) return null;
  const cmd = options.mode === 'save' ? 'local_vault_save_file' : 'local_vault_pick_file';
  try {
    const args =
      options.mode === 'save'
        ? {
            title: options.title ?? null,
            defaultName: options.defaultName ?? null,
            extensions: options.extensions ?? null,
          }
        : {
            title: options.title ?? null,
            extensions: options.extensions ?? null,
          };
    const res = await invokeCore<string | null>(cmd, args);
    return res?.trim() || null;
  } catch (err) {
    if (isCommandMissingError(err)) {
      return null;
    }
    throw err;
  }
}
