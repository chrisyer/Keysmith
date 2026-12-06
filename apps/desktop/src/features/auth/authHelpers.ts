import type { ExtendedImportFormat } from '../../services/tauriClient';

export type TopAuthMode = 'local' | 'cloud';
export type LocalAuthTab = 'open' | 'create';
export type KeyFileCreateMode = 'none' | 'existing' | 'generate';
export type ServerRegionPreset = 'us' | 'eu' | 'self_hosted';

export const BITWARDEN_US_URL = 'https://vault.bitwarden.com';
export const BITWARDEN_EU_URL = 'https://vault.bitwarden.eu';

export function detectServerPreset(rawUrl: string): ServerRegionPreset {
  const trimmed = rawUrl.trim();
  if (!trimmed) return 'self_hosted';
  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();
    if (
      host === 'bitwarden.com' ||
      host === 'vault.bitwarden.com' ||
      host === 'api.bitwarden.com' ||
      host === 'identity.bitwarden.com'
    ) {
      return 'us';
    }
    if (
      host === 'bitwarden.eu' ||
      host === 'vault.bitwarden.eu' ||
      host === 'api.bitwarden.eu' ||
      host === 'identity.bitwarden.eu'
    ) {
      return 'eu';
    }
  } catch {
    // ignore partial URLs while typing
  }
  return 'self_hosted';
}

export function inferImportFormatFromName(fileName: string): ExtendedImportFormat | null {
  const lower = fileName.trim().toLowerCase();
  if (lower.endsWith('.kdbx')) return 'kdbx';
  if (lower.endsWith('.1pux')) return '1pux';
  if (lower.endsWith('.csv')) return 'bitwarden_csv';
  if (lower.endsWith('.json')) return 'bitwarden_json';
  return null;
}

export function vaultNameFromPathOrFile(rawPathOrName: string): string {
  const base = rawPathOrName.split(/[/\\]/).pop() ?? '';
  return base.replace(/\.kdbx$/i, '').replace(/\.keysmith$/i, '').trim();
}

export function parseWebauthnManualResponse(raw: string): { token?: string; error?: string } {
  const trimmed = raw.trim();
  if (!trimmed) return {};
  if (/^(keysmith|bitwarden|https?):\/\//i.test(trimmed)) {
    try {
      const normalized = trimmed.replace(/^(keysmith|bitwarden):\/\//i, 'https://');
      const u = new URL(normalized);
      const errParam = u.searchParams.get('error')?.trim();
      if (errParam) return { error: errParam };
      const dataParam = u.searchParams.get('data')?.trim();
      if (dataParam) return { token: dataParam };
    } catch {
      // Fall through to raw query match
    }
  }
  const qMatch = /[?&]data=([^&#]+)/i.exec(trimmed);
  if (qMatch?.[1]) {
    try {
      return { token: decodeURIComponent(qMatch[1].replace(/\+/g, ' ')).trim() };
    } catch {
      return { token: qMatch[1].trim() };
    }
  }
  return { token: trimmed };
}

export function isNonLoopbackHttpUrl(raw: string): boolean {
  const trimmed = raw.trim();
  if (!/^http:\/\//i.test(trimmed)) return false;
  try {
    const u = new URL(trimmed);
    const host = u.hostname.toLowerCase();
    return host !== 'localhost' && host !== '127.0.0.1' && host !== '::1' && host !== '[::1]';
  } catch {
    return true;
  }
}

export function meetsRegistrationPasswordFloor(pw: string): boolean {
  if (pw.length < 12) return false;
  let classes = 0;
  if (/[a-z]/.test(pw)) classes += 1;
  if (/[A-Z]/.test(pw)) classes += 1;
  if (/\d/.test(pw)) classes += 1;
  if (/[^A-Za-z0-9]/.test(pw)) classes += 1;
  return classes >= 2;
}

export function defaultXmlKeyPath(vaultPath: string): string {
  const clean = vaultPath.trim();
  if (!clean) return '';
  if (clean.toLowerCase().endsWith('.keysmith')) {
    return `${clean.slice(0, -'.keysmith'.length)}.key.xml`;
  }
  return `${clean}.key.xml`;
}

export function formatServerHost(rawUrl: string): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) return '';
  try {
    return new URL(trimmed).host || trimmed;
  } catch {
    return trimmed;
  }
}
