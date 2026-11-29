import type { Dictionary } from '../i18n';
import { extractLocalVaultErrorCode } from '../services/tauriClient';

export function formatLocalVaultError(err: unknown, dict: Dictionary): string {
  const code = extractLocalVaultErrorCode(err);
  switch (code) {
    case 'KdbxDetected':
      return dict.localVault.kdbxDetectedDesc;
    case 'UnsupportedMajorVersion':
      return dict.localVault.errUnsupportedMajor;
    case 'KeyFileRequired':
      return dict.localVault.errKeyFileRequired;
    case 'InvalidCredentialsOrCorrupted':
      return dict.localVault.errInvalidCredentials;
    case 'VaultIdMismatch':
      return dict.localVault.errVaultIdMismatch;
    default:
      return err instanceof Error ? err.message : String(err);
  }
}
