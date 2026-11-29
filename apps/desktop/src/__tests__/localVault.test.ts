import { describe, expect, it } from 'vitest';
import { getDictionary } from '../i18n';
import {
  extractLocalVaultErrorCode,
  isCommandMissingError,
  isLocalMode,
  KeysmithIpcError,
  tauriClient,
} from '../services/tauriClient';
import { useSessionStore } from '../stores/sessionStore';
import { useUiStore } from '../stores/uiStore';
import { useVaultStore } from '../stores/vaultStore';
import { formatLocalVaultError } from '../utils/localErrors';

describe('Local Vault client, error codes, and store mode isolation', () => {
  it('branches strictly on mode === "local" and never infers from empty email/serverUrl', () => {
    expect(isLocalMode({ mode: 'local' })).toBe(true);
    expect(isLocalMode({ mode: 'cloud' })).toBe(false);
    expect(isLocalMode(undefined)).toBe(false);
    expect(isLocalMode(null)).toBe(false);
    expect(isLocalMode('local')).toBe(true);
    expect(isLocalMode('cloud')).toBe(false);

    // Empty email / serverUrl without mode === 'local' must NOT be treated as local mode
    const ambiguous = { email: '', serverUrl: '', mode: 'cloud' as const };
    expect(isLocalMode(ambiguous)).toBe(false);
    const missingMode: { mode?: 'cloud' | 'local'; email: string; serverUrl: string } = {
      email: '',
      serverUrl: '',
    };
    expect(isLocalMode(missingMode)).toBe(false);
  });

  it('extracts and localizes all LocalVaultErrorCode variants', () => {
    const dict = getDictionary('en');
    const codes = [
      'KdbxDetected',
      'UnsupportedMajorVersion',
      'KdfLimitsExceeded',
      'KeyFileRequired',
      'InvalidCredentialsOrCorrupted',
      'VaultIdMismatch',
    ] as const;

    for (const code of codes) {
      const byField = new KeysmithIpcError('error', { code });
      expect(extractLocalVaultErrorCode(byField)).toBe(code);

      const byMessage = new Error(`[${code}] detail`);
      expect(extractLocalVaultErrorCode(byMessage)).toBe(code);
    }

    expect(extractLocalVaultErrorCode(new Error('Random failure'))).toBeNull();
    expect(formatLocalVaultError(new KeysmithIpcError('kdbx', { code: 'KdbxDetected' }), dict)).toBe(
      dict.localVault.kdbxDetectedDesc,
    );
    expect(
      formatLocalVaultError(new KeysmithIpcError('key', { code: 'KeyFileRequired' }), dict),
    ).toBe(dict.localVault.errKeyFileRequired);
  });

  it('detects missing Tauri command errors cleanly', () => {
    expect(isCommandMissingError(new Error('Command local_vault_list_profiles not found'))).toBe(true);
    expect(isCommandMissingError('unknown command foo')).toBe(true);
    expect(isCommandMissingError(new Error('Incorrect password'))).toBe(false);
  });

  it('supports local vault lifecycle, KdbxDetected, key-file check, and Send isolation in stores', async () => {
    // Detecting .kdbx on inspectHeader throws KdbxDetected
    await expect(tauriClient.localVaultInspectHeader('/tmp/import-me.kdbx')).rejects.toSatisfy(
      (err: unknown) => extractLocalVaultErrorCode(err) === 'KdbxDetected',
    );

    // Start in Send view to verify switching to local mode isolates away from Send
    useUiStore.getState().setViewSend();
    expect(useUiStore.getState().activeView).toBe('send');

    const created = await useSessionStore.getState().createLocalVault({
      targetPath: '/tmp/personal.keysmith',
      name: 'My Offline Vault',
      masterPassword: 'CorrectHorseBatteryStaple!',
      keyFilePath: '/tmp/my.key.xml',
      kdfIterations: 4,
      kdfMemoryMib: 64,
      kdfParallelism: 4,
    });

    expect(created.mode).toBe('local');
    expect(created.local?.displayName).toBe('My Offline Vault');
    expect(created.local?.requiresKeyFile).toBe(true);
    expect(created.faviconEnabled).toBe(false);
    expect(useUiStore.getState().activeView).toBe('all');

    const vaultId = created.local!.vaultId;
    expect(useSessionStore.getState().localProfiles.some((p) => p.vaultId === vaultId)).toBe(true);

    // Refresh vault store in local mode skips Send count
    await useVaultStore.getState().refreshAll(useUiStore.getState().getFilter());
    expect(useVaultStore.getState().sendCount).toBe(0);

    // Lock and verify keyFile requirement + wrong password handling
    await useSessionStore.getState().lock('manual');
    expect(useSessionStore.getState().status).toBe('Locked');

    await expect(
      useSessionStore.getState().unlockWithPassword('CorrectHorseBatteryStaple!'),
    ).rejects.toSatisfy((err: unknown) => extractLocalVaultErrorCode(err) === 'KeyFileRequired');

    await expect(
      useSessionStore.getState().unlockWithPassword('wrong-password', {
        keyFileBytesBase64: btoa('keybytes'),
      }),
    ).rejects.toSatisfy(
      (err: unknown) => extractLocalVaultErrorCode(err) === 'InvalidCredentialsOrCorrupted',
    );

    await useSessionStore.getState().unlockWithPassword('CorrectHorseBatteryStaple!', {
      keyFileBytesBase64: btoa('keybytes'),
    });
    expect(useSessionStore.getState().status).toBe('Unlocked');

    // Update target path & sync & export local emergency kit
    const updatedTarget = await useSessionStore.getState().setLocalTarget('/tmp/cloud/personal.keysmith');
    expect(updatedTarget.local?.targetPath).toBe('/tmp/cloud/personal.keysmith');

    const syncRes = await useVaultStore.getState().syncNow(useUiStore.getState().getFilter());
    expect(syncRes?.syncState).toBe('synced');

    const ek = await tauriClient.localVaultExportEmergencyKit();
    expect(ek.fileName).toContain('.pdf');

    // Remove profile from recent list
    await useSessionStore.getState().removeLocalProfile(vaultId);
    expect(useSessionStore.getState().localProfiles.some((p) => p.vaultId === vaultId)).toBe(false);
  });

  it('clears stale local state and UI vault context when switching between local and cloud accounts', async () => {
    const created = await useSessionStore.getState().createLocalVault({
      targetPath: '/tmp/switch-test.keysmith',
      name: 'Switch Test Vault',
      masterPassword: 'CorrectHorseBatteryStaple!',
      kdfIterations: 4,
      kdfMemoryMib: 64,
      kdfParallelism: 4,
    });
    const localVaultId = created.local!.vaultId;

    useUiStore.getState().setActiveVault('some-vault-id');
    useUiStore.getState().setViewWatchtower();
    useUiStore.getState().setWatchtowerIssueFilter('weak');

    const accounts = await tauriClient.accountList();
    const cloudAccountId = accounts[0]?.id ?? 'demo-account';

    await useSessionStore.getState().switchAccount(cloudAccountId);
    expect(useSessionStore.getState().mode).toBe('cloud');
    expect(useSessionStore.getState().local).toBeUndefined();
    expect(useSessionStore.getState().status).toBe('Locked');
    expect(useUiStore.getState().activeVaultId).toBeNull();
    expect(useUiStore.getState().activeView).toBe('all');
    expect(useUiStore.getState().activeWatchtowerFilter).toBeNull();

    await useSessionStore.getState().switchLocalVault(localVaultId);
    expect(useSessionStore.getState().mode).toBe('local');
    expect(useSessionStore.getState().local?.vaultId).toBe(localVaultId);
    expect(useSessionStore.getState().status).toBe('Locked');

    await useSessionStore.getState().removeLocalProfile(localVaultId);
  });

  it('exits watchtower/send/trash on sub-vault change and auto-recovers stale activeVaultId in refreshAll', async () => {
    useUiStore.getState().setViewWatchtower();
    useUiStore.getState().setWatchtowerIssueFilter('weak');
    useUiStore.getState().setActiveVault('personal');
    expect(useUiStore.getState().activeView).toBe('all');
    expect(useUiStore.getState().activeWatchtowerFilter).toBeNull();

    useUiStore.getState().setViewSend();
    useUiStore.getState().setActiveVault('personal');
    expect(useUiStore.getState().activeView).toBe('all');

    useUiStore.getState().setViewTrash();
    useUiStore.getState().setActiveVault(null);
    expect(useUiStore.getState().activeView).toBe('all');

    await useSessionStore.getState().createLocalVault({
      targetPath: '/tmp/recover-test.keysmith',
      name: 'Recover Test Vault',
      masterPassword: 'CorrectHorseBatteryStaple!',
      kdfIterations: 4,
      kdfMemoryMib: 64,
      kdfParallelism: 4,
    });
    const vaultId = useSessionStore.getState().local!.vaultId;

    useUiStore.getState().setActiveVault('nonexistent-vault-id');
    expect(useUiStore.getState().activeVaultId).toBe('nonexistent-vault-id');

    await useVaultStore.getState().refreshAll(useUiStore.getState().getFilter());
    expect(useUiStore.getState().activeVaultId).toBeNull();

    await useSessionStore.getState().removeLocalProfile(vaultId);
  });
});
