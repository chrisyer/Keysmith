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

  it('supports import preview selection and folder-filtered vault export', async () => {
    await useSessionStore.getState().createLocalVault({
      targetPath: '/tmp/import-export-test.keysmith',
      name: 'Import Export Test',
      masterPassword: 'keysmith',
      kdfIterations: 4,
      kdfMemoryMib: 64,
      kdfParallelism: 4,
    });
    const localId = useSessionStore.getState().local!.vaultId;

    const payload = JSON.stringify({
      folders: [
        { id: 'f-work', name: 'WorkFolder' },
        { id: 'f-fin', name: 'FinanceFolder' },
      ],
      items: [
        {
          name: 'Work Git',
          folderId: 'f-work',
          login: {
            username: 'dev@work.io',
            password: 'pw1',
            uris: [{ uri: 'https://git.work.io' }],
          },
        },
        {
          name: 'Bank Login',
          folderId: 'f-fin',
          login: {
            username: 'alice@bank.com',
            password: 'pw2',
            totp: 'JBSWY3DPEHPK3PXP',
          },
        },
      ],
    });

    const preview = await tauriClient.vaultImportPreview('bitwarden_json', payload, false);
    expect(preview.items).toHaveLength(2);
    expect(preview.vaults).toEqual(['WorkFolder', 'FinanceFolder']);
    expect(preview.items[1]?.hasTotp).toBe(true);

    const workIndex = preview.items.find((i) => i.title === 'Work Git')!.index;
    await expect(
      tauriClient.vaultImport('bitwarden_json', payload, false, null, undefined, {
        selectedIndices: [],
      }),
    ).rejects.toThrow();

    const imported = await tauriClient.vaultImport('bitwarden_json', payload, false, null, undefined, {
      selectedIndices: [workIndex],
    });
    expect(imported.importedItems).toBe(1);
    expect(imported.importedVaults).toBe(1);

    const vaults = await tauriClient.vaultList();
    const workVault = vaults.find((v) => v.name === 'WorkFolder');
    expect(workVault).toBeDefined();
    expect(vaults.some((v) => v.name === 'FinanceFolder')).toBe(false);

    const exported = await tauriClient.vaultExport('bitwarden_json', 'keysmith', undefined, {
      vaultIds: [workVault!.id],
    });
    const parsedExport = JSON.parse(exported.content) as {
      vaults: Array<{ id: string }>;
      items: Array<{ title: string; vaultId: string }>;
    };
    expect(parsedExport.vaults.map((v) => v.id)).toEqual([workVault!.id]);
    expect(parsedExport.items.map((i) => i.title)).toEqual(['Work Git']);

    await expect(
      tauriClient.vaultExport('bitwarden_json', 'keysmith', undefined, { vaultIds: [] }),
    ).rejects.toThrow();

    await useSessionStore.getState().removeLocalProfile(localId);
  });

  it('removes cloud accounts safely in both local mode and active cloud mode', async () => {
    const created = await useSessionStore.getState().createLocalVault({
      targetPath: '/tmp/remove-cloud-test.keysmith',
      name: 'Remove Cloud Test Vault',
      masterPassword: 'CorrectHorseBatteryStaple!',
      kdfIterations: 4,
      kdfMemoryMib: 64,
      kdfParallelism: 4,
    });
    const localId = created.local!.vaultId;
    const beforeAccounts = await tauriClient.accountList();
    expect(beforeAccounts.length).toBeGreaterThan(0);
    const cloudId = beforeAccounts[0]!.id;

    // Removing a saved cloud account while in Local Vault mode preserves the active local session
    await useSessionStore.getState().removeAccount(cloudId, true);
    expect(useSessionStore.getState().mode).toBe('local');
    expect(useSessionStore.getState().status).toBe('Unlocked');
    expect(useSessionStore.getState().local?.vaultId).toBe(localId);
    expect(useSessionStore.getState().savedAccounts.some((a) => a.id === cloudId)).toBe(false);

    // Switch back to the cloud account and unlock, then remove the active cloud account -> Unauthenticated
    await useSessionStore.getState().switchAccount(cloudId);
    await useSessionStore.getState().unlockWithPassword('CorrectHorseBatteryStaple!');
    expect(useSessionStore.getState().mode).toBe('cloud');
    expect(useSessionStore.getState().status).toBe('Unlocked');

    await useSessionStore.getState().removeAccount(cloudId, true);
    expect(useSessionStore.getState().status).toBe('Unauthenticated');
    expect(useSessionStore.getState().savedAccounts).toEqual([]);

    await useSessionStore.getState().removeLocalProfile(localId);
  });

  it('supports Boolean and Linked custom field types, synced domain settings, and updater progress events', async () => {
    const created = await useSessionStore.getState().createLocalVault({
      targetPath: '/tmp/custom-fields-updater-test.keysmith',
      name: 'Custom Fields & Updater Vault',
      masterPassword: 'CorrectHorseBatteryStaple!',
      kdfIterations: 4,
      kdfMemoryMib: 64,
      kdfParallelism: 4,
    });
    const localId = created.local!.vaultId;
    const vaults = await tauriClient.vaultList();
    const targetVaultId = vaults[0]!.id;

    const saved = await tauriClient.itemCreate({
      vaultId: targetVaultId,
      category: 'login',
      title: 'Linked Custom Field Entry',
      favorite: false,
      tags: [],
      archived: false,
      urls: [],
      sections: [
        {
          id: 'sec-1',
          title: 'Credentials',
          fields: [
            {
              id: 'f-user',
              label: 'Username',
              value: 'alice@example.com',
              fieldType: 'text',
              purpose: 'username',
              sensitive: false,
              copyable: true,
            },
            {
              id: 'f-bool',
              label: 'MFA Enabled',
              value: 'true',
              fieldType: 'boolean',
              sensitive: false,
              copyable: false,
            },
            {
              id: 'f-linked',
              label: 'user_field_alias',
              value: '',
              fieldType: 'linked',
              sensitive: false,
              copyable: true,
              linkedId: 100,
            },
          ],
        },
      ],
      passkeys: [],
      notes: '',
      passwordHistory: [],
      reprompt: false,
      watchtower: {
        ignoreWeak: false,
        ignoreReused: false,
        ignoreMissing2fa: false,
        ignoreUnsecuredUrl: false,
      },
    });

    const fields = saved.sections[0]!.fields;
    expect(fields.find((f) => f.label === 'MFA Enabled')?.fieldType).toBe('boolean');
    const linked = fields.find((f) => f.label === 'user_field_alias');
    expect(linked?.fieldType).toBe('linked');
    expect(linked?.linkedId).toBe(100);

    const settings = await tauriClient.appSettingsGet();
    expect(Array.isArray(settings.syncedGlobalEquivalentDomains ?? [])).toBe(true);

    const updateInfo = await tauriClient.appCheckUpdateInfo();
    expect(typeof updateInfo.currentVersion).toBe('string');

    const stages: string[] = [];
    const unlisten = tauriClient.onEvent('updater:progress', (evt) => {
      stages.push(evt.stage);
    });
    try {
      await tauriClient.appInstallUpdate();
      expect(stages).toEqual(['downloading', 'installing', 'relaunching']);
    } finally {
      unlisten();
    }

    await useSessionStore.getState().removeLocalProfile(localId);
  });
});
