import { create } from 'zustand';
import { isLocalMode, tauriClient } from '../services/tauriClient';
import type {
  AccountMode,
  AccountSummary,
  AppSettings,
  AppSettingsPatch,
  AuthStatus,
  LocalVaultChangeCredentialsInput,
  LocalVaultCreateInput,
  LocalVaultOpenInput,
  LocalVaultProfile,
  SessionPreferencesPatch,
  SessionState,
} from '../types/domain';
import { useUiStore } from './uiStore';

interface SessionStore extends SessionState {
  initialized: boolean;
  initError: string | null;
  addingAccount: boolean;
  savedAccounts: AccountSummary[];
  localProfiles: LocalVaultProfile[];
  appSettings: AppSettings;
  init: () => Promise<void>;
  retryInit: () => Promise<void>;
  refreshSavedAccounts: () => Promise<void>;
  startAddingAccount: () => void;
  cancelAddingAccount: () => void;
  setAuthStatus: (status: AuthStatus) => void;
  login: (params: {
    serverUrl: string;
    email: string;
    masterPassword: string;
    twoFactorCode?: string;
    twoFactorProvider?: number;
    twoFactorRemember?: boolean;
    allowInsecureHttp?: boolean;
  }) => Promise<void>;
  register: (params: {
    serverUrl: string;
    email: string;
    name: string;
    masterPassword: string;
    allowInsecureHttp?: boolean;
  }) => Promise<void>;
  createLocalVault: (input: LocalVaultCreateInput) => Promise<SessionState>;
  openLocalVault: (input: LocalVaultOpenInput) => Promise<SessionState>;
  removeLocalProfile: (vaultId: string) => Promise<void>;
  setLocalTarget: (path: string) => Promise<SessionState>;
  changeLocalCredentials: (input: LocalVaultChangeCredentialsInput) => Promise<SessionState>;
  logout: (clearLocalCache?: boolean) => Promise<void>;
  unlockWithPassword: (
    masterPassword: string,
    keyFile?: { keyFilePath?: string; keyFileBytesBase64?: string },
  ) => Promise<void>;
  unlockWithBiometric: () => Promise<void>;
  enablePin: (pin: string, requireMasterPasswordOnRestart: boolean) => Promise<void>;
  disablePin: () => Promise<void>;
  unlockWithPin: (pin: string) => Promise<void>;
  refreshSessionState: () => Promise<void>;
  lock: (reason?: string) => Promise<void>;
  switchAccount: (accountId: string) => Promise<void>;
  removeAccount: (accountId: string, clearLocalCache?: boolean) => Promise<void>;
  switchLocalVault: (vaultId: string) => Promise<void>;
  updateProfile: (displayName: string) => Promise<{ rpId: string; userId: string; name: string; displayName: string }>;
  updatePreferences: (patch: SessionPreferencesPatch) => Promise<void>;
  updateAppSettings: (patch: AppSettingsPatch) => Promise<AppSettings>;
  setAppSettings: (settings: AppSettings) => void;
}

function normalizeSessionPatch(next: SessionState): SessionState & { mode: AccountMode } {
  const mode: AccountMode = next.mode ?? 'cloud';
  return {
    ...next,
    mode,
    local: mode === 'local' ? next.local : undefined,
  };
}

function sessionIdentityKey(s: {
  mode?: AccountMode;
  accountId?: string;
  local?: { vaultId?: string };
}): string {
  const mode: AccountMode = s.mode ?? 'cloud';
  const id = mode === 'local' ? (s.local?.vaultId ?? s.accountId ?? '') : (s.accountId ?? '');
  return `${mode}:${id}`;
}

function sanitizeUiForSessionMode(state: SessionState): void {
  if (isLocalMode(state)) {
    const ui = useUiStore.getState();
    if (ui.activeView === 'send') {
      ui.setViewAll();
    }
  }
}

let beforeUnlockCommitHook: ((next: SessionState) => Promise<void>) | null = null;

export function setBeforeUnlockCommitHook(
  fn: ((next: SessionState) => Promise<void>) | null,
): void {
  beforeUnlockCommitHook = fn;
}

async function runBeforeUnlockPreload(
  next: SessionState,
  prevStatus: AuthStatus,
): Promise<void> {
  sanitizeUiForSessionMode(next);
  if (next.status === 'Unlocked' && prevStatus !== 'Unlocked' && beforeUnlockCommitHook) {
    await beforeUnlockCommitHook(next).catch(() => {});
  }
}

export const useSessionStore = create<SessionStore>((set, get) => ({
  initialized: false,
  initError: null,
  addingAccount: false,
  savedAccounts: [],
  localProfiles: [],
  appSettings: { language: 'system', theme: 'system', customShortcuts: {}, syncMode: 'auto' },
  status: 'Unauthenticated',
  accountId: '',
  mode: 'cloud',
  local: undefined,
  email: '',
  displayName: '',
  serverUrl: '',
  biometricEnabled: false,
  autoLockMinutes: 15,
  clipboardClearSeconds: 30,
  lastSyncAt: new Date().toISOString(),
  kdfType: 'Argon2id',
  closeToTray: true,
  lockOnSleep: true,
  screenCaptureProtected: false,
  vibrancyEnabled: true,
  faviconEnabled: true,
  quickAccessShortcut: 'CommandOrControl+Shift+Space',
  biometricMaxDays: 7,
  launchAtLogin: false,
  travelMode: false,
  trashAutoPurgeDays: 30,
  sshBiometricConfirm: true,
  pinEnabled: false,
  pinUnlockAvailable: false,
  pinRequireMasterPasswordOnRestart: true,

  init: async () => {
    try {
      const [state, accounts, localProfiles, settings] = await Promise.all([
        tauriClient.sessionGetState(),
        tauriClient.accountList().catch(() => [] as AccountSummary[]),
        tauriClient.localVaultListProfiles().catch(() => [] as LocalVaultProfile[]),
        tauriClient.appSettingsGet().catch(() => ({
          language: 'system' as const,
          theme: 'system' as const,
          customShortcuts: {},
          syncMode: 'auto' as const,
        })),
      ]);
      const ui = useUiStore.getState();
      if (settings.language) {
        ui.setLanguageMode(settings.language, false);
      }
      if (settings.theme) {
        ui.setThemeMode(settings.theme, false);
      }
      if (settings.customShortcuts && Object.keys(settings.customShortcuts).length > 0) {
        ui.setShortcutsFromStorage(settings.customShortcuts);
      }
      sanitizeUiForSessionMode(state);
      if (state.status === 'Unlocked' && beforeUnlockCommitHook) {
        await beforeUnlockCommitHook(state).catch(() => {});
      }
      set({
        ...normalizeSessionPatch(state),
        savedAccounts: accounts,
        localProfiles,
        appSettings: settings,
        initialized: true,
        initError: null,
      });
    } catch (err) {
      set({
        initialized: true,
        initError: err instanceof Error ? err.message : 'Failed to initialize session',
      });
    }
  },

  retryInit: async () => {
    set({ initialized: false, initError: null });
    await get().init();
  },

  refreshSavedAccounts: async () => {
    const [accounts, localProfiles] = await Promise.all([
      tauriClient.accountList().catch(() => [] as AccountSummary[]),
      tauriClient.localVaultListProfiles().catch(() => [] as LocalVaultProfile[]),
    ]);
    set({ savedAccounts: accounts, localProfiles });
  },

  startAddingAccount: () => set({ addingAccount: true }),

  cancelAddingAccount: () => set({ addingAccount: false }),

  setAuthStatus: (status) => set({ status }),

  login: async (params) => {
    const prevKey = sessionIdentityKey(get());
    const prevStatus = get().status;
    const next = await tauriClient.authLogin(params);
    const [accounts, localProfiles, settings] = await Promise.all([
      tauriClient.accountList().catch(() => [] as AccountSummary[]),
      tauriClient.localVaultListProfiles().catch(() => [] as LocalVaultProfile[]),
      tauriClient.appSettingsGet().catch(() => get().appSettings),
    ]);
    if (prevKey !== sessionIdentityKey(next)) {
      useUiStore.getState().resetVaultContext();
    }
    await runBeforeUnlockPreload(next, prevStatus);
    set({
      ...normalizeSessionPatch(next),
      savedAccounts: accounts,
      localProfiles,
      appSettings: settings,
      addingAccount: false,
      initError: null,
    });
  },

  register: async (params) => {
    const prevKey = sessionIdentityKey(get());
    const prevStatus = get().status;
    const next = await tauriClient.authRegister(params);
    const [accounts, localProfiles] = await Promise.all([
      tauriClient.accountList().catch(() => [] as AccountSummary[]),
      tauriClient.localVaultListProfiles().catch(() => [] as LocalVaultProfile[]),
    ]);
    if (prevKey !== sessionIdentityKey(next)) {
      useUiStore.getState().resetVaultContext();
    }
    await runBeforeUnlockPreload(next, prevStatus);
    set({
      ...normalizeSessionPatch(next),
      savedAccounts: accounts,
      localProfiles,
      addingAccount: false,
      initError: null,
    });
  },

  createLocalVault: async (input) => {
    const prevKey = sessionIdentityKey(get());
    const prevStatus = get().status;
    const next = await tauriClient.localVaultCreate(input);
    const [accounts, localProfiles] = await Promise.all([
      tauriClient.accountList().catch(() => [] as AccountSummary[]),
      tauriClient.localVaultListProfiles().catch(() => [] as LocalVaultProfile[]),
    ]);
    if (prevKey !== sessionIdentityKey(next)) {
      useUiStore.getState().resetVaultContext();
    }
    await runBeforeUnlockPreload(next, prevStatus);
    set({
      ...normalizeSessionPatch(next),
      savedAccounts: accounts,
      localProfiles,
      addingAccount: false,
      initError: null,
    });
    return next;
  },

  openLocalVault: async (input) => {
    const prevKey = sessionIdentityKey(get());
    const prevStatus = get().status;
    const next = await tauriClient.localVaultOpen(input);
    const [accounts, localProfiles] = await Promise.all([
      tauriClient.accountList().catch(() => [] as AccountSummary[]),
      tauriClient.localVaultListProfiles().catch(() => [] as LocalVaultProfile[]),
    ]);
    if (prevKey !== sessionIdentityKey(next)) {
      useUiStore.getState().resetVaultContext();
    }
    await runBeforeUnlockPreload(next, prevStatus);
    set({
      ...normalizeSessionPatch(next),
      savedAccounts: accounts,
      localProfiles,
      addingAccount: false,
      initError: null,
    });
    return next;
  },

  removeLocalProfile: async (vaultId) => {
    const prevKey = sessionIdentityKey(get());
    await tauriClient.localVaultRemoveProfile(vaultId);
    const isRemovingActive = isLocalMode(get()) && get().local?.vaultId === vaultId;
    const [nextState, accounts, localProfiles] = await Promise.all([
      isRemovingActive ? tauriClient.sessionGetState() : Promise.resolve(null),
      tauriClient.accountList().catch(() => [] as AccountSummary[]),
      tauriClient.localVaultListProfiles().catch(() => [] as LocalVaultProfile[]),
    ]);
    if (nextState) {
      if (prevKey !== sessionIdentityKey(nextState)) {
        useUiStore.getState().resetVaultContext();
      }
      set({
        ...normalizeSessionPatch(nextState),
        savedAccounts: accounts,
        localProfiles,
        addingAccount: false,
      });
    } else {
      set({ savedAccounts: accounts, localProfiles });
    }
  },

  setLocalTarget: async (path) => {
    const next = await tauriClient.localVaultSetTarget(path);
    const localProfiles = await tauriClient.localVaultListProfiles().catch(() => get().localProfiles);
    set({ ...normalizeSessionPatch(next), localProfiles });
    return next;
  },

  changeLocalCredentials: async (input) => {
    const next = await tauriClient.localVaultChangeCredentials(input);
    const localProfiles = await tauriClient.localVaultListProfiles().catch(() => get().localProfiles);
    set({ ...normalizeSessionPatch(next), localProfiles });
    return next;
  },

  logout: async (clearLocalCache = false) => {
    const prevKey = sessionIdentityKey(get());
    if (isLocalMode(get()) && get().local?.vaultId) {
      await get().removeLocalProfile(get().local!.vaultId);
      return;
    }
    await tauriClient.authLogout(clearLocalCache);
    const [nextState, accounts, localProfiles] = await Promise.all([
      tauriClient.sessionGetState(),
      tauriClient.accountList().catch(() => [] as AccountSummary[]),
      tauriClient.localVaultListProfiles().catch(() => [] as LocalVaultProfile[]),
    ]);
    if (prevKey !== sessionIdentityKey(nextState)) {
      useUiStore.getState().resetVaultContext();
    }
    set({
      ...normalizeSessionPatch(nextState),
      savedAccounts: accounts,
      localProfiles,
      addingAccount: false,
    });
  },

  unlockWithPassword: async (masterPassword, keyFile) => {
    const state = get();
    const prevStatus = state.status;
    if (
      isLocalMode(state) &&
      state.local?.targetPath &&
      (keyFile?.keyFilePath || keyFile?.keyFileBytesBase64 || state.local.requiresKeyFile)
    ) {
      const next = await tauriClient.localVaultOpen({
        targetPath: state.local.targetPath,
        masterPassword,
        keyFilePath: keyFile?.keyFilePath,
        keyFileBytesBase64: keyFile?.keyFileBytesBase64,
      });
      await runBeforeUnlockPreload(next, prevStatus);
      set({ ...normalizeSessionPatch(next), addingAccount: false });
      return;
    }
    const next = await tauriClient.sessionUnlockPassword(masterPassword);
    await runBeforeUnlockPreload(next, prevStatus);
    set({ ...normalizeSessionPatch(next), addingAccount: false });
  },

  unlockWithBiometric: async () => {
    const state = get();
    const prevStatus = state.status;
    const next = isLocalMode(state)
      ? await tauriClient.localVaultUnlockBiometric(state.local?.vaultId)
      : await tauriClient.sessionUnlockBiometric();
    await runBeforeUnlockPreload(next, prevStatus);
    set({
      ...normalizeSessionPatch(next),
      addingAccount: false,
    });
  },

  enablePin: async (pin, requireMasterPasswordOnRestart) => {
    const next = await tauriClient.sessionEnablePin(pin, requireMasterPasswordOnRestart);
    sanitizeUiForSessionMode(next);
    set({ ...normalizeSessionPatch(next) });
  },

  disablePin: async () => {
    const next = await tauriClient.sessionDisablePin();
    sanitizeUiForSessionMode(next);
    set({ ...normalizeSessionPatch(next) });
  },

  unlockWithPin: async (pin) => {
    const prevStatus = get().status;
    const next = await tauriClient.sessionUnlockPin(pin);
    await runBeforeUnlockPreload(next, prevStatus);
    set({
      ...normalizeSessionPatch(next),
      addingAccount: false,
    });
  },

  refreshSessionState: async () => {
    const prevKey = sessionIdentityKey(get());
    const prevStatus = get().status;
    const next = await tauriClient.sessionGetState();
    if (prevKey !== sessionIdentityKey(next)) {
      useUiStore.getState().resetVaultContext();
    }
    await runBeforeUnlockPreload(next, prevStatus);
    set({ ...normalizeSessionPatch(next) });
  },

  lock: async (reason = 'manual') => {
    useUiStore.getState().resetSensitiveUiOnLock();
    set({ status: 'Locked', addingAccount: false });
    await tauriClient.sessionLock(reason);
  },

  switchAccount: async (accountId) => {
    const next = await tauriClient.accountSwitch(accountId);
    const [accounts, localProfiles] = await Promise.all([
      tauriClient.accountList().catch(() => [] as AccountSummary[]),
      tauriClient.localVaultListProfiles().catch(() => [] as LocalVaultProfile[]),
    ]);
    useUiStore.getState().resetVaultContext();
    sanitizeUiForSessionMode(next);
    set({
      ...normalizeSessionPatch(next),
      savedAccounts: accounts,
      localProfiles,
      addingAccount: false,
    });
  },

  removeAccount: async (accountId, clearLocalCache = true) => {
    const prevKey = sessionIdentityKey(get());
    const isRemovingActive = !isLocalMode(get()) && get().accountId === accountId;
    const nextState = await tauriClient.accountRemove(accountId, clearLocalCache);
    const [accounts, localProfiles] = await Promise.all([
      tauriClient.accountList().catch(() => [] as AccountSummary[]),
      tauriClient.localVaultListProfiles().catch(() => [] as LocalVaultProfile[]),
    ]);
    if (isRemovingActive || prevKey !== sessionIdentityKey(nextState)) {
      useUiStore.getState().resetVaultContext();
      sanitizeUiForSessionMode(nextState);
      set({
        ...normalizeSessionPatch(nextState),
        savedAccounts: accounts,
        localProfiles,
        addingAccount: false,
      });
    } else {
      set({ savedAccounts: accounts, localProfiles });
    }
  },

  switchLocalVault: async (vaultId) => {
    const next = await tauriClient.localVaultSwitch(vaultId);
    const [accounts, localProfiles] = await Promise.all([
      tauriClient.accountList().catch(() => [] as AccountSummary[]),
      tauriClient.localVaultListProfiles().catch(() => [] as LocalVaultProfile[]),
    ]);
    useUiStore.getState().resetVaultContext();
    sanitizeUiForSessionMode(next);
    set({
      ...normalizeSessionPatch(next),
      savedAccounts: accounts,
      localProfiles,
      addingAccount: false,
    });
  },

  updateProfile: async (displayName) => {
    const res = await tauriClient.accountUpdateProfile(displayName);
    set({ displayName: res.displayName });
    return res;
  },

  updatePreferences: async (patch) => {
    const next = await tauriClient.sessionUpdatePreferences(patch);
    set({ ...normalizeSessionPatch(next) });
  },

  updateAppSettings: async (patch) => {
    const next = await tauriClient.appSettingsUpdate(patch);
    set({ appSettings: next });
    return next;
  },

  setAppSettings: (appSettings) => set({ appSettings }),
}));
