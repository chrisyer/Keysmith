import { create } from 'zustand';
import { ensureLocaleLoaded, readStoredLanguage, resolveLocale, writeStoredLanguage } from '../i18n';
import { isTauriRuntime, type ExtendedImportFormat, tauriClient } from '../services/tauriClient';
import type {
  ItemCategory,
  ItemFilter,
  LanguageMode,
  SortBy,
  WatchtowerIssueType,
} from '../types/domain';
import {
  DEFAULT_SHORTCUTS,
  mergeCustomShortcuts,
  type ShortcutActionId,
  type ShortcutMap,
} from '../utils/shortcuts';
import { applyThemeMode, getSystemPrefersDark, readStoredThemeMode, type ThemeMode } from '../utils/theme';

export type SidebarView =
  | 'all'
  | 'favorites'
  | 'archived'
  | 'passkeys'
  | 'watchtower'
  | 'send'
  | 'category'
  | 'tag'
  | 'trash';

export interface SendPrefillDraft {
  name: string;
  text: string;
}

export interface ToastMessage {
  id: string;
  label: string;
  text: string;
  kind: 'clipboard' | 'info' | 'warning';
}

export interface LargeTypeState {
  label: string;
  value: string;
}

export interface VaultModalState {
  mode: 'create' | 'rename';
  vaultId?: string;
  initialName?: string;
}

export interface PendingLocalAuthTarget {
  kind: 'open_local' | 'create_local' | 'kdbx_import';
  path?: string;
  file?: File;
}

interface UiStore {
  activeVaultId: string | null;
  activeView: SidebarView;
  activeCategory: ItemCategory | null;
  activeTag: string | null;
  activeWatchtowerFilter: WatchtowerIssueType | null;
  searchQuery: string;
  sortBy: SortBy;
  isEditing: boolean;
  creatingDraftCategory: ItemCategory | null;
  editorDirty: boolean;
  pendingEditorNav: (() => void) | null;

  sidebarWidth: number;
  listWidth: number;
  themeMode: ThemeMode;
  languageMode: LanguageMode;
  shortcuts: ShortcutMap;
  systemPrefersDark: boolean;

  largeType: LargeTypeState | null;
  newItemOpen: boolean;
  settingsOpen: boolean;
  aboutOpen: boolean;
  aboutAutoCheck: boolean;
  quickAccessOpen: boolean;
  generatorOpen: boolean;
  vaultModal: VaultModalState | null;
  sendPrefill: SendPrefillDraft | null;
  conflictCopiesModalOpen: boolean;
  needsPasswordModalOpen: boolean;
  emergencyKitPromptOpen: boolean;
  pendingImportFormat: ExtendedImportFormat | null;
  pendingLocalAuthTarget: PendingLocalAuthTarget | null;

  toast: ToastMessage | null;
  clipboardCountdown: { label: string; remainingSeconds: number; totalSeconds: number } | null;
  repromptVerifiedIds: Record<string, boolean>;

  getFilter: () => ItemFilter;
  setActiveVault: (vaultId: string | null) => void;
  resetVaultContext: () => void;
  setViewAll: () => void;
  setViewFavorites: () => void;
  setViewArchived: () => void;
  setViewPasskeys: () => void;
  setViewWatchtower: () => void;
  setViewSend: () => void;
  setViewCategory: (category: ItemCategory) => void;
  setViewTag: (tag: string) => void;
  setViewTrash: () => void;
  setWatchtowerIssueFilter: (issue: WatchtowerIssueType | null) => void;
  setSearchQuery: (query: string) => void;
  setSortBy: (sortBy: SortBy) => void;
  startEditingExisting: () => void;
  startCreatingDraft: (category: ItemCategory) => void;
  stopEditing: () => void;
  setEditorDirty: (dirty: boolean) => void;
  clearPendingEditorNav: () => void;
  runOrConfirmDiscard: (action: () => void) => void;
  confirmDiscardAndProceed: () => void;

  setSidebarWidth: (width: number) => void;
  setListWidth: (width: number) => void;
  setThemeMode: (mode: ThemeMode, persistRemote?: boolean) => void;
  setLanguageMode: (mode: LanguageMode, persistRemote?: boolean) => void;
  setShortcutsFromStorage: (custom?: Record<string, string> | null) => void;
  setShortcutAction: (action: ShortcutActionId, combo: string) => void;
  resetAllShortcuts: () => void;
  setSystemPrefersDark: (dark: boolean) => void;

  openLargeType: (label: string, value: string) => void;
  closeLargeType: () => void;
  setNewItemOpen: (open: boolean) => void;
  setSettingsOpen: (open: boolean) => void;
  setAboutOpen: (open: boolean, autoCheck?: boolean) => void;
  setQuickAccessOpen: (open: boolean) => void;
  setGeneratorOpen: (open: boolean) => void;
  setVaultModal: (modal: VaultModalState | null) => void;
  openSendWithPrefill: (prefill: SendPrefillDraft) => void;
  clearSendPrefill: () => void;
  setConflictCopiesModalOpen: (open: boolean) => void;
  setNeedsPasswordModalOpen: (open: boolean) => void;
  setEmergencyKitPromptOpen: (open: boolean) => void;
  setPendingImportFormat: (fmt: ExtendedImportFormat | null) => void;
  setPendingLocalAuthTarget: (target: PendingLocalAuthTarget | null) => void;

  showToast: (toast: Omit<ToastMessage, 'id'>) => void;
  dismissToast: () => void;
  setClipboardCountdown: (
    tick: { label: string; remainingSeconds: number; totalSeconds: number } | null,
  ) => void;
  markRepromptVerified: (itemId: string) => void;
  resetSensitiveUiOnLock: () => void;
}

function readNum(key: string, fallback: number, min: number, max: number): number {
  try {
    const raw = localStorage.getItem(key);
    if (!raw) return fallback;
    const n = Number(raw);
    if (!Number.isNaN(n) && n >= min && n <= max) return n;
  } catch {
    // ignore
  }
  return fallback;
}

const SHORTCUTS_STORAGE_KEY = 'keysmith:customShortcuts';

function readStoredShortcuts(): ShortcutMap {
  try {
    const raw = localStorage.getItem(SHORTCUTS_STORAGE_KEY);
    if (raw) {
      return mergeCustomShortcuts(JSON.parse(raw) as Record<string, string>);
    }
  } catch {
    // ignore
  }
  return { ...DEFAULT_SHORTCUTS };
}

function writeStoredShortcuts(map: ShortcutMap): void {
  try {
    localStorage.setItem(SHORTCUTS_STORAGE_KEY, JSON.stringify(map));
  } catch {
    // ignore
  }
}

export const useUiStore = create<UiStore>((set, get) => ({
  activeVaultId: null,
  activeView: 'all',
  activeCategory: null,
  activeTag: null,
  activeWatchtowerFilter: null,
  searchQuery: '',
  sortBy: 'title_asc',
  isEditing: false,
  creatingDraftCategory: null,
  editorDirty: false,
  pendingEditorNav: null,

  sidebarWidth: readNum('keysmith:sidebarWidth', 228, 190, 320),
  listWidth: readNum('keysmith:listWidth', 292, 240, 420),
  themeMode: readStoredThemeMode(),
  languageMode: readStoredLanguage(),
  shortcuts: readStoredShortcuts(),
  systemPrefersDark: getSystemPrefersDark(),

  largeType: null,
  newItemOpen: false,
  settingsOpen: false,
  aboutOpen: false,
  aboutAutoCheck: false,
  quickAccessOpen: false,
  generatorOpen: false,
  vaultModal: null,
  sendPrefill: null,
  conflictCopiesModalOpen: false,
  needsPasswordModalOpen: false,
  emergencyKitPromptOpen: false,
  pendingImportFormat: null,
  pendingLocalAuthTarget: null,

  toast: null,
  clipboardCountdown: null,
  repromptVerifiedIds: {},

  getFilter: () => {
    const s = get();
    return {
      vaultId: s.activeVaultId,
      category: s.activeView === 'category' ? s.activeCategory : null,
      tag: s.activeView === 'tag' ? s.activeTag : null,
      favorite: s.activeView === 'favorites' ? true : undefined,
      archived: s.activeView === 'archived' ? true : undefined,
      passkeyOnly: s.activeView === 'passkeys' ? true : undefined,
      trashed: s.activeView === 'trash',
      watchtowerIssue: s.activeWatchtowerFilter,
      query: s.searchQuery,
      sortBy: s.sortBy,
    };
  },

  setActiveVault: (vaultId) =>
    get().runOrConfirmDiscard(() => {
      const curView = get().activeView;
      const shouldResetToAll = curView === 'trash' || curView === 'send' || curView === 'watchtower';
      set({
        activeVaultId: vaultId,
        activeView: shouldResetToAll ? 'all' : curView,
        activeWatchtowerFilter: shouldResetToAll ? null : get().activeWatchtowerFilter,
        isEditing: false,
        creatingDraftCategory: null,
        editorDirty: false,
        pendingEditorNav: null,
      });
    }),

  resetVaultContext: () =>
    set({
      activeVaultId: null,
      activeView: 'all',
      activeCategory: null,
      activeTag: null,
      activeWatchtowerFilter: null,
      searchQuery: '',
      isEditing: false,
      creatingDraftCategory: null,
      editorDirty: false,
      pendingEditorNav: null,
    }),

  setViewAll: () =>
    get().runOrConfirmDiscard(() =>
      set({
        activeView: 'all',
        activeCategory: null,
        activeTag: null,
        activeWatchtowerFilter: null,
        isEditing: false,
        creatingDraftCategory: null,
        editorDirty: false,
        pendingEditorNav: null,
      }),
    ),

  setViewFavorites: () =>
    get().runOrConfirmDiscard(() =>
      set({
        activeView: 'favorites',
        activeCategory: null,
        activeTag: null,
        activeWatchtowerFilter: null,
        isEditing: false,
        creatingDraftCategory: null,
        editorDirty: false,
        pendingEditorNav: null,
      }),
    ),

  setViewArchived: () =>
    get().runOrConfirmDiscard(() =>
      set({
        activeView: 'archived',
        activeCategory: null,
        activeTag: null,
        activeWatchtowerFilter: null,
        isEditing: false,
        creatingDraftCategory: null,
        editorDirty: false,
        pendingEditorNav: null,
      }),
    ),

  setViewPasskeys: () =>
    get().runOrConfirmDiscard(() =>
      set({
        activeView: 'passkeys',
        activeCategory: null,
        activeTag: null,
        activeWatchtowerFilter: null,
        isEditing: false,
        creatingDraftCategory: null,
        editorDirty: false,
        pendingEditorNav: null,
      }),
    ),

  setViewWatchtower: () =>
    get().runOrConfirmDiscard(() =>
      set({
        activeView: 'watchtower',
        activeCategory: null,
        activeTag: null,
        activeWatchtowerFilter: null,
        isEditing: false,
        creatingDraftCategory: null,
        editorDirty: false,
        pendingEditorNav: null,
      }),
    ),

  setViewSend: () =>
    get().runOrConfirmDiscard(() =>
      set({
        activeView: 'send',
        activeCategory: null,
        activeTag: null,
        activeWatchtowerFilter: null,
        isEditing: false,
        creatingDraftCategory: null,
        editorDirty: false,
        pendingEditorNav: null,
      }),
    ),

  setViewCategory: (category) =>
    get().runOrConfirmDiscard(() =>
      set({
        activeView: 'category',
        activeCategory: category,
        activeTag: null,
        activeWatchtowerFilter: null,
        isEditing: false,
        creatingDraftCategory: null,
        editorDirty: false,
        pendingEditorNav: null,
      }),
    ),

  setViewTag: (tag) =>
    get().runOrConfirmDiscard(() =>
      set({
        activeView: 'tag',
        activeTag: tag,
        activeCategory: null,
        activeWatchtowerFilter: null,
        isEditing: false,
        creatingDraftCategory: null,
        editorDirty: false,
        pendingEditorNav: null,
      }),
    ),

  setViewTrash: () =>
    get().runOrConfirmDiscard(() =>
      set({
        activeView: 'trash',
        activeCategory: null,
        activeTag: null,
        activeWatchtowerFilter: null,
        isEditing: false,
        creatingDraftCategory: null,
        editorDirty: false,
        pendingEditorNav: null,
      }),
    ),

  setWatchtowerIssueFilter: (issue) =>
    get().runOrConfirmDiscard(() =>
      set({
        activeView: 'watchtower',
        activeWatchtowerFilter: issue,
        isEditing: false,
        creatingDraftCategory: null,
        editorDirty: false,
        pendingEditorNav: null,
      }),
    ),

  setSearchQuery: (searchQuery) => set({ searchQuery }),

  setSortBy: (sortBy) => set({ sortBy }),

  startEditingExisting: () =>
    set({
      isEditing: true,
      creatingDraftCategory: null,
      editorDirty: false,
      pendingEditorNav: null,
    }),

  startCreatingDraft: (category) =>
    get().runOrConfirmDiscard(() =>
      set({
        isEditing: true,
        creatingDraftCategory: category,
        editorDirty: false,
        pendingEditorNav: null,
        newItemOpen: false,
        activeView:
          get().activeView === 'watchtower' || get().activeView === 'trash'
            ? 'all'
            : get().activeView,
      }),
    ),

  stopEditing: () =>
    set({
      isEditing: false,
      creatingDraftCategory: null,
      editorDirty: false,
      pendingEditorNav: null,
    }),

  setEditorDirty: (editorDirty) => set({ editorDirty }),

  clearPendingEditorNav: () => set({ pendingEditorNav: null }),

  runOrConfirmDiscard: (action) => {
    const s = get();
    if (s.isEditing && s.editorDirty) {
      set({ pendingEditorNav: action });
      if (typeof window !== 'undefined') {
        window.dispatchEvent(
          new CustomEvent('ks:editor-request-cancel', { detail: { forceBanner: true } }),
        );
      }
      return;
    }
    action();
  },

  confirmDiscardAndProceed: () => {
    const pending = get().pendingEditorNav;
    set({
      isEditing: false,
      creatingDraftCategory: null,
      editorDirty: false,
      pendingEditorNav: null,
    });
    pending?.();
  },

  setSidebarWidth: (width) => {
    const clamped = Math.min(320, Math.max(190, Math.round(width)));
    try {
      localStorage.setItem('keysmith:sidebarWidth', String(clamped));
    } catch {
      // ignore
    }
    set({ sidebarWidth: clamped });
  },

  setListWidth: (width) => {
    const clamped = Math.min(420, Math.max(240, Math.round(width)));
    try {
      localStorage.setItem('keysmith:listWidth', String(clamped));
    } catch {
      // ignore
    }
    set({ listWidth: clamped });
  },

  setThemeMode: (mode, persistRemote = true) => {
    applyThemeMode(mode);
    set({ themeMode: mode });
    if (persistRemote) {
      void tauriClient.appSettingsUpdate({ theme: mode }).catch(() => {});
    }
  },

  setLanguageMode: (mode, persistRemote = true) => {
    writeStoredLanguage(mode);
    void ensureLocaleLoaded(resolveLocale(mode)).catch(() => {});
    set({ languageMode: mode });
    if (persistRemote) {
      void tauriClient.appSettingsUpdate({ language: mode }).catch(() => {});
    }
  },

  setShortcutsFromStorage: (custom) => {
    const merged = mergeCustomShortcuts(custom);
    writeStoredShortcuts(merged);
    set({ shortcuts: merged });
  },

  setShortcutAction: (action, combo) => {
    const next = { ...get().shortcuts, [action]: combo };
    writeStoredShortcuts(next);
    set({ shortcuts: next });
    void tauriClient.appSettingsUpdate({ customShortcuts: next }).catch(() => {});
  },

  resetAllShortcuts: () => {
    const next = { ...DEFAULT_SHORTCUTS };
    writeStoredShortcuts(next);
    set({ shortcuts: next });
    void tauriClient.appSettingsUpdate({ customShortcuts: {} }).catch(() => {});
  },

  setSystemPrefersDark: (systemPrefersDark) => set({ systemPrefersDark }),

  openLargeType: (label, value) => {
    if (isTauriRuntime()) {
      void tauriClient.windowOpenLargeType(label, value);
      return;
    }
    set({ largeType: { label, value } });
  },
  closeLargeType: () => set({ largeType: null }),
  setNewItemOpen: (newItemOpen) => set({ newItemOpen }),
  setSettingsOpen: (settingsOpen) => set({ settingsOpen }),
  setAboutOpen: (aboutOpen, autoCheck = false) =>
    set({ aboutOpen, aboutAutoCheck: aboutOpen ? Boolean(autoCheck) : false }),
  setQuickAccessOpen: (quickAccessOpen) => set({ quickAccessOpen }),
  setGeneratorOpen: (generatorOpen) => set({ generatorOpen }),
  setVaultModal: (vaultModal) => set({ vaultModal }),
  openSendWithPrefill: (sendPrefill) =>
    set({
      activeView: 'send',
      activeCategory: null,
      activeTag: null,
      activeWatchtowerFilter: null,
      isEditing: false,
      creatingDraftCategory: null,
      editorDirty: false,
      pendingEditorNav: null,
      sendPrefill,
    }),
  clearSendPrefill: () => set({ sendPrefill: null }),
  setConflictCopiesModalOpen: (conflictCopiesModalOpen) => set({ conflictCopiesModalOpen }),
  setNeedsPasswordModalOpen: (needsPasswordModalOpen) => set({ needsPasswordModalOpen }),
  setEmergencyKitPromptOpen: (emergencyKitPromptOpen) => set({ emergencyKitPromptOpen }),
  setPendingImportFormat: (pendingImportFormat) => set({ pendingImportFormat }),
  setPendingLocalAuthTarget: (pendingLocalAuthTarget) => set({ pendingLocalAuthTarget }),

  showToast: (toast) => set({ toast: { ...toast, id: String(Date.now()) } }),
  dismissToast: () => set({ toast: null }),
  setClipboardCountdown: (clipboardCountdown) => set({ clipboardCountdown }),
  markRepromptVerified: (itemId) =>
    set((state) => ({
      repromptVerifiedIds: { ...state.repromptVerifiedIds, [itemId]: true },
    })),

  resetSensitiveUiOnLock: () =>
    set({
      searchQuery: '',
      isEditing: false,
      creatingDraftCategory: null,
      editorDirty: false,
      pendingEditorNav: null,
      largeType: null,
      newItemOpen: false,
      quickAccessOpen: false,
      generatorOpen: false,
      settingsOpen: false,
      vaultModal: null,
      sendPrefill: null,
      conflictCopiesModalOpen: false,
      needsPasswordModalOpen: false,
      emergencyKitPromptOpen: false,
      repromptVerifiedIds: {},
    }),
}));
