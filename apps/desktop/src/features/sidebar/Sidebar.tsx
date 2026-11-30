import { getCurrentWindow } from '@tauri-apps/api/window';
import {
  Archive,
  Building2,
  Check,
  ChevronDown,
  ChevronRight,
  ChevronsUpDown,
  Cloud,
  Fingerprint,
  FolderLock,
  HardDrive,
  Hash,
  Layers,
  Lock,
  Pencil,
  Plane,
  Plus,
  RefreshCw,
  Send,
  Settings,
  ShieldAlert,
  SlidersHorizontal,
  Star,
  Trash2,
  UserPlus,
} from 'lucide-react';
import { useEffect, useId, useRef, useState } from 'react';
import { useI18n } from '../../i18n';
import { isLocalMode, isTauriRuntime } from '../../services/tauriClient';
import { PHASE1_TEMPLATES, PHASE2_TEMPLATES } from '../../services/templates';
import { useSessionStore } from '../../stores/sessionStore';
import { useUiStore } from '../../stores/uiStore';
import { useVaultStore } from '../../stores/vaultStore';
import { formatRelativeTime } from '../../utils/format';
import { formatShortcutMac, isMacPlatform } from '../../utils/shortcuts';

export function Sidebar() {
  const { dict, fmt } = useI18n();
  const popoverRawId = useId().replace(/:/g, '');
  const vaultPopoverId = `vault-switcher-${popoverRawId}`;
  const vaultAnchorName = `--vault-btn-${popoverRawId}`;
  const vaultPopoverRef = useRef<HTMLDivElement>(null);

  const accountTriggerRef = useRef<HTMLButtonElement>(null);
  const accountMenuRef = useRef<HTMLDivElement>(null);
  const [accountMenuOpen, setAccountMenuOpen] = useState(false);
  const [accountMenuPos, setAccountMenuPos] = useState<{ left: number; top: number } | null>(null);
  const focusAccountOnOpenRef = useRef<'first' | 'last' | null>(null);
  const [confirmRemoveKey, setConfirmRemoveKey] = useState<string | null>(null);
  const [removingKey, setRemovingKey] = useState<string | null>(null);

  const [moreCategoriesOpen, setMoreCategoriesOpen] = useState(false);

  const sidebarWidth = useUiStore((s) => s.sidebarWidth);
  const activeVaultId = useUiStore((s) => s.activeVaultId);
  const activeView = useUiStore((s) => s.activeView);
  const activeCategory = useUiStore((s) => s.activeCategory);
  const activeTag = useUiStore((s) => s.activeTag);
  const clipboardCountdown = useUiStore((s) => s.clipboardCountdown);
  const shortcuts = useUiStore((s) => s.shortcuts);

  const setActiveVault = useUiStore((s) => s.setActiveVault);
  const setViewAll = useUiStore((s) => s.setViewAll);
  const setViewFavorites = useUiStore((s) => s.setViewFavorites);
  const setViewArchived = useUiStore((s) => s.setViewArchived);
  const setViewPasskeys = useUiStore((s) => s.setViewPasskeys);
  const setViewWatchtower = useUiStore((s) => s.setViewWatchtower);
  const setViewSend = useUiStore((s) => s.setViewSend);
  const setViewCategory = useUiStore((s) => s.setViewCategory);
  const setViewTag = useUiStore((s) => s.setViewTag);
  const setViewTrash = useUiStore((s) => s.setViewTrash);
  const setSettingsOpen = useUiStore((s) => s.setSettingsOpen);
  const setVaultModal = useUiStore((s) => s.setVaultModal);
  const setConflictCopiesModalOpen = useUiStore((s) => s.setConflictCopiesModalOpen);
  const setNeedsPasswordModalOpen = useUiStore((s) => s.setNeedsPasswordModalOpen);
  const setPendingLocalAuthTarget = useUiStore((s) => s.setPendingLocalAuthTarget);
  const getFilter = useUiStore((s) => s.getFilter);
  const showToast = useUiStore((s) => s.showToast);

  const vaults = useVaultStore((s) => s.vaults);
  const totalCount = useVaultStore((s) => s.totalCount);
  const favoriteCount = useVaultStore((s) => s.favoriteCount);
  const archivedCount = useVaultStore((s) => s.archivedCount);
  const passkeyCount = useVaultStore((s) => s.passkeyCount);
  const trashCount = useVaultStore((s) => s.trashCount);
  const sendCount = useVaultStore((s) => s.sendCount);
  const categoryCounts = useVaultStore((s) => s.categoryCounts);
  const tagCounts = useVaultStore((s) => s.tagCounts);
  const watchtowerReport = useVaultStore((s) => s.watchtowerReport);
  const syncStatus = useVaultStore((s) => s.syncStatus);
  const syncNow = useVaultStore((s) => s.syncNow);
  const deleteVault = useVaultStore((s) => s.deleteVault);

  const mode = useSessionStore((s) => s.mode);
  const local = useSessionStore((s) => s.local);
  const email = useSessionStore((s) => s.email);
  const displayName = useSessionStore((s) => s.displayName);
  const accountId = useSessionStore((s) => s.accountId);
  const savedAccounts = useSessionStore((s) => s.savedAccounts);
  const localProfiles = useSessionStore((s) => s.localProfiles);
  const vibrancyEnabled = useSessionStore((s) => s.vibrancyEnabled);
  const travelMode = useSessionStore((s) => s.travelMode);
  const syncMode = useSessionStore((s) => s.appSettings.syncMode ?? 'auto');
  const lock = useSessionStore((s) => s.lock);
  const switchAccount = useSessionStore((s) => s.switchAccount);
  const switchLocalVault = useSessionStore((s) => s.switchLocalVault);
  const removeAccount = useSessionStore((s) => s.removeAccount);
  const removeLocalProfile = useSessionStore((s) => s.removeLocalProfile);
  const startAddingAccount = useSessionStore((s) => s.startAddingAccount);
  const refreshSavedAccounts = useSessionStore((s) => s.refreshSavedAccounts);

  const localMode = isLocalMode(mode);

  const currentVault = vaults.find((v) => v.id === activeVaultId);
  const riskCount = watchtowerReport?.totalRiskItems ?? 0;
  const highRiskCount =
    (watchtowerReport?.counts.breached ?? 0) +
    (watchtowerReport?.counts.weak ?? 0) +
    (watchtowerReport?.counts.reused ?? 0);
  const inTauri = isTauriRuntime();
  const isMacDesktop = inTauri && isMacPlatform();
  const customChrome = inTauri && !isMacDesktop;

  const allTemplates = [...PHASE1_TEMPLATES, ...PHASE2_TEMPLATES];
  const populatedTemplates = allTemplates.filter(
    (tpl) =>
      (categoryCounts[tpl.category] ?? 0) > 0 ||
      (activeView === 'category' && activeCategory === tpl.category),
  );
  const primaryTemplates = populatedTemplates.length > 0 ? populatedTemplates : PHASE1_TEMPLATES;
  const hiddenTemplates = allTemplates.filter(
    (tpl) => !primaryTemplates.some((p) => p.category === tpl.category),
  );

  useEffect(() => {
    void refreshSavedAccounts();
  }, [accountId, email, refreshSavedAccounts]);

  const activeAccountTitle = localMode ? local?.displayName || displayName || 'Local Vault' : displayName || email;
  const activeAccountSubtitle = localMode ? local?.targetPath || dict.localVault.localBadge : email;
  const avatarInitial = ((activeAccountTitle || 'K').trim()[0] || 'K').toUpperCase();
  const totalAccountsCount = savedAccounts.length + localProfiles.length;

  const navItemClass = (active: boolean) =>
    `w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg text-[13.5px] font-medium transition-colors cursor-pointer ${
      active
        ? 'bg-[var(--bg-selected)] text-[var(--accent-primary)]'
        : 'text-[var(--text-primary)] hover:bg-[var(--bg-hover)]'
    }`;

  const renderCategoryRow = (tpl: (typeof PHASE1_TEMPLATES)[number]) => {
    const count = categoryCounts[tpl.category] ?? 0;
    const catLabel = dict.categories[tpl.category] ?? tpl.label;
    return (
      <button
        key={tpl.category}
        type="button"
        onClick={() => setViewCategory(tpl.category)}
        className={navItemClass(activeView === 'category' && activeCategory === tpl.category)}
      >
        <span className="flex items-center gap-2 truncate">
          <span
            className="w-2 h-2 rounded-full shrink-0"
            style={{ backgroundColor: tpl.color }}
          />
          <span className="truncate">{catLabel}</span>
        </span>
        <span className="font-mono-tabular text-xs text-[var(--text-muted)]">{count}</span>
      </button>
    );
  };

  const openAccountMenu = (focusTarget: 'first' | 'last' | null = null) => {
    const trig = accountTriggerRef.current;
    if (trig) {
      const r = trig.getBoundingClientRect();
      const menuW = 264;
      const margin = 12;
      const left = Math.max(margin, Math.min(r.left, window.innerWidth - menuW - margin));
      const top = Math.max(margin, Math.min(r.bottom + 6, window.innerHeight - 280));
      setAccountMenuPos({ left: Math.round(left), top: Math.round(top) });
    }
    focusAccountOnOpenRef.current = focusTarget;
    setConfirmRemoveKey(null);
    setAccountMenuOpen(true);
    void refreshSavedAccounts();
  };

  useEffect(() => {
    if (!accountMenuOpen) {
      setConfirmRemoveKey(null);
      setRemovingKey(null);
      return;
    }
    if (focusAccountOnOpenRef.current) {
      const target = focusAccountOnOpenRef.current;
      focusAccountOnOpenRef.current = null;
      requestAnimationFrame(() => {
        const items = accountMenuRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]');
        if (items && items.length > 0) {
          (target === 'last' ? items[items.length - 1] : items[0]).focus();
        }
      });
    }
    const onPointerDown = (e: PointerEvent) => {
      const target = e.target as Node | null;
      if (accountTriggerRef.current?.contains(target) || accountMenuRef.current?.contains(target)) {
        return;
      }
      setAccountMenuOpen(false);
    };
    const onResize = () => setAccountMenuOpen(false);
    window.addEventListener('pointerdown', onPointerDown, true);
    window.addEventListener('resize', onResize);
    return () => {
      window.removeEventListener('pointerdown', onPointerDown, true);
      window.removeEventListener('resize', onResize);
    };
  }, [accountMenuOpen]);

  const handleAccountMenuKeyDown = (e: React.KeyboardEvent<HTMLDivElement>) => {
    const items = Array.from(
      accountMenuRef.current?.querySelectorAll<HTMLButtonElement>('[role="menuitem"]') ?? [],
    );
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      setAccountMenuOpen(false);
      accountTriggerRef.current?.focus();
      return;
    }
    if (e.key === 'Tab') {
      setAccountMenuOpen(false);
      return;
    }
    if (items.length === 0) return;
    const activeIdx = items.findIndex((el) => el === document.activeElement);
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      items[(activeIdx + 1) % items.length].focus();
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      items[(activeIdx <= 0 ? items.length : activeIdx) - 1].focus();
    } else if (e.key === 'Home') {
      e.preventDefault();
      items[0].focus();
    } else if (e.key === 'End') {
      e.preventDefault();
      items[items.length - 1].focus();
    }
  };

  return (
    <aside
      style={{ width: sidebarWidth }}
      className="h-full shrink-0 flex flex-col justify-between overflow-hidden bg-[var(--bg-sidebar)]"
      aria-label="Sidebar"
    >
      {/* Top Titlebar Drag Spacer + Account & Vault Switchers */}
      <div className="flex flex-col">
        {isMacDesktop ? (
          <div data-tauri-drag-region className="h-[38px] w-full shrink-0 select-none" />
        ) : customChrome ? (
          <div
            data-tauri-drag-region
            onDoubleClick={() => void getCurrentWindow().toggleMaximize()}
            className="h-3.5 w-full shrink-0 select-none"
          />
        ) : (
          <div className="px-3.5 pt-3 pb-1 flex items-center gap-2 select-none" aria-hidden="true">
            <span className="w-3 h-3 rounded-full bg-[#FF5F57] border border-black/10" />
            <span className="w-3 h-3 rounded-full bg-[#FEBC2E] border border-black/10" />
            <span className="w-3 h-3 rounded-full bg-[#28C840] border border-black/10" />
          </div>
        )}

        <div className="px-2.5 pb-2 flex flex-col gap-1.5">
          {/* Account Switcher Row (Below traffic lights, cleanly proportioned) */}
          <button
            ref={accountTriggerRef}
            type="button"
            aria-haspopup="menu"
            aria-expanded={accountMenuOpen}
            onClick={() => {
              if (accountMenuOpen) {
                setAccountMenuOpen(false);
              } else {
                openAccountMenu('first');
              }
            }}
            onKeyDown={(e) => {
              if (e.key === 'ArrowDown') {
                e.preventDefault();
                openAccountMenu('first');
              } else if (e.key === 'ArrowUp') {
                e.preventDefault();
                openAccountMenu('last');
              } else if (e.key === 'Escape' && accountMenuOpen) {
                e.preventDefault();
                setAccountMenuOpen(false);
              }
            }}
            title={activeAccountSubtitle}
            className="w-full flex items-center justify-between gap-2 px-2 py-2 rounded-lg hover:bg-[var(--bg-hover)] text-left transition-colors cursor-pointer"
          >
            <div className="flex items-center gap-2 min-w-0">
              <span className="w-7 h-7 rounded-full bg-[var(--accent-primary)]/15 text-[var(--accent-primary)] text-xs font-semibold flex items-center justify-center shrink-0">
                {localMode ? <HardDrive size={14} /> : avatarInitial}
              </span>
              <div className="min-w-0">
                <div className="text-[13px] font-semibold text-[var(--text-primary)] truncate leading-tight">
                  {activeAccountTitle}
                </div>
                <div className="text-[11.5px] text-[var(--text-muted)] truncate leading-tight flex items-center gap-1">
                  {localMode && (
                    <span className="px-1 py-0.2 rounded bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[9.5px] font-medium shrink-0">
                      {dict.localVault.localBadge}
                    </span>
                  )}
                  <span className="truncate">{activeAccountSubtitle}</span>
                </div>
              </div>
            </div>
            <ChevronsUpDown size={14} className="text-[var(--text-muted)] shrink-0" />
          </button>

          {/* Controlled Account Switcher Menu */}
          {accountMenuOpen && accountMenuPos && (
            <div
              ref={accountMenuRef}
              role="menu"
              onKeyDown={handleAccountMenuKeyDown}
              style={{ left: accountMenuPos.left, top: accountMenuPos.top }}
              className="ks-floating-menu fixed z-[90] w-[264px] max-h-[calc(100dvh-24px)] overflow-y-auto ks-scroll rounded-xl"
            >
              <div className="p-1.5 flex flex-col gap-0.5 text-xs">
                <div className="px-2.5 py-1 text-[10px] font-semibold text-[var(--text-muted)]">
                  {fmt(dict.sidebar.accountSection, { count: totalAccountsCount || 1 })}
                </div>
                {localProfiles.map((prof) => {
                  const isActiveLocal = localMode && local?.vaultId === prof.vaultId;
                  const rowKey = `local:${prof.vaultId}`;
                  const isConfirming = confirmRemoveKey === rowKey;
                  const isRemoving = removingKey === rowKey;
                  return (
                    <div
                      key={rowKey}
                      className={`group rounded-lg ${isActiveLocal ? 'bg-[var(--bg-selected)]/65' : ''}`}
                    >
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          role="menuitem"
                          onClick={async () => {
                            setAccountMenuOpen(false);
                            if (!isActiveLocal) {
                              try {
                                await switchLocalVault(prof.vaultId);
                              } catch (err) {
                                const msg = err instanceof Error ? err.message : String(err);
                                showToast({ label: prof.displayName, text: msg, kind: 'warning' });
                                setPendingLocalAuthTarget({ kind: 'open_local', path: prof.targetPath });
                                startAddingAccount();
                              }
                            }
                          }}
                          className={`flex-1 min-w-0 flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg focus-visible:bg-[var(--bg-hover)] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[var(--accent-primary)] text-left cursor-pointer ${
                            isActiveLocal ? '' : 'hover:bg-[var(--bg-hover)]'
                          }`}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5">
                              <HardDrive size={11} className="text-[var(--accent-primary)] shrink-0" />
                              <span className="font-medium text-[var(--text-primary)] truncate">
                                {prof.displayName}
                              </span>
                              <span className="px-1 py-0.2 rounded bg-[var(--accent-soft)] text-[var(--accent-primary)] text-[9px] font-medium shrink-0">
                                {dict.localVault.localBadge}
                              </span>
                            </div>
                            <div
                              title={prof.targetPath}
                              className="text-[10px] font-mono-tabular text-[var(--text-secondary)] truncate mt-0.5"
                            >
                              {prof.targetPath}
                            </div>
                          </div>
                          {isActiveLocal && <Check size={13} className="text-[var(--accent-primary)] shrink-0" />}
                        </button>
                        <button
                          type="button"
                          title={dict.localVault.removeFromListTitle}
                          aria-label={dict.localVault.removeFromListTitle}
                          onClick={(e) => {
                            e.stopPropagation();
                            setConfirmRemoveKey((cur) => (cur === rowKey ? null : rowKey));
                          }}
                          className="mr-1.5 p-1.5 rounded-md text-[var(--text-muted)] opacity-60 group-hover:opacity-100 focus-visible:opacity-100 hover:opacity-100 hover:bg-[var(--status-danger)]/10 hover:text-[var(--status-danger)] cursor-pointer shrink-0 transition-colors"
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                      {isConfirming && (
                        <div className="mx-1.5 mb-1.5 p-2 rounded-lg bg-[var(--status-danger)]/8 border border-[var(--status-danger)]/25 flex flex-col gap-1.5">
                          <p className="text-[11px] text-[var(--status-danger)] leading-snug">
                            {fmt(dict.localVault.removeFromListConfirm, { name: prof.displayName })}
                          </p>
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              type="button"
                              disabled={isRemoving}
                              onClick={() => setConfirmRemoveKey(null)}
                              className="px-2 py-0.5 rounded-md border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-[11px] text-[var(--text-secondary)] cursor-pointer disabled:opacity-50"
                            >
                              {dict.common.cancel}
                            </button>
                            <button
                              type="button"
                              disabled={isRemoving}
                              onClick={async () => {
                                setRemovingKey(rowKey);
                                try {
                                  await removeLocalProfile(prof.vaultId);
                                  showToast({
                                    label: prof.displayName,
                                    text: dict.localVault.removeFromRecentBtn,
                                    kind: 'info',
                                  });
                                  if (isActiveLocal) {
                                    setAccountMenuOpen(false);
                                  }
                                } catch (err) {
                                  showToast({
                                    label: prof.displayName,
                                    text: err instanceof Error ? err.message : String(err),
                                    kind: 'warning',
                                  });
                                } finally {
                                  setRemovingKey(null);
                                  setConfirmRemoveKey(null);
                                }
                              }}
                              className="px-2 py-0.5 rounded-md bg-[var(--status-danger)] hover:opacity-90 text-[11px] font-medium text-white cursor-pointer disabled:opacity-50"
                            >
                              {dict.common.confirm}
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
                {savedAccounts.map((acct) => {
                  const isActiveCloud = !localMode && acct.isActive;
                  const rowKey = `cloud:${acct.id}`;
                  const isConfirming = confirmRemoveKey === rowKey;
                  const isRemoving = removingKey === rowKey;
                  return (
                    <div
                      key={rowKey}
                      className={`group rounded-lg ${isActiveCloud ? 'bg-[var(--bg-selected)]/65' : ''}`}
                    >
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          role="menuitem"
                          onClick={async () => {
                            setAccountMenuOpen(false);
                            if (!isActiveCloud) {
                              try {
                                await switchAccount(acct.id);
                              } catch (err) {
                                showToast({
                                  label: acct.email,
                                  text: err instanceof Error ? err.message : String(err),
                                  kind: 'warning',
                                });
                              }
                            }
                          }}
                          className={`flex-1 min-w-0 flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg focus-visible:bg-[var(--bg-hover)] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[var(--accent-primary)] text-left cursor-pointer ${
                            isActiveCloud ? '' : 'hover:bg-[var(--bg-hover)]'
                          }`}
                        >
                          <div className="min-w-0 flex-1">
                            <div className="flex items-center gap-1.5">
                              <Cloud size={11} className="text-[var(--text-secondary)] shrink-0" />
                              <span className="font-medium text-[var(--text-primary)] truncate">
                                {acct.email}
                              </span>
                            </div>
                            <div className="text-[10px] text-[var(--text-secondary)] truncate mt-0.5">
                              {acct.serverUrl}
                            </div>
                          </div>
                          {isActiveCloud && <Check size={13} className="text-[var(--accent-primary)] shrink-0" />}
                        </button>
                        <button
                          type="button"
                          title={dict.settings.removeAccountBtn}
                          aria-label={dict.settings.removeAccountBtn}
                          onClick={(e) => {
                            e.stopPropagation();
                            setConfirmRemoveKey((cur) => (cur === rowKey ? null : rowKey));
                          }}
                          className="mr-1.5 p-1.5 rounded-md text-[var(--text-muted)] opacity-60 group-hover:opacity-100 focus-visible:opacity-100 hover:opacity-100 hover:bg-[var(--status-danger)]/10 hover:text-[var(--status-danger)] cursor-pointer shrink-0 transition-colors"
                        >
                          <Trash2 size={12} />
                        </button>
                      </div>
                      {isConfirming && (
                        <div className="mx-1.5 mb-1.5 p-2 rounded-lg bg-[var(--status-danger)]/8 border border-[var(--status-danger)]/25 flex flex-col gap-1.5">
                          <p className="text-[11px] text-[var(--status-danger)] leading-snug">
                            {fmt(dict.settings.removeAccountConfirm, { email: acct.email })}
                          </p>
                          <div className="flex items-center justify-end gap-1.5">
                            <button
                              type="button"
                              disabled={isRemoving}
                              onClick={() => setConfirmRemoveKey(null)}
                              className="px-2 py-0.5 rounded-md border border-[var(--border-strong)] hover:bg-[var(--bg-hover)] text-[11px] text-[var(--text-secondary)] cursor-pointer disabled:opacity-50"
                            >
                              {dict.common.cancel}
                            </button>
                            <button
                              type="button"
                              disabled={isRemoving}
                              onClick={async () => {
                                setRemovingKey(rowKey);
                                try {
                                  await removeAccount(acct.id, true);
                                  showToast({
                                    label: acct.email,
                                    text: dict.settings.accountRemovedToast,
                                    kind: 'info',
                                  });
                                  if (isActiveCloud) {
                                    setAccountMenuOpen(false);
                                  }
                                } catch (err) {
                                  showToast({
                                    label: acct.email,
                                    text: err instanceof Error ? err.message : String(err),
                                    kind: 'warning',
                                  });
                                } finally {
                                  setRemovingKey(null);
                                  setConfirmRemoveKey(null);
                                }
                              }}
                              className="px-2 py-0.5 rounded-md bg-[var(--status-danger)] hover:opacity-90 text-[11px] font-medium text-white cursor-pointer disabled:opacity-50"
                            >
                              {dict.common.confirm}
                            </button>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
                <div className="my-1 border-t border-[var(--border-subtle)]" />
                <button
                  type="button"
                  role="menuitem"
                  onClick={() => {
                    setAccountMenuOpen(false);
                    startAddingAccount();
                  }}
                  className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg hover:bg-[var(--bg-hover)] focus-visible:bg-[var(--bg-hover)] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-[var(--accent-primary)] text-[var(--accent-primary)] font-medium cursor-pointer"
                >
                  <UserPlus size={13} />
                  {dict.sidebar.addAccount}
                </button>
              </div>
            </div>
          )}

          {/* Vault Switcher */}
          <button
            type="button"
            popoverTarget={vaultPopoverId}
            style={{ anchorName: vaultAnchorName } as React.CSSProperties}
            className="w-full flex items-center justify-between gap-2 px-2.5 py-2 rounded-lg bg-[var(--bg-elevated)]/80 hover:bg-[var(--bg-elevated)] border border-[var(--border-subtle)] text-left transition-colors cursor-pointer"
          >
            <span className="flex items-center gap-2 min-w-0">
              <span
                className="w-5 h-5 rounded-md flex items-center justify-center text-white shrink-0"
                style={{ backgroundColor: currentVault?.color ?? 'var(--accent-primary)' }}
              >
                {currentVault?.isOrganization ? <Building2 size={12} /> : <FolderLock size={12} />}
              </span>
              <span className="text-[13px] font-medium text-[var(--text-primary)] truncate">
                {currentVault ? currentVault.name : dict.sidebar.allVaults}
              </span>
            </span>
            <ChevronsUpDown size={14} className="text-[var(--text-muted)] shrink-0" />
          </button>

          <div
            ref={vaultPopoverRef}
            id={vaultPopoverId}
            popover="auto"
            style={{ positionAnchor: vaultAnchorName } as React.CSSProperties}
            className="ks-popover ks-anchored-popover w-[248px]"
          >
            <div className="p-1.5 flex flex-col gap-0.5 text-xs">
              <button
                type="button"
                onClick={() => {
                  setActiveVault(null);
                  vaultPopoverRef.current?.hidePopover?.();
                }}
                className="w-full flex items-center justify-between px-2.5 py-2 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--text-primary)] cursor-pointer"
              >
                <span className="flex items-center gap-2 font-medium">
                  <Layers size={14} className="text-[var(--accent-primary)]" />
                  {dict.sidebar.allVaults}
                </span>
                <span className="flex items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
                  {totalCount}
                  {activeVaultId === null && <Check size={13} className="text-[var(--accent-primary)]" />}
                </span>
              </button>

              <div className="my-1 border-t border-[var(--border-subtle)]" />

              {vaults.map((vault) => (
                <div
                  key={vault.id}
                  className="group flex items-center justify-between rounded-lg hover:bg-[var(--bg-hover)] pr-1"
                >
                  <button
                    type="button"
                    onClick={() => {
                      setActiveVault(vault.id);
                      vaultPopoverRef.current?.hidePopover?.();
                    }}
                    className="flex-1 flex items-center justify-between px-2.5 py-2 text-left cursor-pointer min-w-0"
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      <span
                        className="w-2.5 h-2.5 rounded-full shrink-0"
                        style={{ backgroundColor: vault.color }}
                      />
                      <span className="truncate font-medium text-[var(--text-primary)]">{vault.name}</span>
                      {vault.travelSafe && (
                        <span
                          title={dict.sidebar.travelSafeBadge}
                          className="px-1 py-0.2 rounded bg-emerald-500/12 text-emerald-600 dark:text-emerald-400 text-[9px] font-medium shrink-0"
                        >
                          <Plane size={10} />
                        </span>
                      )}
                      {vault.isOrganization && (
                        <span className="px-1.5 py-0.2 rounded bg-sky-500/12 text-sky-600 dark:text-sky-400 text-[9px] font-medium shrink-0">
                          {dict.sidebar.orgCollection}
                        </span>
                      )}
                    </span>
                    <span className="flex items-center gap-1 text-[11px] text-[var(--text-muted)] ml-2">
                      {vault.itemCount}
                      {activeVaultId === vault.id && (
                        <Check size={13} className="text-[var(--accent-primary)]" />
                      )}
                    </span>
                  </button>
                  {!vault.isOrganization && (
                    <div className="ks-row-reveal flex items-center gap-0.5">
                      <button
                        type="button"
                        title={vault.isDefault ? dict.vaultModal.editTitle : dict.vaultModal.renameTitle}
                        aria-label={`${vault.isDefault ? dict.vaultModal.editTitle : dict.vaultModal.renameTitle}: ${vault.name}`}
                        onClick={() => {
                          vaultPopoverRef.current?.hidePopover?.();
                          setVaultModal({ mode: 'rename', vaultId: vault.id, initialName: vault.name });
                        }}
                        className="p-1 rounded hover:bg-[var(--bg-selected)] text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
                      >
                        {vault.isDefault ? <SlidersHorizontal size={11} /> : <Pencil size={11} />}
                      </button>
                      {!vault.isDefault && (
                        <button
                          type="button"
                          aria-label={vault.name}
                          onClick={() => {
                            vaultPopoverRef.current?.hidePopover?.();
                            if (activeVaultId === vault.id) setActiveVault(null);
                            void deleteVault(vault.id, getFilter());
                            showToast({
                              label: 'Vault',
                              text: fmt(dict.sidebar.vaultDeletedToast, { name: vault.name }),
                              kind: 'info',
                            });
                          }}
                          className="p-1 rounded hover:bg-[var(--status-danger)]/15 text-[var(--text-muted)] hover:text-[var(--status-danger)] cursor-pointer"
                        >
                          <Trash2 size={11} />
                        </button>
                      )}
                    </div>
                  )}
                </div>
              ))}

              <div className="my-1 border-t border-[var(--border-subtle)]" />

              <button
                type="button"
                onClick={() => {
                  vaultPopoverRef.current?.hidePopover?.();
                  setVaultModal({ mode: 'create' });
                }}
                className="w-full flex items-center gap-2 px-2.5 py-2 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--accent-primary)] font-medium cursor-pointer"
              >
                <Plus size={14} />
                {dict.sidebar.newVault}
              </button>
            </div>
          </div>

          {travelMode && (
            <button
              type="button"
              onClick={() => setSettingsOpen(true)}
              className="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-amber-500/12 border border-amber-500/30 text-amber-600 dark:text-amber-400 text-xs font-medium cursor-pointer"
            >
              <span className="flex items-center gap-1.5 truncate">
                <Plane size={12} className="shrink-0" />
                <span className="truncate">{dict.sidebar.travelModeActive}</span>
              </span>
            </button>
          )}

          {localMode && local?.syncState === 'conflict_copies_found' && (
            <button
              type="button"
              onClick={() => setConflictCopiesModalOpen(true)}
              className="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-amber-500/12 border border-amber-500/35 text-amber-700 dark:text-amber-300 text-xs font-medium cursor-pointer"
            >
              <span className="truncate">
                {fmt(dict.localVault.syncStateConflictCopies, { count: local.conflictCopyCount || 1 })}
              </span>
            </button>
          )}

          {localMode && local?.syncState === 'needs_password' && (
            <button
              type="button"
              onClick={() => setNeedsPasswordModalOpen(true)}
              className="w-full flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg bg-[var(--status-danger)]/12 border border-[var(--status-danger)]/35 text-[var(--status-danger)] text-xs font-medium cursor-pointer"
            >
              <span className="truncate">{dict.localVault.syncStateNeedsPassword}</span>
            </button>
          )}
        </div>
      </div>

      {/* Scrollable Navigation Sections */}
      <div className="flex-1 overflow-y-auto ks-scroll px-2.5 py-1 flex flex-col gap-3.5">
        <div className="flex flex-col gap-0.5">
          <button
            type="button"
            onClick={setViewAll}
            className={navItemClass(activeView === 'all')}
          >
            <span className="flex items-center gap-2">
              <Layers size={14} />
              {dict.sidebar.allItems}
            </span>
            <span className="font-mono-tabular text-[11px] text-[var(--text-muted)]">{totalCount}</span>
          </button>

          <button
            type="button"
            onClick={setViewFavorites}
            className={navItemClass(activeView === 'favorites')}
          >
            <span className="flex items-center gap-2">
              <Star size={14} className="text-amber-500" />
              {dict.sidebar.favorites}
            </span>
            <span className="font-mono-tabular text-[11px] text-[var(--text-muted)]">{favoriteCount}</span>
          </button>

          <button
            type="button"
            onClick={setViewPasskeys}
            className={navItemClass(activeView === 'passkeys')}
          >
            <span className="flex items-center gap-2">
              <Fingerprint size={14} className="text-sky-500" />
              {dict.sidebar.passkeys}
            </span>
            <span className="font-mono-tabular text-[11px] text-[var(--text-muted)]">{passkeyCount}</span>
          </button>

          <button
            type="button"
            onClick={setViewWatchtower}
            className={navItemClass(activeView === 'watchtower')}
          >
            <span className="flex items-center gap-2">
              <ShieldAlert size={14} className={riskCount > 0 ? 'text-[var(--status-warning)]' : ''} />
              {dict.sidebar.watchtower}
            </span>
            {riskCount > 0 && (
              <span
                className={`font-mono-tabular text-[10px] font-semibold px-1.5 py-0.5 rounded-full ${
                  highRiskCount > 0
                    ? 'bg-[var(--status-danger)]/15 text-[var(--status-danger)]'
                    : 'bg-[var(--status-warning)]/15 text-[var(--status-warning)]'
                }`}
              >
                {riskCount}
              </span>
            )}
          </button>

          {!localMode && (
            <button
              type="button"
              onClick={setViewSend}
              className={navItemClass(activeView === 'send')}
            >
              <span className="flex items-center gap-2">
                <Send size={14} className="text-[var(--accent-primary)]" />
                {dict.sidebar.send}
              </span>
              <span className="font-mono-tabular text-[11px] text-[var(--text-muted)]">{sendCount}</span>
            </button>
          )}
        </div>

        {/* Categories */}
        <div>
          <div className="px-2.5 mb-1 text-[11.5px] font-semibold text-[var(--text-muted)]">
            {dict.sidebar.categories}
          </div>
          <div className="flex flex-col gap-0.5">
            {primaryTemplates.map(renderCategoryRow)}
          </div>

          {hiddenTemplates.length > 0 && (
            <>
              <button
                type="button"
                onClick={() => setMoreCategoriesOpen((v) => !v)}
                className="mt-1 w-full flex items-center justify-between px-2.5 py-1.5 rounded-lg text-xs font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)] hover:bg-[var(--bg-hover)] cursor-pointer"
              >
                <span className="flex items-center gap-1">
                  {moreCategoriesOpen ? <ChevronDown size={13} /> : <ChevronRight size={13} />}
                  {fmt(dict.sidebar.moreCategories, { count: hiddenTemplates.length })}
                </span>
              </button>

              {moreCategoriesOpen && (
                <div className="mt-0.5 flex flex-col gap-0.5">
                  {hiddenTemplates.map(renderCategoryRow)}
                </div>
              )}
            </>
          )}
        </div>

        {/* Tags */}
        {tagCounts.length > 0 && (
          <div>
            <div className="px-2.5 mb-1.5 text-[11.5px] font-semibold text-[var(--text-muted)]">
              {dict.sidebar.tags}
            </div>
            <div className="px-1.5 flex flex-wrap gap-1.5">
              {tagCounts.map(({ tag, count }) => {
                const isSelected = activeView === 'tag' && activeTag === tag;
                return (
                  <button
                    key={tag}
                    type="button"
                    onClick={() => setViewTag(tag)}
                    className={`inline-flex items-center gap-1 px-2.5 py-0.5 rounded-md text-xs font-medium border transition-colors cursor-pointer ${
                      isSelected
                        ? 'bg-[var(--accent-primary)] text-white border-[var(--accent-primary)]'
                        : 'bg-[var(--bg-elevated)]/75 text-[var(--text-secondary)] border-[var(--border-subtle)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]'
                    }`}
                  >
                    <Hash size={11} />
                    {tag}
                    <span className={`font-mono-tabular text-[11px] ${isSelected ? 'text-white/80' : 'text-[var(--text-muted)]'}`}>
                      {count}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* Archive & Trash */}
        <div className="pt-1 border-t border-[var(--border-subtle)] flex flex-col gap-0.5">
          <button
            type="button"
            onClick={setViewArchived}
            className={navItemClass(activeView === 'archived')}
          >
            <span className="flex items-center gap-2">
              <Archive size={15} />
              {dict.sidebar.archived}
            </span>
            <span className="font-mono-tabular text-xs text-[var(--text-muted)]">{archivedCount}</span>
          </button>

          <button
            type="button"
            onClick={setViewTrash}
            className={navItemClass(activeView === 'trash')}
          >
            <span className="flex items-center gap-2">
              <Trash2 size={15} />
              {dict.sidebar.trash}
            </span>
            <span className="font-mono-tabular text-xs text-[var(--text-muted)]">{trashCount}</span>
          </button>
        </div>
      </div>

      {/* Footer Status Bar */}
      <div
        className={`px-2.5 py-2 border-t border-[var(--border-subtle)] flex items-center justify-between gap-1 shrink-0 ${
          vibrancyEnabled && isMacDesktop ? 'bg-transparent' : 'bg-[var(--bg-sidebar)]'
        }`}
      >
        <button
          type="button"
          onClick={() => void lock('manual')}
          title={`${dict.sidebar.lock} (${formatShortcutMac(shortcuts.lockVault)})`}
          className="inline-flex items-center gap-1.5 px-2 py-1.5 rounded-lg hover:bg-[var(--bg-hover)] text-[12.5px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Lock size={13} className="shrink-0" />
          <span>{dict.sidebar.lock}</span>
        </button>

        <button
          type="button"
          onClick={() => {
            if (localMode && local?.syncState === 'conflict_copies_found') {
              setConflictCopiesModalOpen(true);
            } else if (localMode && local?.syncState === 'needs_password') {
              setNeedsPasswordModalOpen(true);
            } else {
              void syncNow(getFilter());
            }
          }}
          title={
            localMode
              ? `${local?.targetPath ?? ''}\n${dict.settings.syncNowBtn} (${formatShortcutMac(shortcuts.syncVault)})`
              : syncStatus.message
                ? `${dict.settings.syncNowBtn} (${formatShortcutMac(shortcuts.syncVault)})\n${syncStatus.message}`
                : `${dict.settings.syncNowBtn} (${formatShortcutMac(shortcuts.syncVault)})`
          }
          className="inline-flex items-center justify-center gap-1 px-1.5 py-1.5 rounded-lg hover:bg-[var(--bg-hover)] text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer min-w-0 flex-1"
        >
          {localMode ? (
            <>
              <span
                className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                  local?.syncState === 'needs_password'
                    ? 'bg-[var(--status-danger)]'
                    : local?.syncState === 'target_unavailable' ||
                        local?.syncState === 'conflict_copies_found' ||
                        local?.syncState === 'pending'
                      ? 'bg-[var(--status-warning)]'
                      : 'bg-[var(--status-success)]'
                }`}
              />
              {syncStatus.state === 'syncing' ? (
                <RefreshCw
                  size={12}
                  className="shrink-0 animate-spin text-[var(--accent-primary)]"
                />
              ) : (
                <HardDrive size={12} className="shrink-0" />
              )}
              <span
                className={`truncate ${
                  local?.syncState === 'needs_password'
                    ? 'text-[var(--status-danger)] font-medium'
                    : local?.syncState === 'conflict_copies_found'
                      ? 'text-[var(--status-warning)] font-medium'
                      : ''
                }`}
              >
                {clipboardCountdown
                  ? fmt(dict.sidebar.clipboardCountdown, { secs: clipboardCountdown.remainingSeconds })
                  : local?.syncState === 'needs_password'
                    ? dict.localVault.syncStateNeedsPassword
                    : local?.syncState === 'conflict_copies_found'
                      ? fmt(dict.localVault.syncStateConflictCopies, {
                          count: local.conflictCopyCount || 1,
                        })
                      : local?.syncState === 'target_unavailable'
                        ? dict.localVault.syncStateTargetUnavailable
                        : local?.syncState === 'pending'
                          ? dict.localVault.syncStatePending
                          : local?.lastPushedAt
                            ? fmt(dict.localVault.savedRelativePrefix, {
                                time: formatRelativeTime(local.lastPushedAt),
                              })
                            : dict.localVault.syncStateSynced}
              </span>
            </>
          ) : (
            <>
              <span
                className={`w-1.5 h-1.5 rounded-full shrink-0 ${
                  syncStatus.state === 'error'
                    ? 'bg-[var(--status-danger)]'
                    : syncStatus.state === 'offline'
                      ? 'bg-[var(--status-warning)]'
                      : syncStatus.pendingCount > 0
                        ? `bg-[var(--status-warning)] ${syncStatus.state === 'syncing' ? 'animate-pulse' : ''}`
                        : syncMode === 'manual'
                          ? 'bg-[var(--text-muted)]/60'
                          : 'bg-[var(--status-success)]'
                }`}
              />
              <RefreshCw
                size={12}
                className={`shrink-0 ${syncStatus.state === 'syncing' ? 'animate-spin text-[var(--accent-primary)]' : ''}`}
              />
              <span className="truncate">
                {clipboardCountdown
                  ? fmt(dict.sidebar.clipboardCountdown, { secs: clipboardCountdown.remainingSeconds })
                  : syncStatus.state === 'syncing'
                    ? dict.sidebar.syncing
                    : syncStatus.pendingCount > 0
                      ? fmt(dict.sidebar.pendingSync, { count: syncStatus.pendingCount })
                      : formatRelativeTime(syncStatus.lastSyncAt)}
              </span>
            </>
          )}
        </button>

        <div className="flex items-center gap-0.5 shrink-0">
          <button
            type="button"
            onClick={() => setSettingsOpen(true)}
            title={`${dict.sidebar.settingsTooltip} (${formatShortcutMac(shortcuts.openSettings)})`}
            aria-label={dict.sidebar.settingsTooltip}
            className="p-2 rounded-lg hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <Settings size={15} />
          </button>
        </div>
      </div>
    </aside>
  );
}
