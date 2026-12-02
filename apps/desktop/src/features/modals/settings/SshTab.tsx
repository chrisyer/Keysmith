import { AlertTriangle, Check, Copy, Fingerprint, GitCommitHorizontal, KeyRound, RefreshCw, Trash2 } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useI18n } from '../../../i18n';
import { tauriClient } from '../../../services/tauriClient';
import { useSessionStore } from '../../../stores/sessionStore';
import { useUiStore } from '../../../stores/uiStore';
import type { GitSshSigningStatus, SshAgentStatus, SshApprovalPolicy } from '../../../types/domain';
import type { SettingsPlatformInfo } from './types';

interface SshTabProps {
  platform: SettingsPlatformInfo;
}

export function SshTab({ platform }: SshTabProps) {
  const { dict, fmt } = useI18n();
  const showToast = useUiStore((s) => s.showToast);

  const appSettings = useSessionStore((s) => s.appSettings);
  const sshBiometricConfirm = useSessionStore((s) => Boolean(s.sshBiometricConfirm));
  const updatePreferences = useSessionStore((s) => s.updatePreferences);
  const updateAppSettings = useSessionStore((s) => s.updateAppSettings);

  const { isWindowsOs, isLinuxOs } = platform;
  const defaultSshSocketPath = isLinuxOs
    ? '$HOME/.local/share/dev.keysmith.desktop/ssh-agent.sock'
    : isWindowsOs
      ? '\\\\.\\pipe\\keysmith-ssh-agent'
      : '~/Library/Application Support/dev.keysmith.desktop/ssh-agent.sock';

  const [sshStatus, setSshStatus] = useState<SshAgentStatus | null>(null);
  const [sshBusy, setSshBusy] = useState(false);
  const [sshFixBusy, setSshFixBusy] = useState(false);
  const [copiedSshSocket, setCopiedSshSocket] = useState(false);
  const [copiedSshSnippet, setCopiedSshSnippet] = useState(false);
  const [gitSigningStatus, setGitSigningStatus] = useState<GitSshSigningStatus | null>(null);
  const [selectedGitKeyId, setSelectedGitKeyId] = useState('');
  const [gitSignTags, setGitSignTags] = useState(false);
  const [gitSigningBusy, setGitSigningBusy] = useState(false);
  const [copiedGitCmd, setCopiedGitCmd] = useState(false);
  const [copiedGitPubKey, setCopiedGitPubKey] = useState(false);

  const effectiveSshSocketPath = sshStatus?.socketPath ?? defaultSshSocketPath;
  const sshBioTitle = isWindowsOs
    ? dict.settings.sshSection.bioTitleWindows
    : isLinuxOs
      ? dict.settings.sshSection.bioTitleLinux
      : dict.settings.sshSection.bioTitleMac;
  const sshBioDesc = isWindowsOs
    ? dict.settings.sshSection.bioDescWindows
    : isLinuxOs
      ? dict.settings.sshSection.bioDescLinux
      : dict.settings.sshSection.bioDescMac;

  useEffect(() => {
    let active = true;
    void tauriClient
      .sshAgentGetStatus()
      .then((res) => {
        if (active) setSshStatus(res);
      })
      .catch(() => {
        if (active) setSshStatus(null);
      });
    void tauriClient
      .sshGitGetSigningStatus()
      .then((res) => {
        if (!active) return;
        setGitSigningStatus(res);
        setGitSignTags(res.tagGpgsign);
        setSelectedGitKeyId((prev) => {
          if (res.matchedKeyId && res.availableKeys.some((k) => k.itemId === res.matchedKeyId)) {
            return res.matchedKeyId;
          }
          if (prev && res.availableKeys.some((k) => k.itemId === prev)) {
            return prev;
          }
          return res.availableKeys[0]?.itemId ?? '';
        });
      })
      .catch(() => {
        if (active) setGitSigningStatus(null);
      });
    return () => {
      active = false;
    };
  }, [appSettings.sshAgentEnabled, sshBiometricConfirm]);

  return (
              <div className="flex flex-col gap-3.5 text-[13px]">
                {/* 1. SSH Agent Service Toggle + Live Status + Socket Path */}
                <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3">
                  <label className="flex items-start justify-between gap-4 cursor-pointer">
                    <div className="flex items-start gap-2.5 min-w-0">
                      <KeyRound size={16} className="text-[var(--accent-primary)] shrink-0 mt-0.5" />
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-[var(--text-primary)]">
                            {dict.settings.sshSection.serviceTitle}
                          </span>
                          <span
                            className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium ${
                              (appSettings.sshAgentEnabled ?? false)
                                ? 'bg-[var(--status-success)]/12 text-[var(--status-success)]'
                                : 'bg-[var(--bg-detail)] text-[var(--text-muted)] border border-[var(--border-subtle)]'
                            }`}
                          >
                            <span
                              className={`w-1.5 h-1.5 rounded-full ${
                                (appSettings.sshAgentEnabled ?? false)
                                  ? 'bg-[var(--status-success)]'
                                  : 'bg-[var(--text-muted)]'
                              }`}
                            />
                            {(appSettings.sshAgentEnabled ?? false)
                              ? fmt(dict.settings.sshSection.statusActive, {
                                  count: sshStatus?.loadedKeyCount ?? 0,
                                })
                              : dict.settings.sshSection.statusDisabled}
                          </span>
                        </div>
                        <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                          {dict.settings.sshSection.serviceDesc}
                        </p>
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      checked={appSettings.sshAgentEnabled ?? false}
                      onChange={async (e) => {
                        const next = e.target.checked;
                        await updateAppSettings({ sshAgentEnabled: next });
                        const fresh = await tauriClient.sshAgentGetStatus().catch(() => null);
                        if (fresh) setSshStatus(fresh);
                      }}
                      className="ks-checkbox shrink-0 mt-0.5"
                      aria-label={dict.settings.sshSection.serviceTitle}
                    />
                  </label>

                  {(appSettings.sshAgentEnabled ?? false) && (
                    <div className="pt-2.5 border-t border-[var(--border-subtle)] flex flex-col gap-1.5">
                      <span className="text-xs text-[var(--text-secondary)]">
                        {dict.settings.sshSection.socketLabel}
                      </span>
                      <div className="flex items-start gap-1.5 min-w-0">
                        <code
                          title={effectiveSshSocketPath}
                          className="flex-1 min-w-0 font-mono-tabular text-[11px] leading-snug px-2.5 py-1.5 rounded bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-[var(--text-primary)] break-all select-all"
                        >
                          {effectiveSshSocketPath}
                        </code>
                        <button
                          type="button"
                          onClick={() => {
                            void tauriClient.clipboardCopySecret(
                              effectiveSshSocketPath,
                              dict.settings.sshSection.socketLabel,
                              false,
                            );
                            setCopiedSshSocket(true);
                            setTimeout(() => setCopiedSshSocket(false), 1500);
                          }}
                          aria-label={dict.common.copy}
                          className="p-1.5 rounded-md hover:bg-[var(--bg-hover)] text-[var(--text-secondary)] cursor-pointer shrink-0"
                        >
                          {copiedSshSocket ? (
                            <Check size={13} className="text-[var(--status-success)]" />
                          ) : (
                            <Copy size={13} />
                          )}
                        </button>
                      </div>
                    </div>
                  )}
                </div>

                {/* 2. Biometric Sign Approval + Nested Cache Policy */}
                {(appSettings.sshAgentEnabled ?? false) && (
                  <div className="rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] overflow-hidden">
                    <label className="p-4 flex items-start justify-between gap-4 cursor-pointer">
                      <div className="flex items-start gap-2.5 min-w-0">
                        <Fingerprint size={16} className="text-[var(--accent-primary)] shrink-0 mt-0.5" />
                        <div className="min-w-0">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-sm font-semibold text-[var(--text-primary)]">
                              {sshBioTitle}
                            </span>
                            <span
                              className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium ${
                                sshBiometricConfirm
                                  ? 'bg-[var(--status-success)]/12 text-[var(--status-success)]'
                                  : 'bg-[var(--bg-detail)] text-[var(--text-muted)] border border-[var(--border-subtle)]'
                              }`}
                            >
                              <span
                                className={`w-1.5 h-1.5 rounded-full ${
                                  sshBiometricConfirm ? 'bg-[var(--status-success)]' : 'bg-[var(--text-muted)]'
                                }`}
                              />
                              {sshBiometricConfirm
                                ? dict.settings.sshSection.bioStatusOn
                                : dict.settings.sshSection.bioStatusOff}
                            </span>
                          </div>
                          <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                            {sshBioDesc}
                          </p>
                        </div>
                      </div>
                      <input
                        type="checkbox"
                        checked={sshBiometricConfirm}
                        onChange={(e) => void updatePreferences({ sshBiometricConfirm: e.target.checked })}
                        className="ks-checkbox shrink-0 mt-0.5"
                        aria-label={sshBioTitle}
                      />
                    </label>

                    {sshBiometricConfirm && (
                      <label className="flex items-center justify-between gap-4 pl-10 pr-4 py-3 border-t border-[var(--border-subtle)] bg-[var(--bg-detail)]/40">
                        <span className="text-xs font-medium text-[var(--text-primary)]">
                          {dict.settings.sshSection.approvalPolicyLabel}
                        </span>
                        <select
                          value={appSettings.sshApprovalPolicy ?? '60s'}
                          onChange={(e) =>
                            void updateAppSettings({
                              sshApprovalPolicy: e.target.value as SshApprovalPolicy,
                            })
                          }
                          className="ks-select min-w-[172px] shrink-0"
                        >
                          <option value="always">{dict.settings.sshSection.approvalAlways}</option>
                          <option value="60s">{dict.settings.sshSection.approval60s}</option>
                          <option value="until_lock">{dict.settings.sshSection.approvalUntilLock}</option>
                        </select>
                      </label>
                    )}
                  </div>
                )}

                {/* 3. One-Click ~/.ssh/config Setup */}
                {((appSettings.sshAgentEnabled ?? false) || sshStatus?.sshConfigConfigured) && (
                <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3">
                  <div className="flex items-start justify-between gap-3">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2">
                        <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                          {dict.settings.sshSection.configTitle}
                        </h2>
                        <span
                          className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium ${
                            sshStatus?.sshConfigConfigured
                              ? 'bg-[var(--status-success)]/12 text-[var(--status-success)]'
                              : 'bg-[var(--status-warning)]/12 text-[var(--status-warning)]'
                          }`}
                        >
                          <span
                            className={`w-1.5 h-1.5 rounded-full ${
                              sshStatus?.sshConfigConfigured
                                ? 'bg-[var(--status-success)]'
                                : 'bg-[var(--status-warning)]'
                            }`}
                          />
                          {sshStatus?.sshConfigConfigured
                            ? dict.settings.sshSection.configStatusConfigured
                            : dict.settings.sshSection.configStatusUnconfigured}
                        </span>
                      </div>
                      <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                        {dict.settings.sshSection.configDesc}
                      </p>
                    </div>
                  </div>

                  {sshStatus?.sshConfigConflictAgent && (
                    <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/30 flex flex-col gap-2.5 text-xs text-amber-700 dark:text-amber-300 leading-relaxed">
                      <div className="flex items-start gap-2">
                        <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                        <span className="break-all">
                          {fmt(dict.settings.sshSection.configConflictWarning, {
                            agent: sshStatus.sshConfigConflictAgent,
                          })}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 pl-5">
                        <button
                          type="button"
                          disabled={sshFixBusy || sshBusy}
                          onClick={async () => {
                            setSshFixBusy(true);
                            try {
                              if (!appSettings.sshAgentEnabled) {
                                await updateAppSettings({ sshAgentEnabled: true });
                              }
                              const res = await tauriClient.sshAgentFixSshConfigConflict();
                              setSshStatus(res.status);
                              showToast({
                                label: dict.settings.tabs.ssh,
                                text: fmt(dict.settings.sshSection.fixedConflictToast, {
                                  backupPath: res.backupPath ?? sshStatus.sshConfigPath,
                                }),
                                kind: 'info',
                              });
                            } catch (err) {
                              showToast({
                                label: dict.settings.tabs.ssh,
                                text: err instanceof Error ? err.message : String(err),
                                kind: 'warning',
                              });
                            } finally {
                              setSshFixBusy(false);
                            }
                          }}
                          className="min-h-[30px] inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-amber-600 hover:bg-amber-700 disabled:opacity-50 text-white text-xs font-medium cursor-pointer"
                        >
                          <RefreshCw size={12} className={sshFixBusy ? 'animate-spin' : ''} />
                          {dict.settings.sshSection.fixConflictBtn}
                        </button>
                      </div>
                    </div>
                  )}

                  <pre className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] font-mono-tabular text-[11.5px] leading-relaxed text-[var(--text-primary)] overflow-x-auto whitespace-pre ks-scroll select-all">{`Host *\n  IdentityAgent "${effectiveSshSocketPath}"`}</pre>

                  <div className="flex flex-wrap items-center gap-2">
                    {!sshStatus?.sshConfigConfigured ? (
                      <button
                        type="button"
                        disabled={sshBusy}
                        onClick={async () => {
                          setSshBusy(true);
                          try {
                            if (!appSettings.sshAgentEnabled) {
                              await updateAppSettings({ sshAgentEnabled: true });
                            }
                            const next = await tauriClient.sshAgentConfigureSshConfig(true);
                            setSshStatus(next);
                            showToast({
                              label: dict.settings.tabs.ssh,
                              text: dict.settings.sshSection.configuredToast,
                              kind: 'info',
                            });
                          } catch (err) {
                            showToast({
                              label: dict.settings.tabs.ssh,
                              text: err instanceof Error ? err.message : String(err),
                              kind: 'warning',
                            });
                          } finally {
                            setSshBusy(false);
                          }
                        }}
                        className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-50 text-white text-[13px] font-medium cursor-pointer"
                      >
                        <KeyRound size={14} />
                        {dict.settings.sshSection.configureBtn}
                      </button>
                    ) : (
                      <button
                        type="button"
                        disabled={sshBusy}
                        onClick={async () => {
                          setSshBusy(true);
                          try {
                            const next = await tauriClient.sshAgentConfigureSshConfig(false);
                            setSshStatus(next);
                            showToast({
                              label: dict.settings.tabs.ssh,
                              text: dict.settings.sshSection.removedConfigToast,
                              kind: 'info',
                            });
                          } catch (err) {
                            showToast({
                              label: dict.settings.tabs.ssh,
                              text: err instanceof Error ? err.message : String(err),
                              kind: 'warning',
                            });
                          } finally {
                            setSshBusy(false);
                          }
                        }}
                        className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--status-danger)]/10 border border-[var(--border-strong)] hover:border-[var(--status-danger)]/40 text-[13px] font-medium text-[var(--text-primary)] hover:text-[var(--status-danger)] cursor-pointer"
                      >
                        <Trash2 size={14} />
                        {dict.settings.sshSection.removeConfigBtn}
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() => {
                        const snippet = `Host *\n  IdentityAgent "${effectiveSshSocketPath}"\n`;
                        void tauriClient.clipboardCopySecret(
                          snippet,
                          dict.settings.sshSection.copySnippetBtn,
                          false,
                        );
                        setCopiedSshSnippet(true);
                        setTimeout(() => setCopiedSshSnippet(false), 1500);
                        showToast({
                          label: dict.settings.tabs.ssh,
                          text: dict.settings.sshSection.copySnippetBtn,
                          kind: 'info',
                        });
                      }}
                      className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[13px] font-medium text-[var(--text-primary)] cursor-pointer"
                    >
                      {copiedSshSnippet ? (
                        <Check size={14} className="text-[var(--status-success)]" />
                      ) : (
                        <Copy size={14} />
                      )}
                      {dict.settings.sshSection.copySnippetBtn}
                    </button>
                  </div>
                </div>
                )}

                {/* 4. Git SSH Commit Signing One-Click Setup */}
                {((appSettings.sshAgentEnabled ?? false) || gitSigningStatus?.configuredWithKeysmith) && (() => {
                  const availableKeys = gitSigningStatus?.availableKeys ?? [];
                  const selectedGitKey =
                    availableKeys.find((k) => k.itemId === selectedGitKeyId) ?? availableKeys[0] ?? null;
                  const gitReady = gitSigningStatus ? gitSigningStatus.gitAvailable : true;
                  const isConfigured = Boolean(gitSigningStatus?.configuredWithKeysmith);
                  const helperProgram = gitSigningStatus?.helperProgramPath || '~/.ssh/keysmith-git-ssh-sign';
                  const previewPubKey = selectedGitKey?.publicKey.trim() ?? 'ssh-ed25519 AAAA...';
                  const gitSnippetLines = [
                    'git config --global gpg.format ssh',
                    `git config --global user.signingkey "key::${previewPubKey}"`,
                    'git config --global commit.gpgsign true',
                    ...(gitSignTags ? ['git config --global tag.gpgsign true'] : []),
                    ...(!isWindowsOs ? [`git config --global gpg.ssh.program "${helperProgram}"`] : []),
                  ];
                  const gitSnippet = gitSnippetLines.join('\n');

                  return (
                    <div className="p-4 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col gap-3">
                      <div className="flex items-start justify-between gap-3">
                        <div className="flex items-start gap-2.5 min-w-0">
                          <GitCommitHorizontal size={16} className="text-[var(--accent-primary)] shrink-0 mt-0.5" />
                          <div className="min-w-0">
                            <div className="flex flex-wrap items-center gap-2">
                              <h2 className="text-sm font-semibold text-[var(--text-primary)]">
                                {dict.settings.sshSection.gitSignTitle}
                              </h2>
                              <span
                                className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[11px] font-medium ${
                                  !gitReady
                                    ? 'bg-[var(--bg-detail)] text-[var(--text-muted)] border border-[var(--border-subtle)]'
                                    : isConfigured
                                      ? 'bg-[var(--status-success)]/12 text-[var(--status-success)]'
                                      : 'bg-[var(--status-warning)]/12 text-[var(--status-warning)]'
                                }`}
                              >
                                <span
                                  className={`w-1.5 h-1.5 rounded-full ${
                                    !gitReady
                                      ? 'bg-[var(--text-muted)]'
                                      : isConfigured
                                        ? 'bg-[var(--status-success)]'
                                        : 'bg-[var(--status-warning)]'
                                  }`}
                                />
                                {!gitReady
                                  ? dict.settings.sshSection.gitNotFound
                                  : isConfigured
                                    ? dict.settings.sshSection.gitStatusConfigured
                                    : dict.settings.sshSection.gitStatusUnconfigured}
                              </span>
                            </div>
                            <p className="text-xs text-[var(--text-secondary)] mt-1 leading-relaxed">
                              {dict.settings.sshSection.gitSignDesc}
                            </p>
                          </div>
                        </div>
                      </div>

                      {!gitReady && (
                        <div className="p-2.5 rounded-lg bg-amber-500/10 border border-amber-500/30 flex items-start gap-2 text-xs text-amber-700 dark:text-amber-300 leading-relaxed">
                          <AlertTriangle size={14} className="shrink-0 mt-0.5" />
                          <span>{dict.settings.sshSection.gitNotFoundWarning}</span>
                        </div>
                      )}

                      {availableKeys.length === 0 ? (
                        <div className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] text-xs text-[var(--text-secondary)] leading-relaxed">
                          {dict.settings.sshSection.gitNoKeysHint}
                        </div>
                      ) : (
                        <>
                          <label className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                            <span className="text-xs font-medium text-[var(--text-primary)] shrink-0">
                              {dict.settings.sshSection.gitKeySelectLabel}
                            </span>
                            <select
                              value={selectedGitKey?.itemId ?? ''}
                              onChange={(e) => setSelectedGitKeyId(e.target.value)}
                              className="ks-select min-w-[220px] max-w-full"
                            >
                              {availableKeys.map((k) => (
                                <option key={k.itemId} value={k.itemId}>
                                  {`${k.title} (${k.fingerprintSha256.slice(0, 22)}…)`}
                                </option>
                              ))}
                            </select>
                          </label>

                          <label className="flex items-center justify-between gap-3 cursor-pointer">
                            <span className="text-xs text-[var(--text-secondary)]">
                              {dict.settings.sshSection.gitSignTagsLabel}
                            </span>
                            <input
                              type="checkbox"
                              checked={gitSignTags}
                              onChange={(e) => setGitSignTags(e.target.checked)}
                              className="ks-checkbox shrink-0"
                            />
                          </label>

                          <pre className="p-3 rounded-lg bg-[var(--bg-detail)] border border-[var(--border-subtle)] font-mono-tabular text-[11px] leading-relaxed text-[var(--text-primary)] overflow-x-auto whitespace-pre ks-scroll select-all">
                            {gitSnippet}
                          </pre>

                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              disabled={gitSigningBusy || !gitReady || !selectedGitKey}
                              onClick={async () => {
                                if (!selectedGitKey) return;
                                setGitSigningBusy(true);
                                try {
                                  if (!appSettings.sshAgentEnabled) {
                                    await updateAppSettings({ sshAgentEnabled: true });
                                  }
                                  const next = await tauriClient.sshGitConfigureSigning(
                                    selectedGitKey.publicKey,
                                    gitSignTags,
                                  );
                                  setGitSigningStatus(next);
                                  showToast({
                                    label: dict.settings.tabs.ssh,
                                    text: fmt(dict.settings.sshSection.gitConfiguredToast, {
                                      title: selectedGitKey.title,
                                    }),
                                    kind: 'info',
                                  });
                                } catch (err) {
                                  showToast({
                                    label: dict.settings.tabs.ssh,
                                    text: err instanceof Error ? err.message : String(err),
                                    kind: 'warning',
                                  });
                                } finally {
                                  setGitSigningBusy(false);
                                }
                              }}
                              className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-50 text-white text-[13px] font-medium cursor-pointer"
                            >
                              <GitCommitHorizontal size={14} />
                              {isConfigured
                                ? dict.settings.sshSection.gitUpdateBtn
                                : dict.settings.sshSection.gitConfigureBtn}
                            </button>

                            {isConfigured && (
                              <button
                                type="button"
                                disabled={gitSigningBusy}
                                onClick={async () => {
                                  setGitSigningBusy(true);
                                  try {
                                    const next = await tauriClient.sshGitClearSigning();
                                    setGitSigningStatus(next);
                                    showToast({
                                      label: dict.settings.tabs.ssh,
                                      text: dict.settings.sshSection.gitRemovedToast,
                                      kind: 'info',
                                    });
                                  } catch (err) {
                                    showToast({
                                      label: dict.settings.tabs.ssh,
                                      text: err instanceof Error ? err.message : String(err),
                                      kind: 'warning',
                                    });
                                  } finally {
                                    setGitSigningBusy(false);
                                  }
                                }}
                                className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--status-danger)]/10 border border-[var(--border-strong)] hover:border-[var(--status-danger)]/40 text-[13px] font-medium text-[var(--text-primary)] hover:text-[var(--status-danger)] cursor-pointer"
                              >
                                <Trash2 size={14} />
                                {dict.settings.sshSection.gitRemoveBtn}
                              </button>
                            )}

                            <button
                              type="button"
                              onClick={() => {
                                void tauriClient.clipboardCopySecret(
                                  gitSnippet,
                                  dict.settings.sshSection.gitCopyCmdBtn,
                                  false,
                                );
                                setCopiedGitCmd(true);
                                setTimeout(() => setCopiedGitCmd(false), 1500);
                                showToast({
                                  label: dict.settings.tabs.ssh,
                                  text: dict.settings.sshSection.gitCopyCmdBtn,
                                  kind: 'info',
                                });
                              }}
                              className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[13px] font-medium text-[var(--text-primary)] cursor-pointer"
                            >
                              {copiedGitCmd ? (
                                <Check size={14} className="text-[var(--status-success)]" />
                              ) : (
                                <Copy size={14} />
                              )}
                              {dict.settings.sshSection.gitCopyCmdBtn}
                            </button>

                            {selectedGitKey && (
                              <button
                                type="button"
                                onClick={() => {
                                  void tauriClient.clipboardCopySecret(
                                    selectedGitKey.publicKey,
                                    dict.settings.sshSection.gitCopyPubKeyBtn,
                                    false,
                                  );
                                  setCopiedGitPubKey(true);
                                  setTimeout(() => setCopiedGitPubKey(false), 1500);
                                  showToast({
                                    label: dict.settings.tabs.ssh,
                                    text: dict.settings.sshSection.gitCopyPubKeyBtn,
                                    kind: 'info',
                                  });
                                }}
                                className="min-h-[36px] inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-[var(--bg-elevated)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[13px] font-medium text-[var(--text-primary)] cursor-pointer"
                              >
                                {copiedGitPubKey ? (
                                  <Check size={14} className="text-[var(--status-success)]" />
                                ) : (
                                  <Copy size={14} />
                                )}
                                {dict.settings.sshSection.gitCopyPubKeyBtn}
                              </button>
                            )}
                          </div>

                          <p className="text-[11px] text-[var(--text-muted)] leading-relaxed">
                            {dict.settings.sshSection.gitGithubSigningKeyHint}
                          </p>
                        </>
                      )}
                    </div>
                  );
                })()}
              </div>

  );
}
