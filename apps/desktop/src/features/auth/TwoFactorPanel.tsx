import { Cloud, ExternalLink, Fingerprint, KeyRound, Loader2, Mail } from 'lucide-react';
import type { Dispatch, FormEvent, MutableRefObject, RefObject, SetStateAction } from 'react';
import { useI18n } from '../../i18n';
import { formatServerHost, parseWebauthnManualResponse } from './authHelpers';

interface TwoFactorPanelProps {
  email: string;
  serverUrl: string;
  recoveryMode: boolean;
  setRecoveryMode: Dispatch<SetStateAction<boolean>>;
  recoveryCode: string;
  setRecoveryCode: (v: string) => void;
  recoveryInputRef: RefObject<HTMLInputElement | null>;
  twoFactorInputRef: RefObject<HTMLInputElement | null>;
  autoSubmittedTotpRef: MutableRefObject<string | null>;
  selected2faProvider: number;
  setSelected2faProvider: (p: number) => void;
  twoFactorProviders: number[];
  twoFactorMeta: Record<string, unknown> | null;
  twoFactorCode: string;
  setTwoFactorCode: (v: string) => void;
  twoFactorRemember: boolean;
  setTwoFactorRemember: (v: boolean) => void;
  webauthnBusy: boolean;
  setWebauthnBusy: (v: boolean) => void;
  webauthnManualOpen: boolean;
  setWebauthnManualOpen: Dispatch<SetStateAction<boolean>>;
  webauthnManualInput: string;
  setWebauthnManualInput: (v: string) => void;
  emailSentOnce: boolean;
  emailSending: boolean;
  emailCooldownSecs: number;
  loading: boolean;
  error: string | null;
  setError: (err: string | null) => void;
  onSubmit: (e: FormEvent) => Promise<void>;
  onOpenWebauthn: (useExternal: boolean, challengeOverride?: Record<string, unknown>) => Promise<void>;
  onSubmitWebauthnToken: (rawToken: string) => Promise<void>;
  onSendEmailTwoFactor: () => Promise<void>;
  onSubmitTwoFactorCode: (rawCode: string, providerOverride?: number) => Promise<void>;
}

export function TwoFactorPanel({
  email,
  serverUrl,
  recoveryMode,
  setRecoveryMode,
  recoveryCode,
  setRecoveryCode,
  recoveryInputRef,
  twoFactorInputRef,
  autoSubmittedTotpRef,
  selected2faProvider,
  setSelected2faProvider,
  twoFactorProviders,
  twoFactorMeta,
  twoFactorCode,
  setTwoFactorCode,
  twoFactorRemember,
  setTwoFactorRemember,
  webauthnBusy,
  setWebauthnBusy,
  webauthnManualOpen,
  setWebauthnManualOpen,
  webauthnManualInput,
  setWebauthnManualInput,
  emailSentOnce,
  emailSending,
  emailCooldownSecs,
  loading,
  error,
  setError,
  onSubmit,
  onOpenWebauthn,
  onSubmitWebauthnToken,
  onSendEmailTwoFactor,
  onSubmitTwoFactorCode,
}: TwoFactorPanelProps) {
  const { dict, fmt } = useI18n();

  const providerLabel = (p: number) => {
    switch (p) {
      case 0:
        return dict.auth.twoFactorMethodTotp;
      case 1:
        return dict.auth.twoFactorMethodEmail;
      case 3:
        return dict.auth.twoFactorMethodYubikey;
      case 7:
        return dict.auth.twoFactorMethodWebauthn;
      case 250:
        return dict.auth.newDeviceOtpLabel;
      case 2:
      case 6:
        return dict.auth.twoFactorMethodDuo;
      default:
        return `#${p}`;
    }
  };
  const maskedEmail = typeof twoFactorMeta?.email === 'string' ? twoFactorMeta.email : null;
  const webauthnAvailable = Boolean(
    twoFactorMeta?.webauthn && typeof twoFactorMeta.webauthn === 'object',
  );
  const visibleMethods = twoFactorProviders.filter((p) => [0, 1, 3, 7, 2, 6, 250].includes(p));
  const isNewDeviceOtp = selected2faProvider === 250;
  const isNumericOtp = selected2faProvider !== 3;
  const serverHost = formatServerHost(serverUrl);

  return (
    <form onSubmit={(e) => void onSubmit(e)} className="p-6 flex flex-col gap-4">
      {/* Account identity pill */}
      <div className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-[var(--bg-card)] border border-[var(--border-subtle)] text-xs">
        <span className="inline-flex items-center gap-1.5 min-w-0 font-medium text-[var(--text-primary)]">
          <Cloud size={13} className="text-[var(--accent-primary)] shrink-0" />
          <span className="truncate">{email.trim()}</span>
        </span>
        {serverHost && (
          <span className="text-[11px] font-mono-tabular text-[var(--text-muted)] shrink-0 truncate max-w-[180px]">
            {serverHost}
          </span>
        )}
      </div>

      {recoveryMode ? (
        <div className="flex flex-col gap-3">
          <div className="relative flex items-center">
            <KeyRound size={14} className="absolute left-3 text-[var(--text-muted)]" />
            <input
              ref={recoveryInputRef}
              id="auth-2fa-recovery"
              type="text"
              required
              value={recoveryCode}
              onChange={(e) => setRecoveryCode(e.target.value)}
              autoComplete="off"
              spellCheck={false}
              placeholder={dict.auth.twoFactorRecoveryCodePlaceholder}
              className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[13px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none"
            />
          </div>
          <p className="text-[11.5px] text-[var(--status-warning)] leading-relaxed">
            {dict.auth.twoFactorRecoveryWarn}
          </p>
          <button
            type="submit"
            disabled={loading || !recoveryCode.trim()}
            className="w-full py-2.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-60 text-[13.5px] font-semibold text-white flex items-center justify-center gap-2 transition-colors cursor-pointer"
          >
            {loading && <Loader2 size={15} className="animate-spin" />}
            {dict.auth.twoFactorRecoverAndSignInBtn}
          </button>
        </div>
      ) : selected2faProvider === 7 ? (
        <div className="flex flex-col gap-3">
          <div className="p-4 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] flex flex-col items-center text-center gap-2.5">
            <div className="w-11 h-11 rounded-full bg-[var(--accent-soft)] flex items-center justify-center text-[var(--accent-primary)]">
              {webauthnBusy || loading ? (
                <Loader2 size={22} className="animate-spin" />
              ) : (
                <Fingerprint size={22} />
              )}
            </div>
            <div className="text-[13.5px] font-semibold text-[var(--text-primary)]">
              {dict.auth.twoFactorMethodWebauthn}
            </div>
            <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
              {dict.auth.twoFactorWebauthnHint}
            </p>
          </div>

          <button
            type="button"
            disabled={loading || !webauthnAvailable}
            onClick={() => void onOpenWebauthn(true)}
            className="w-full py-2.5 px-3 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-60 text-[13.5px] font-semibold text-white flex items-center justify-center gap-2 transition-colors cursor-pointer"
          >
            {webauthnBusy || loading ? (
              <Loader2 size={15} className="animate-spin shrink-0" />
            ) : (
              <Fingerprint size={15} className="shrink-0" />
            )}
            <span>
              {webauthnBusy ? dict.auth.twoFactorWebauthnReopenBtn : dict.auth.twoFactorWebauthnBtn}
            </span>
            <ExternalLink size={13} className="opacity-80 shrink-0" />
          </button>

          {webauthnBusy && (
            <div className="flex items-center justify-between gap-2 text-[11.5px] text-[var(--text-secondary)] px-1">
              <span className="truncate">{dict.auth.twoFactorWebauthnBusy}</span>
              <button
                type="button"
                onClick={() => setWebauthnBusy(false)}
                className="font-medium text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
              >
                {dict.auth.twoFactorWebauthnCancelBtn}
              </button>
            </div>
          )}

          {webauthnAvailable && (
            <div className="flex flex-col gap-1.5 pt-0.5">
              <button
                type="button"
                onClick={() => setWebauthnManualOpen((v) => !v)}
                className="self-start text-[11px] text-[var(--text-muted)] hover:text-[var(--accent-primary)] cursor-pointer"
              >
                {dict.auth.twoFactorWebauthnManualToggle}
              </button>
              {webauthnManualOpen && (
                <div className="flex flex-col gap-1.5">
                  <textarea
                    rows={2}
                    value={webauthnManualInput}
                    onChange={(e) => setWebauthnManualInput(e.target.value)}
                    placeholder={dict.auth.twoFactorWebauthnManualPlaceholder}
                    spellCheck={false}
                    className="w-full px-2.5 py-1.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] text-[11.5px] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none resize-none"
                  />
                  <button
                    type="button"
                    disabled={loading || !webauthnManualInput.trim()}
                    onClick={() => {
                      setError(null);
                      const parsed = parseWebauthnManualResponse(webauthnManualInput);
                      if (parsed.error) {
                        setError(parsed.error);
                        return;
                      }
                      if (parsed.token) {
                        setWebauthnBusy(false);
                        void onSubmitWebauthnToken(parsed.token);
                      }
                    }}
                    className="self-end px-3 py-1.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-55 text-[11.5px] font-medium text-white cursor-pointer"
                  >
                    {dict.auth.twoFactorWebauthnManualSubmit}
                  </button>
                </div>
              )}
            </div>
          )}
        </div>
      ) : selected2faProvider === 2 || selected2faProvider === 6 ? (
        <div className="p-3.5 rounded-xl bg-[var(--bg-card)] border border-[var(--border-subtle)] text-[12px] text-[var(--text-secondary)] leading-relaxed">
          {dict.auth.twoFactorUnsupportedNotice}
        </div>
      ) : (
        <div className="flex flex-col gap-3">
          {selected2faProvider === 0 && (
            <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
              {dict.auth.twoFactorTotpHint}
            </p>
          )}
          {isNewDeviceOtp && (
            <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
              {dict.auth.newDeviceOtpHint}
            </p>
          )}
          {selected2faProvider === 1 && (
            <div className="flex items-center justify-between gap-2 text-[11.5px]">
              <span className="text-[var(--text-secondary)] flex items-center gap-1.5 min-w-0 truncate">
                <Mail size={13} className="shrink-0 text-[var(--accent-primary)]" />
                <span className="truncate">
                  {emailSentOnce
                    ? dict.auth.twoFactorEmailSentHint
                    : maskedEmail
                      ? fmt(dict.auth.twoFactorEmailMaskedHint, { email: maskedEmail })
                      : dict.auth.twoFactorMethodEmail}
                </span>
              </span>
              <button
                type="button"
                disabled={emailSending || emailCooldownSecs > 0}
                onClick={() => void onSendEmailTwoFactor()}
                className="px-2.5 py-1 rounded-md bg-[var(--bg-card)] hover:bg-[var(--bg-hover)] border border-[var(--border-strong)] text-[11px] font-medium text-[var(--accent-primary)] disabled:opacity-50 cursor-pointer shrink-0 whitespace-nowrap"
              >
                {emailCooldownSecs > 0
                  ? fmt(dict.auth.twoFactorResendEmailBtn, { secs: emailCooldownSecs })
                  : dict.auth.twoFactorSendEmailBtn}
              </button>
            </div>
          )}
          {selected2faProvider === 3 && (
            <p className="text-[12px] text-[var(--text-secondary)] leading-relaxed">
              {dict.auth.twoFactorYubikeyHint}
            </p>
          )}

          <div className="relative flex items-center">
            {!isNumericOtp && <KeyRound size={14} className="absolute left-3 text-[var(--text-muted)]" />}
            <input
              ref={twoFactorInputRef}
              id="auth-2fa"
              type="text"
              inputMode={isNumericOtp ? 'numeric' : 'text'}
              required
              value={twoFactorCode}
              onChange={(e) => {
                const val = e.target.value;
                setTwoFactorCode(val);
                const trimmed = val.trim();
                if (selected2faProvider === 0) {
                  if (!/^\d{6}$/.test(trimmed)) {
                    autoSubmittedTotpRef.current = null;
                  } else if (!loading && autoSubmittedTotpRef.current !== trimmed) {
                    autoSubmittedTotpRef.current = trimmed;
                    void onSubmitTwoFactorCode(trimmed, 0);
                  }
                }
              }}
              autoComplete="one-time-code"
              placeholder={
                selected2faProvider === 3
                  ? dict.auth.twoFactorYubikeyPlaceholder
                  : isNewDeviceOtp
                    ? '12345678'
                    : '123456'
              }
              className={`w-full py-2.5 rounded-lg bg-[var(--bg-input)] border border-[var(--border-strong)] font-mono-tabular text-[var(--text-primary)] focus:border-[var(--accent-primary)] focus:outline-none ${
                isNumericOtp
                  ? 'px-3 text-center tracking-[0.25em] text-[15px] font-semibold'
                  : 'pl-9 pr-3 text-[13px]'
              }`}
            />
          </div>

          <button
            type="submit"
            disabled={loading || !twoFactorCode.trim()}
            className="w-full py-2.5 rounded-lg bg-[var(--accent-primary)] hover:bg-[var(--accent-hover)] disabled:opacity-60 text-[13.5px] font-semibold text-white flex items-center justify-center gap-2 transition-colors cursor-pointer"
          >
            {loading && <Loader2 size={15} className="animate-spin" />}
            {dict.auth.twoFactorVerifyBtn}
          </button>
        </div>
      )}

      {!recoveryMode && !isNewDeviceOtp && (
        <label className="flex items-start gap-2 text-[11.5px] text-[var(--text-secondary)] cursor-pointer select-none">
          <input
            type="checkbox"
            checked={twoFactorRemember}
            onChange={(e) => setTwoFactorRemember(e.target.checked)}
            className="ks-checkbox mt-0.5 shrink-0"
          />
          <span className="leading-snug">
            <span className="font-medium text-[var(--text-primary)]">
              {dict.auth.twoFactorRememberLabel}
            </span>
            <span className="block text-[10.5px] text-[var(--text-muted)]">
              {dict.auth.twoFactorRememberHint}
            </span>
          </span>
        </label>
      )}

      {error && (
        <div className="px-3 py-2 rounded-lg bg-[var(--status-danger)]/10 border border-[var(--status-danger)]/25 text-[13px] text-[var(--status-danger)]">
          {error}
        </div>
      )}

      {((!recoveryMode && visibleMethods.length > 1) || !isNewDeviceOtp) && (
        <div className="pt-3 border-t border-[var(--border-subtle)] flex flex-col gap-2">
          {!recoveryMode && visibleMethods.length > 1 && (
            <div className="flex flex-col gap-1.5">
              <span className="text-[11px] font-medium text-[var(--text-muted)]">
                {dict.auth.twoFactorOtherMethods}
              </span>
              <div className="flex flex-wrap gap-1.5">
                {visibleMethods.map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => {
                      setSelected2faProvider(p);
                      setTwoFactorCode('');
                      setWebauthnBusy(false);
                      setError(null);
                      autoSubmittedTotpRef.current = null;
                    }}
                    className={`px-2.5 py-1 rounded-md text-[11px] font-medium border transition-colors cursor-pointer ${
                      selected2faProvider === p
                        ? 'bg-[var(--bg-selected)] text-[var(--accent-primary)] border-[var(--accent-primary)]/40'
                        : 'bg-[var(--bg-card)] text-[var(--text-secondary)] border-[var(--border-subtle)] hover:bg-[var(--bg-hover)]'
                    }`}
                  >
                    {providerLabel(p)}
                  </button>
                ))}
              </div>
            </div>
          )}

          {!isNewDeviceOtp && (
            <button
              type="button"
              onClick={() => {
                setRecoveryMode((v) => !v);
                setError(null);
              }}
              className="self-start text-[11.5px] font-medium text-[var(--accent-primary)] hover:underline cursor-pointer"
            >
              {recoveryMode
                ? dict.auth.twoFactorBackToCodeBtn
                : dict.auth.twoFactorUseRecoveryBtn}
            </button>
          )}
        </div>
      )}
    </form>
  );
}
