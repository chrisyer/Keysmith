import { AlertTriangle, ShieldCheck, Trash2, X } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useI18n } from '../i18n';
import { tauriClient } from '../services/tauriClient';
import { useUiStore } from '../stores/uiStore';
import {
  announceAria,
  getTopModalDialog,
  subscribeTopModalDialog,
} from '../utils/topLayer';

export function ToastRegion() {
  const { dict, fmt } = useI18n();
  const toast = useUiStore((s) => s.toast);
  const dismissToast = useUiStore((s) => s.dismissToast);
  const countdown = useUiStore((s) => s.clipboardCountdown);

  const [topModalDialog, setTopModalDialog] = useState<HTMLDialogElement | null>(() =>
    getTopModalDialog(),
  );
  const popoverRef = useRef<HTMLDivElement>(null);
  const [focusInside, setFocusInside] = useState(false);

  useEffect(() => {
    setTopModalDialog(getTopModalDialog());
    return subscribeTopModalDialog(() => {
      setTopModalDialog(getTopModalDialog());
    });
  }, []);

  const visible = Boolean(toast);

  useEffect(() => {
    const el = popoverRef.current;
    if (!el) return;

    if (visible && toast) {
      announceAria(toast.text);
      try {
        if (el.matches(':popover-open')) {
          el.hidePopover();
        }
        el.showPopover();
      } catch {
        el.classList.add(':popover-open');
      }
    } else {
      try {
        if (el.matches(':popover-open')) {
          el.hidePopover();
        }
      } catch {
        el.classList.remove(':popover-open');
      }
    }
  }, [visible, toast?.id, toast?.text, topModalDialog]);

  useEffect(() => {
    if (!toast || focusInside) return;
    const duration =
      toast.kind === 'warning' ? 5200 : toast.kind === 'clipboard' ? 5000 : 3200;
    const timer = window.setTimeout(() => {
      dismissToast();
    }, duration);
    return () => window.clearTimeout(timer);
  }, [toast, focusInside, dismissToast]);

  const displayText =
    toast?.kind === 'clipboard' && countdown && countdown.label === toast.label
      ? fmt(dict.toast.clipboardCountdownToast, {
          label: toast.label,
          secs: countdown.remainingSeconds,
        })
      : toast?.text ?? '';

  const isWarning = toast?.kind === 'warning';

  const regionNode = (
    <div role="region" aria-label={dict.toast.regionAriaLabel}>
      <p className="inclusively-hidden">{dict.toast.srStatusLabel}</p>
      <div id="ks-live-region" className="inclusively-hidden" aria-live="polite" />

      <div
        ref={popoverRef}
        id="ks-toast-popover"
        popover="manual"
        onMouseDown={(e) => e.stopPropagation()}
        onPointerDown={(e) => e.stopPropagation()}
        onFocusCapture={() => setFocusInside(true)}
        onBlurCapture={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null)) {
            setFocusInside(false);
          }
        }}
        className={`ks-popover ks-toast-popover ${
          isWarning ? 'border-[var(--status-danger)]/50' : ''
        }`}
      >
        {toast && (
          <div className="flex items-start gap-2.5 pl-3.5 pr-2 py-2.5 text-xs">
            {isWarning ? (
              <AlertTriangle size={15} className="text-[var(--status-danger)] shrink-0 mt-0.5" />
            ) : (
              <ShieldCheck size={15} className="text-[var(--accent-primary)] shrink-0 mt-0.5" />
            )}
            <span className="text-[var(--text-primary)] font-medium whitespace-normal break-words leading-snug">
              {displayText}
            </span>
            {toast.kind === 'clipboard' && (
              <button
                type="button"
                onClick={() => {
                  void tauriClient.clipboardClearNow();
                  dismissToast();
                }}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-[var(--bg-card)] hover:bg-[var(--bg-hover)] border border-[var(--border-subtle)] text-[11px] font-medium text-[var(--text-secondary)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
              >
                <Trash2 size={11} />
                {dict.toast.clearBtn}
              </button>
            )}
            <button
              type="button"
              popoverTarget="ks-toast-popover"
              popoverTargetAction="hide"
              onClick={dismissToast}
              aria-label={dict.toast.dismissAriaLabel}
              className="p-1 rounded-full hover:bg-[var(--bg-hover)] text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer shrink-0"
            >
              <X size={13} />
            </button>
          </div>
        )}
      </div>
    </div>
  );

  if (topModalDialog && topModalDialog.isConnected) {
    return createPortal(regionNode, topModalDialog);
  }
  return regionNode;
}
