import { useEffect, useRef, type ReactNode } from 'react';
import {
  attachClosedByFallback,
  closeTopLayer,
  registerOpenModalDialog,
  unregisterOpenModalDialog,
} from '../utils/topLayer';

interface ModalDialogProps {
  open: boolean;
  onClose: () => void;
  onEscapeIntercept?: () => boolean;
  ariaLabelledBy?: string;
  ariaLabel?: string;
  closedBy?: 'any' | 'closerequest' | 'none';
  className?: string;
  children: ReactNode;
}

export function ModalDialog({
  open,
  onClose,
  onEscapeIntercept,
  ariaLabelledBy,
  ariaLabel,
  closedBy = 'any',
  className = '',
  children,
}: ModalDialogProps) {
  const ref = useRef<HTMLDialogElement>(null);
  const closingViaParentRef = useRef(false);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;

    if (open && !dialog.open) {
      dialog.removeAttribute('data-closing');
      dialog.showModal();
      registerOpenModalDialog(dialog);
    } else if (!open && dialog.open && !closingViaParentRef.current) {
      unregisterOpenModalDialog(dialog);
      closingViaParentRef.current = true;
      void closeTopLayer(dialog).finally(() => {
        closingViaParentRef.current = false;
      });
    } else if (!open) {
      unregisterOpenModalDialog(dialog);
    }
  }, [open]);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    return () => {
      unregisterOpenModalDialog(dialog);
    };
  }, []);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;

    const handleKeyDownCapture = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && onEscapeIntercept?.()) {
        e.preventDefault();
        e.stopPropagation();
      }
    };

    const handleCancel = (e: Event) => {
      if (closedBy === 'none' || onEscapeIntercept?.()) {
        e.preventDefault();
        return;
      }
      e.preventDefault();
      unregisterOpenModalDialog(dialog);
      void closeTopLayer(dialog).then(() => {
        onClose();
      });
    };

    const handleClose = () => {
      unregisterOpenModalDialog(dialog);
      dialog.returnValue = '';
      if (open) onClose();
    };

    dialog.addEventListener('keydown', handleKeyDownCapture, true);
    dialog.addEventListener('cancel', handleCancel);
    dialog.addEventListener('close', handleClose);

    const detachFallback =
      closedBy === 'any'
        ? attachClosedByFallback(dialog, () => {
            void closeTopLayer(dialog).then(() => {
              onClose();
            });
          })
        : () => {};

    return () => {
      dialog.removeEventListener('keydown', handleKeyDownCapture, true);
      dialog.removeEventListener('cancel', handleCancel);
      dialog.removeEventListener('close', handleClose);
      detachFallback();
    };
  }, [closedBy, onClose, onEscapeIntercept, open]);

  return (
    <dialog
      ref={ref}
      aria-labelledby={ariaLabelledBy}
      aria-label={ariaLabel}
      {...({ closedby: closedBy } as Record<string, string>)}
      className={`ks-dialog ${className}`}
    >
      {open ? children : null}
    </dialog>
  );
}
