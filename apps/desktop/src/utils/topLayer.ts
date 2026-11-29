let popoverPolyfillLoaded = false;

export function ensurePopoverPolyfill(): void {
  if (popoverPolyfillLoaded) return;
  if (typeof HTMLElement !== 'undefined' && !Object.hasOwn(HTMLElement.prototype, 'popover')) {
    popoverPolyfillLoaded = true;
    void import('@oddbird/popover-polyfill');
  }
}

let supportsDisplayTransition: boolean | undefined;

export function canTransitionDisplay(): boolean {
  if (supportsDisplayTransition !== undefined) return supportsDisplayTransition;
  if (typeof window === 'undefined' || !window.CSS?.supports?.('transition-behavior', 'allow-discrete') || !document.body) {
    return false;
  }
  const probe = document.createElement('div');
  probe.style.cssText = 'transition: display 1s allow-discrete !important; display: block; position: fixed; pointer-events: none; opacity: 0;';
  document.body.appendChild(probe);
  getComputedStyle(probe).display;
  probe.style.display = 'none';
  supportsDisplayTransition = getComputedStyle(probe).display === 'block';
  probe.remove();
  return supportsDisplayTransition;
}

export function supportsTopLayerExit(): boolean {
  return Boolean(window.CSS?.supports?.('overlay', 'auto')) && canTransitionDisplay();
}

export async function closeTopLayer(element: HTMLDialogElement | null): Promise<void> {
  if (!element || !element.open) return;

  if (!supportsTopLayerExit()) {
    element.setAttribute('data-closing', '');
    const animations = element.getAnimations({ subtree: true });
    if (animations.length > 0) {
      await Promise.race([
        Promise.allSettled(animations.map((a) => a.finished)),
        new Promise<void>((resolve) => setTimeout(resolve, 260)),
      ]);
    }
    if (!element.hasAttribute('data-closing')) return;
    element.removeAttribute('data-closing');
  }

  if (element.open) {
    element.close();
  }
}

const openModalStack: HTMLDialogElement[] = [];
const topModalListeners = new Set<() => void>();

function notifyTopModalListeners(): void {
  for (const listener of topModalListeners) {
    listener();
  }
}

export function registerOpenModalDialog(dialog: HTMLDialogElement): void {
  const idx = openModalStack.indexOf(dialog);
  if (idx !== -1) {
    openModalStack.splice(idx, 1);
  }
  openModalStack.push(dialog);
  notifyTopModalListeners();
}

export function unregisterOpenModalDialog(dialog: HTMLDialogElement): void {
  const idx = openModalStack.indexOf(dialog);
  if (idx !== -1) {
    openModalStack.splice(idx, 1);
    notifyTopModalListeners();
  }
}

export function getTopModalDialog(): HTMLDialogElement | null {
  for (let i = openModalStack.length - 1; i >= 0; i -= 1) {
    const dlg = openModalStack[i];
    if (dlg.isConnected && dlg.open) {
      return dlg;
    }
  }
  return null;
}

export function subscribeTopModalDialog(listener: () => void): () => void {
  topModalListeners.add(listener);
  return () => {
    topModalListeners.delete(listener);
  };
}

export function attachClosedByFallback(dialog: HTMLDialogElement, onRequestClose: () => void): () => void {
  if ('closedBy' in HTMLDialogElement.prototype) {
    return () => {};
  }

  let pressedOutside = false;

  const isOutside = (e: PointerEvent) => {
    if ((e.target as Element | null)?.closest?.('#ks-toast-popover')) {
      return false;
    }
    const r = dialog.getBoundingClientRect();
    return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
  };

  const onPointerDown = (e: PointerEvent) => {
    pressedOutside = isOutside(e);
  };

  const onPointerUp = (e: PointerEvent) => {
    if (pressedOutside && isOutside(e)) {
      onRequestClose();
    }
    pressedOutside = false;
  };

  dialog.addEventListener('pointerdown', onPointerDown);
  dialog.addEventListener('pointerup', onPointerUp);

  return () => {
    dialog.removeEventListener('pointerdown', onPointerDown);
    dialog.removeEventListener('pointerup', onPointerUp);
  };
}

export function announceAria(message: string): void {
  const doc = document as Document & { ariaNotify?: (msg: string) => void };
  if (typeof doc.ariaNotify === 'function') {
    doc.ariaNotify(message);
    return;
  }
  const live = document.getElementById('ks-live-region');
  if (live) {
    live.textContent = '';
    requestAnimationFrame(() => {
      live.textContent = message;
    });
  }
}

const ANCHORED_POPOVER_SELECTOR = '[popover].ks-anchored-popover, [popover].ks-anchored-popover-end';

function findPopoverTrigger(popover: HTMLElement, source?: Element | null): Element | null {
  if (source instanceof Element) return source;
  if (popover.id) {
    return document.querySelector(`[popovertarget="${CSS.escape(popover.id)}"]`);
  }
  return null;
}

function clearAnchoredPopoverInlineStyles(popover: HTMLElement): void {
  popover.style.left = '';
  popover.style.top = '';
  popover.style.right = '';
  popover.style.bottom = '';
  popover.style.transform = '';
  popover.style.margin = '';
}

function positionAnchoredPopover(popover: HTMLElement, trigger: Element): void {
  const trigRect = trigger.getBoundingClientRect();
  const popRect = popover.getBoundingClientRect();
  if (popRect.width === 0 && popRect.height === 0) return;

  const margin = 12;
  const gap = 6;
  const isEnd = popover.classList.contains('ks-anchored-popover-end');
  const preferredLeft = isEnd ? trigRect.right - popRect.width : trigRect.left;
  const maxLeft = Math.max(margin, window.innerWidth - popRect.width - margin);
  const left = Math.max(margin, Math.min(preferredLeft, maxLeft));

  const spaceBelow = window.innerHeight - trigRect.bottom - margin - gap;
  const spaceAbove = trigRect.top - margin - gap;
  const preferredTop =
    spaceBelow >= popRect.height || spaceBelow >= spaceAbove
      ? trigRect.bottom + gap
      : trigRect.top - gap - popRect.height;
  const maxTop = Math.max(margin, window.innerHeight - popRect.height - margin);
  const top = Math.max(margin, Math.min(preferredTop, maxTop));

  popover.style.left = `${Math.round(left)}px`;
  popover.style.top = `${Math.round(top)}px`;
  popover.style.right = 'auto';
  popover.style.bottom = 'auto';
  popover.style.transform = 'none';
  popover.style.margin = '0';
}

function supportsNativeAnchorPositioning(): boolean {
  return Boolean(
    window.CSS?.supports?.('position-area', 'block-end') &&
      window.CSS?.supports?.('anchor-name', '--ks-probe') &&
      window.CSS?.supports?.('position-anchor', '--ks-probe'),
  );
}

function needsFallbackPositioning(popover: HTMLElement, trigger: Element): boolean {
  const popRect = popover.getBoundingClientRect();
  const trigRect = trigger.getBoundingClientRect();
  if (popRect.width === 0 && popRect.height === 0) return false;
  if (popRect.right < 0 || popRect.bottom < 0 || popRect.left > window.innerWidth || popRect.top > window.innerHeight) {
    return true;
  }
  const isEnd = popover.classList.contains('ks-anchored-popover-end');
  const expectedLeft = isEnd ? trigRect.right - popRect.width : trigRect.left;
  const nearOrigin = popRect.left <= 2 && popRect.top <= 2 && trigRect.top > 40;
  const horizontalDelta = Math.abs(popRect.left - expectedLeft);
  if (nearOrigin || horizontalDelta > Math.max(popRect.width, 320)) {
    return true;
  }
  const spaceBelow = window.innerHeight - trigRect.bottom;
  if (trigRect.top < 180 && spaceBelow > popRect.height + 24 && popRect.top > trigRect.bottom + 80) {
    return true;
  }
  return false;
}

export function installAnchoredPopoverFallback(): () => void {
  if (typeof window === 'undefined' || typeof document === 'undefined') {
    return () => {};
  }
  const nativeAnchorSupported = supportsNativeAnchorPositioning();

  const onToggle = (e: Event) => {
    const target = e.target;
    if (!(target instanceof HTMLElement) || !target.matches(ANCHORED_POPOVER_SELECTOR)) return;
    const toggleEv = e as Event & { newState?: string; source?: Element | null };
    if (toggleEv.newState === 'closed') {
      clearAnchoredPopoverInlineStyles(target);
      return;
    }
    if (toggleEv.newState !== 'open') return;

    const trigger = findPopoverTrigger(target, toggleEv.source);
    if (!trigger) return;

    const apply = () => {
      if (!nativeAnchorSupported || needsFallbackPositioning(target, trigger)) {
        positionAnchoredPopover(target, trigger);
      }
    };
    apply();
    if (target.getBoundingClientRect().width === 0) {
      requestAnimationFrame(apply);
    } else if (nativeAnchorSupported) {
      requestAnimationFrame(apply);
    }
  };

  const closeOpenPopovers = (scrollTarget?: EventTarget | null) => {
    const popovers = document.querySelectorAll<HTMLElement>(ANCHORED_POPOVER_SELECTOR);
    for (const pop of popovers) {
      let isOpen = pop.classList.contains(':popover-open');
      if (!isOpen) {
        try {
          isOpen = pop.matches(':popover-open');
        } catch {
          isOpen = false;
        }
      }
      if (!isOpen) continue;
      if (scrollTarget instanceof Node && pop.contains(scrollTarget)) continue;
      (pop as HTMLElement & { hidePopover?: () => void }).hidePopover?.();
    }
  };

  const onScroll = (e: Event) => closeOpenPopovers(e.target);
  const onResize = () => closeOpenPopovers();

  document.addEventListener('beforetoggle', onToggle, true);
  document.addEventListener('toggle', onToggle, true);
  window.addEventListener('scroll', onScroll, true);
  window.addEventListener('resize', onResize);

  return () => {
    document.removeEventListener('beforetoggle', onToggle, true);
    document.removeEventListener('toggle', onToggle, true);
    window.removeEventListener('scroll', onScroll, true);
    window.removeEventListener('resize', onResize);
  };
}
