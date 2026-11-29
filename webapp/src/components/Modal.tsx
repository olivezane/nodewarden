import { createPortal } from 'preact/compat';
import { useEffect, useRef, useState } from 'preact/hooks';
import type { ComponentChildren } from 'preact';

/** Matches the dialog-out / backdrop-out animation durations in overlays.css. */
export const MODAL_CLOSE_ANIMATION_MS = 240;

const FOCUSABLE_SELECTOR = [
  'a[href]',
  'button:not([disabled])',
  'input:not([disabled]):not([type="hidden"])',
  'select:not([disabled])',
  'textarea:not([disabled])',
  '[tabindex]:not([tabindex="-1"])',
].join(',');

function getFocusableElements(root: HTMLElement): HTMLElement[] {
  return Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR)).filter((element) => {
    if (element.hasAttribute('disabled') || element.getAttribute('aria-hidden') === 'true') return false;
    return !!(element.offsetWidth || element.offsetHeight || element.getClientRects().length);
  });
}

function isFormControl(element: HTMLElement): boolean {
  return (
    element instanceof HTMLInputElement ||
    element instanceof HTMLSelectElement ||
    element instanceof HTMLTextAreaElement
  );
}

/**
 * Test the pointer position rather than the event target: the <dialog> is also the
 * target for its own padding and for the gaps between its children.
 */
function isPointerOutside(dialog: HTMLDialogElement, event: PointerEvent): boolean {
  const rect = dialog.getBoundingClientRect();
  return (
    event.clientX < rect.left ||
    event.clientX > rect.right ||
    event.clientY < rect.top ||
    event.clientY > rect.bottom
  );
}

function supportsClosedBy(): boolean {
  return typeof HTMLDialogElement !== 'undefined' && 'closedBy' in HTMLDialogElement.prototype;
}

export interface ModalProps {
  open: boolean;
  onDismiss: () => void;
  /** When false the modal ignores Esc and backdrop clicks (e.g. blocking work in progress). */
  dismissible?: boolean;
  class?: string;
  ariaLabel?: string;
  ariaLabelledBy?: string;
  ariaDescribedBy?: string;
  /**
   * Which control receives focus on open. The first form field always wins, matching
   * the previous custom dialog behaviour.
   */
  focusAction?: 'confirm' | 'cancel';
  children: ComponentChildren;
}

/**
 * Modal built on the native <dialog> element: the browser provides the top layer,
 * the inert page behind it, ::backdrop, focus containment and Esc handling, so this
 * component only keeps the controlled `open` prop and the exit animation in sync.
 */
export default function Modal(props: ModalProps) {
  const [present, setPresent] = useState(props.open);
  const [closing, setClosing] = useState(false);
  const dialogRef = useRef<HTMLDialogElement | null>(null);
  const openRef = useRef(props.open);
  const dismissibleRef = useRef(props.dismissible !== false);
  const onDismissRef = useRef(props.onDismiss);
  const focusActionRef = useRef(props.focusAction);

  openRef.current = props.open;
  dismissibleRef.current = props.dismissible !== false;
  onDismissRef.current = props.onDismiss;
  focusActionRef.current = props.focusAction;

  // Keep the dialog mounted until the exit animation finished, then close it.
  useEffect(() => {
    if (props.open) {
      setPresent(true);
      setClosing(false);
      return;
    }
    if (!present) return;
    setClosing(true);
    const timer = window.setTimeout(() => {
      const dialog = dialogRef.current;
      if (dialog?.open) dialog.close();
      setPresent(false);
      setClosing(false);
    }, MODAL_CLOSE_ANIMATION_MS);
    return () => window.clearTimeout(timer);
  }, [props.open, present]);

  // Open as a modal and move focus to the intended control.
  useEffect(() => {
    if (!present) return;
    const dialog = dialogRef.current;
    if (!dialog || dialog.open) return;
    dialog.showModal();

    const focusable = getFocusableElements(dialog);
    const firstField = focusable.find(isFormControl);
    const confirmButton = focusable.find((element) => element.dataset.dialogConfirm === 'true');
    const cancelButton = focusable.find((element) => element.dataset.dialogCancel === 'true');
    const preferred = focusActionRef.current === 'cancel' ? cancelButton : confirmButton;
    const target = firstField || preferred || cancelButton || focusable[0] || dialog;
    target.focus({ preventScroll: true });
  }, [present]);

  useEffect(() => {
    if (!present) return;
    const dialog = dialogRef.current;
    if (!dialog) return;

    // A close request (Esc or the mobile back gesture) is routed through the controlled
    // state so the exit animation runs and the owner of `open` stays the single source of truth.
    const handleCancel = (event: Event) => {
      event.preventDefault();
      if (!dismissibleRef.current) return;
      onDismissRef.current();
    };

    // Reached when the browser closed the dialog itself (closedby light dismiss).
    const handleClose = () => {
      if (openRef.current && dismissibleRef.current) onDismissRef.current();
    };

    dialog.addEventListener('cancel', handleCancel);
    dialog.addEventListener('close', handleClose);

    // Fallback for browsers without closedby (Safari): light dismiss from the pointer
    // position, requiring press and release outside so a text-selection drag does not dismiss.
    let pressedOutside = false;
    const handlePointerDown = (event: PointerEvent) => {
      pressedOutside = isPointerOutside(dialog, event);
    };
    const handlePointerUp = (event: PointerEvent) => {
      const dismissed = pressedOutside && isPointerOutside(dialog, event) && dismissibleRef.current;
      pressedOutside = false;
      if (dismissed) onDismissRef.current();
    };
    const needsLightDismissFallback = !supportsClosedBy();
    if (needsLightDismissFallback) {
      dialog.addEventListener('pointerdown', handlePointerDown);
      dialog.addEventListener('pointerup', handlePointerUp);
    }

    return () => {
      dialog.removeEventListener('cancel', handleCancel);
      dialog.removeEventListener('close', handleClose);
      if (needsLightDismissFallback) {
        dialog.removeEventListener('pointerdown', handlePointerDown);
        dialog.removeEventListener('pointerup', handlePointerUp);
      }
    };
  }, [present]);

  if (!present || typeof document === 'undefined') return null;

  return createPortal(
    <dialog
      ref={dialogRef}
      class={`dialog-card ${props.class || ''} ${closing ? 'closing' : ''}`.trim()}
      aria-label={props.ariaLabel}
      aria-labelledby={props.ariaLabelledBy}
      aria-describedby={props.ariaDescribedBy}
      {...({ closedby: props.dismissible === false ? 'none' : 'any' } as Record<string, string>)}
    >
      {props.children}
    </dialog>,
    document.body
  );
}
