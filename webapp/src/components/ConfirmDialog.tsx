import { useRef } from 'preact/hooks';
import type { ComponentChildren } from 'preact';
import { TriangleAlert, X } from 'lucide-preact';
import Modal from '@/components/Modal';
import { t } from '@/lib/i18n';

interface ConfirmDialogProps {
  open: boolean;
  title: ComponentChildren;
  message?: string;
  variant?: 'default' | 'warning';
  showIcon?: boolean;
  confirmText?: string;
  cancelText?: string;
  danger?: boolean;
  hideCancel?: boolean;
  hideConfirm?: boolean;
  closeButton?: boolean;
  confirmDisabled?: boolean;
  cancelDisabled?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
  children?: ComponentChildren;
  afterActions?: ComponentChildren;
}

let dialogIdCounter = 0;

export default function ConfirmDialog(props: ConfirmDialogProps) {
  const lastTitleRef = useRef<ComponentChildren>(props.title);
  const dialogId = useRef(`confirm-dialog-${++dialogIdCounter}`);
  const titleId = `${dialogId.current}-title`;
  const messageId = `${dialogId.current}-message`;
  const hasMessage = !!props.message;
  const canDismiss = !props.cancelDisabled;

  if (props.open) lastTitleRef.current = props.title;

  return (
    <Modal
      open={props.open}
      onDismiss={props.onCancel}
      dismissible={canDismiss}
      class={props.variant === 'warning' ? 'warning' : undefined}
      ariaLabelledBy={titleId}
      ariaDescribedBy={hasMessage ? messageId : undefined}
      focusAction={props.danger ? 'cancel' : 'confirm'}
    >
      <form
        className="dialog-form"
        onSubmit={(event) => {
          event.preventDefault();
          if (props.confirmDisabled) return;
          props.onConfirm();
        }}
      >
        {props.variant === 'warning' ? (
          <>
            <div className="dialog-warning-strip" aria-hidden="true" />
            <div className="dialog-warning-head">
              <div className="dialog-warning-badge" aria-hidden="true">
                <TriangleAlert size={24} />
              </div>
              <div className="dialog-warning-kicker">{t('txt_warning')}</div>
            </div>
          </>
        ) : null}
        {props.closeButton && (
          <button
            type="button"
            className="dialog-close-btn"
            aria-label={t('txt_close')}
            disabled={props.cancelDisabled}
            onClick={() => {
              if (props.cancelDisabled) return;
              props.onCancel();
            }}
          >
            <X size={18} />
          </button>
        )}
        <h3 id={titleId} className="dialog-title">{props.open ? props.title : lastTitleRef.current}</h3>
        {hasMessage && <div id={messageId} className={`dialog-message ${props.variant === 'warning' ? 'warning' : ''}`}>{props.message}</div>}
        {props.children}
        {!props.hideConfirm && (
          <button
            type="submit"
            className={`btn ${props.danger ? 'btn-danger' : 'btn-primary'} dialog-btn`}
            disabled={props.confirmDisabled}
            data-dialog-confirm="true"
          >
            {props.confirmText || t('txt_yes')}
          </button>
        )}
        {!props.hideCancel && (
          <button
            type="button"
            className="btn btn-secondary dialog-btn"
            disabled={props.cancelDisabled}
            data-dialog-cancel="true"
            onClick={() => {
              if (props.cancelDisabled) return;
              props.onCancel();
            }}
          >
            {props.cancelText || t('txt_no')}
          </button>
        )}
        {props.afterActions}
      </form>
    </Modal>
  );
}
