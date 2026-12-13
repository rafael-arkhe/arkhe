import * as React from 'react';

export interface HiddenFileTriggerRenderProps {
  /** Programmatically opens the native file picker when not disabled. */
  open: () => void;
  /** Whether the file trigger is currently disabled. */
  disabled: boolean;
}

export interface HiddenFileTriggerProps {
  /** Comma-separated file extensions or MIME types forwarded to `<input type="file">`. */
  accept?: string;
  /** Allows selecting multiple files when true. */
  multiple?: boolean;
  /** Allows selecting an entire directory (`webkitdirectory`) when true. */
  directory?: boolean;
  /** Disables the hidden input and prevents opening the file picker. */
  disabled?: boolean;
  /** Change handler forwarded directly to `<input type="file">`. */
  onChange: React.ChangeEventHandler<HTMLInputElement>;
  /** Optional `data-testid` applied to the hidden `<input type="file">` element. */
  inputTestId?: string;
  /** Optional `data-testid` applied to the default `<button>` when `children` is not a render prop. */
  buttonTestId?: string;
  /** Optional `className` applied to the default `<button>` when `children` is not a render prop. */
  className?: string;
  /**
   * Either a render function receiving `{ open, disabled }` (allowing callers to
   * render their own styled `<button>` / `<Button>`) or plain button content.
   */
  children: React.ReactNode | ((props: HiddenFileTriggerRenderProps) => React.ReactNode);
}

/**
 * Shared accessible file-input trigger primitive.
 *
 * Keeps the native `<input type="file">` out of the keyboard tab order
 * (`tabIndex={-1}`, `aria-hidden="true"`, `className="hidden"`) so keyboard and
 * screen-reader users interact only with the visible trigger button (WCAG 2.2
 * 2.4.3 Focus Order, 2.4.7 Focus Visible, 2.1.1 Keyboard).
 */
export function HiddenFileTrigger({
  accept,
  multiple = false,
  directory = false,
  disabled = false,
  onChange,
  inputTestId,
  buttonTestId,
  className,
  children,
}: HiddenFileTriggerProps) {
  const inputRef = React.useRef<HTMLInputElement | null>(null);

  React.useEffect(() => {
    const input = inputRef.current;
    if (!input) return;
    if (directory) {
      input.setAttribute('webkitdirectory', '');
      input.setAttribute('directory', '');
    } else {
      input.removeAttribute('webkitdirectory');
      input.removeAttribute('directory');
    }
  }, [directory]);

  const open = React.useCallback(() => {
    if (disabled) return;
    inputRef.current?.click();
  }, [disabled]);

  return (
    <>
      {typeof children === 'function' ? (
        children({ open, disabled })
      ) : (
        <button
          type="button"
          className={className}
          disabled={disabled}
          data-testid={buttonTestId}
          onClick={open}
        >
          {children}
        </button>
      )}
      <input
        ref={inputRef}
        data-slot="hidden-file-trigger-input"
        type="file"
        accept={accept}
        multiple={multiple || directory}
        disabled={disabled}
        tabIndex={-1}
        aria-hidden="true"
        className="hidden"
        data-testid={inputTestId}
        onChange={onChange}
      />
    </>
  );
}

HiddenFileTrigger.displayName = 'HiddenFileTrigger';
