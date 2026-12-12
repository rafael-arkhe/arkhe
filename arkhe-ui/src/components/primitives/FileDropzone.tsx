import { cva, type VariantProps } from 'class-variance-authority';
import { Upload } from 'lucide-react';
import * as React from 'react';

import { useLocale } from '../../i18n';
import { cn } from '../../lib/cn';

export const fileDropzoneVariants = cva(
  [
    'flex w-full flex-col items-center justify-center text-center',
    'rounded-panel border border-dashed transition-colors select-none',
    'focus-ring',
  ],
  {
    variants: {
      state: {
        idle: 'cursor-pointer border-border-control bg-panel hover:border-brand hover:bg-control',
        dragOver: 'cursor-copy border-brand bg-control',
        error: 'cursor-pointer border-danger bg-status-error-bg',
        disabled: 'cursor-not-allowed border-border-default bg-panel opacity-50',
      },
      size: {
        compact:
          'flex-col items-start gap-3 px-4 py-4 text-left sm:flex-row sm:items-center sm:justify-between',
        sm: 'px-4 py-5',
        md: 'px-6 py-8',
        lg: 'px-8 py-10',
      },
    },
    defaultVariants: {
      state: 'idle',
      size: 'md',
    },
  },
);

export type FileDropzoneProps = Omit<
  React.ComponentPropsWithRef<'div'>,
  'onDrop' | 'onDragEnter' | 'onDragOver' | 'onDragLeave' | 'children'
> &
  Omit<VariantProps<typeof fileDropzoneVariants>, 'state'> & {
    /** Chamado quando o utilizador solta ou selecciona um ou mais ficheiros. */
    onFilesSelected: (files: File[]) => void;
    /** Texto principal e nome acessível do controlo. */
    label: string;
    /** Atributo `data-testid` opcional aplicado ao texto principal. */
    labelTestId?: string;
    /** Linha auxiliar por baixo do texto principal (formatos, limite, etc.). */
    description?: string;
    /** Texto do botão visual de selecção de ficheiros. Passe `null` para ocultar quando houver acções explícitas. */
    buttonLabel?: string | null;
    /** Acções complementares renderizadas fora do alvo `role="button"` (evita `nested-interactive`). */
    actions?: React.ReactNode | ((controls: { openPicker: () => void }) => React.ReactNode);
    /** Filtro MIME/extensões encaminhado ao `<input type="file">`. */
    accept?: string;
    /** Permite seleccionar vários ficheiros de uma só vez. Por omissão `true`. */
    multiple?: boolean;
    /** Desactiva o arrasto e o selector de ficheiros. */
    disabled?: boolean;
    /** Marca o controlo como inválido (`aria-invalid` e contorno de erro). */
    invalid?: boolean;
    /** Anúncio educado (`aria-live="polite"`) para ficheiros carregados/removidos. */
    statusAnnouncement?: string;
    /** Anúncio urgente (`role="alert"`) para rejeições ou erros de leitura. */
    errorAnnouncement?: string;
  };

/**
 * `FileDropzone` combina uma zona de arrasto com um selector de ficheiros
 * acessível por teclado (`Enter` / `Space`) e rato.
 *
 * Sem elementos interactivos aninhados: o rótulo visual do botão é um `<span>`
 * decorativo dentro de um único alvo com `role="button"`, garantindo uma
 * paragem limpa de `Tab` e conformidade com `nested-interactive`.
 */
export function FileDropzone({
  className,
  size,
  onFilesSelected,
  label,
  labelTestId,
  description,
  buttonLabel,
  actions,
  accept,
  multiple = true,
  disabled = false,
  invalid = false,
  statusAnnouncement,
  errorAnnouncement,
  id,
  'aria-describedby': ariaDescribedBy,
  onKeyDown,
  onClick,
  ...props
}: FileDropzoneProps) {
  const { catalog } = useLocale();
  const resolvedButtonLabel =
    buttonLabel === null
      ? null
      : (buttonLabel ?? catalog.primitives.fileDropzone.defaultButtonLabel);
  const inputRef = React.useRef<HTMLInputElement>(null);
  const dragDepthRef = React.useRef(0);
  const [isDragOver, setIsDragOver] = React.useState(false);

  const generatedId = React.useId();
  const labelId = `${id ?? generatedId}-label`;
  const descriptionId = description ? `${id ?? generatedId}-desc` : undefined;
  const errorId = errorAnnouncement ? `${id ?? generatedId}-error` : undefined;
  const describedBy =
    [descriptionId, errorId, ariaDescribedBy].filter(Boolean).join(' ') || undefined;

  const visualState = disabled ? 'disabled' : isDragOver ? 'dragOver' : invalid ? 'error' : 'idle';

  const openPicker = () => {
    if (disabled) return;
    inputRef.current?.click();
  };

  const handleFiles = (fileList: FileList | null) => {
    if (disabled || !fileList || fileList.length === 0) return;
    onFilesSelected(Array.from(fileList));
  };

  const handleClick: React.MouseEventHandler<HTMLDivElement> = (event) => {
    onClick?.(event);
    if (event.defaultPrevented) return;
    openPicker();
  };

  const handleKeyDown: React.KeyboardEventHandler<HTMLDivElement> = (event) => {
    onKeyDown?.(event);
    if (event.defaultPrevented) return;
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault();
      openPicker();
    }
  };

  const handleDragEnter: React.DragEventHandler<HTMLDivElement> = (event) => {
    event.preventDefault();
    if (disabled) return;
    dragDepthRef.current += 1;
    setIsDragOver(true);
  };

  const handleDragOver: React.DragEventHandler<HTMLDivElement> = (event) => {
    event.preventDefault();
    if (disabled) return;
    if (event.dataTransfer) {
      event.dataTransfer.dropEffect = 'copy';
    }
  };

  const handleDragLeave: React.DragEventHandler<HTMLDivElement> = (event) => {
    event.preventDefault();
    if (disabled) return;
    dragDepthRef.current = Math.max(0, dragDepthRef.current - 1);
    if (dragDepthRef.current === 0) {
      setIsDragOver(false);
    }
  };

  const handleDrop: React.DragEventHandler<HTMLDivElement> = (event) => {
    event.preventDefault();
    dragDepthRef.current = 0;
    setIsDragOver(false);
    if (disabled) return;
    handleFiles(event.dataTransfer?.files ?? null);
  };

  const handleInputChange: React.ChangeEventHandler<HTMLInputElement> = (event) => {
    handleFiles(event.target.files);
    // Limpa o valor para permitir voltar a seleccionar o mesmo ficheiro.
    event.target.value = '';
  };

  return (
    <div data-slot="file-dropzone-root" className="w-full">
      <input
        ref={inputRef}
        data-slot="file-dropzone-input"
        type="file"
        accept={accept}
        multiple={multiple}
        disabled={disabled}
        tabIndex={-1}
        aria-hidden="true"
        className="hidden"
        onChange={handleInputChange}
      />

      {/* biome-ignore lint/a11y/useSemanticElements: dropzone container handles drag-and-drop and keyboard activation */}
      <div
        id={id}
        data-slot="file-dropzone"
        data-state={visualState}
        data-size={size ?? 'md'}
        role="button"
        tabIndex={disabled ? -1 : 0}
        aria-labelledby={labelId}
        aria-describedby={describedBy}
        aria-disabled={disabled || undefined}
        aria-invalid={invalid || undefined}
        onClick={handleClick}
        onKeyDown={handleKeyDown}
        onDragEnter={handleDragEnter}
        onDragOver={handleDragOver}
        onDragLeave={handleDragLeave}
        onDrop={handleDrop}
        className={cn(fileDropzoneVariants({ state: visualState, size }), className)}
        {...props}
      >
        {size === 'compact' ? (
          <>
            <div className="flex max-w-full min-w-0 flex-wrap items-center gap-3">
              <span
                aria-hidden="true"
                className="inline-flex size-10 shrink-0 items-center justify-center rounded-control border border-border-default bg-control text-brand"
              >
                <Upload className="size-5" strokeWidth={1.75} />
              </span>

              <div className="flex max-w-full min-w-0 flex-1 flex-col gap-0.5">
                <span
                  id={labelId}
                  data-testid={labelTestId}
                  className="break-words text-sm font-medium text-fg"
                >
                  {label}
                </span>

                {description && (
                  <span id={descriptionId} className="break-words text-xs text-fg-muted">
                    {description}
                  </span>
                )}
              </div>
            </div>

            {resolvedButtonLabel !== null && (
              <span
                aria-hidden="true"
                className="inline-flex max-w-full shrink-0 items-center justify-center rounded-control border border-border-control bg-control px-3.5 py-1.5 text-xs font-medium text-fg whitespace-normal break-words transition-colors"
              >
                {resolvedButtonLabel}
              </span>
            )}
          </>
        ) : (
          <>
            <span
              aria-hidden="true"
              className="mb-3.5 inline-flex size-10 items-center justify-center rounded-control border border-border-default bg-control text-brand"
            >
              <Upload className="size-5" strokeWidth={1.75} />
            </span>

            <span id={labelId} data-testid={labelTestId} className="text-sm font-medium text-fg">
              {label}
            </span>

            {description && (
              <span id={descriptionId} className="mt-1.5 text-xs text-fg-muted">
                {description}
              </span>
            )}

            {resolvedButtonLabel !== null && (
              <span
                aria-hidden="true"
                className="mt-4 inline-flex items-center justify-center rounded-control border border-border-control bg-control px-3.5 py-1.5 text-xs font-medium text-fg transition-colors"
              >
                {resolvedButtonLabel}
              </span>
            )}
          </>
        )}
      </div>

      {actions !== undefined && (
        <div
          data-slot="file-dropzone-actions"
          className="mt-3 flex flex-wrap items-center justify-end gap-3"
        >
          {typeof actions === 'function' ? actions({ openPicker }) : actions}
        </div>
      )}

      {statusAnnouncement !== undefined && (
        <p
          data-slot="file-dropzone-status"
          role="status"
          aria-live="polite"
          aria-atomic="true"
          className="sr-only"
        >
          {statusAnnouncement}
        </p>
      )}

      {errorAnnouncement && (
        <p
          id={errorId}
          data-slot="file-dropzone-error"
          role="alert"
          className="mt-2 text-xs text-danger"
        >
          {errorAnnouncement}
        </p>
      )}
    </div>
  );
}
