import { ChevronDown, ChevronRight } from 'lucide-react';
import * as React from 'react';

import { useLocale } from '../../i18n';
import { ScrollableRegion } from './ScrollableRegion';

export interface TechnicalDetailsProps {
  /** Raw diagnostic or technical detail text rendered inside the `<pre>` region. */
  detail: string;
  /** Accessible label for the scrollable technical details `<pre>` region. */
  ariaLabel: string;
  /** Optional custom toggle button label. Defaults to the localized catalog label. */
  toggleLabel?: string;
  /**
   * Optional prefix used to generate `data-testid` attributes:
   * - `${testIdPrefix}-details` on the root wrapper
   * - `${testIdPrefix}-details-toggle` on the disclosure button
   * - `${testIdPrefix}-details-panel` on the collapsible panel
   */
  testIdPrefix?: string;
  /** Optional controlled open state. When omitted, the component manages its own state. */
  open?: boolean;
  /** Optional callback invoked when the disclosure button is activated. */
  onToggle?: () => void;
}

/**
 * Shared accessible disclosure for technical error logs and raw diagnostic output.
 *
 * Uses `ScrollableRegion` (`as="pre"`) so overflowing technical details always
 * expose `tabIndex={0}`, `role="region"`, a localized `aria-label`, and a
 * visible `:focus-visible` indicator.
 */
export function TechnicalDetails({
  detail,
  ariaLabel,
  toggleLabel,
  testIdPrefix,
  open,
  onToggle,
}: TechnicalDetailsProps) {
  const { catalog } = useLocale();
  const [internalOpen, setInternalOpen] = React.useState(false);
  const panelId = React.useId();

  const isControlled = open !== undefined;
  const isOpen = isControlled ? open : internalOpen;
  const resolvedToggleLabel = toggleLabel ?? catalog.app.technicalDetails.toggleLabel;

  const handleToggle = () => {
    if (!isControlled) {
      setInternalOpen((prev) => !prev);
    }
    onToggle?.();
  };

  return (
    <div
      className="app-tech-details"
      data-slot="technical-details"
      data-testid={testIdPrefix ? `${testIdPrefix}-details` : undefined}
    >
      <button
        type="button"
        className="app-tech-details__trigger"
        aria-expanded={isOpen}
        aria-controls={panelId}
        data-testid={testIdPrefix ? `${testIdPrefix}-details-toggle` : undefined}
        onClick={handleToggle}
      >
        {isOpen ? (
          <ChevronDown
            size={14}
            strokeWidth={2}
            className="app-tech-details__chevron"
            aria-hidden="true"
          />
        ) : (
          <ChevronRight
            size={14}
            strokeWidth={2}
            className="app-tech-details__chevron"
            aria-hidden="true"
          />
        )}
        <span>{resolvedToggleLabel}</span>
      </button>
      <div
        id={panelId}
        className="app-tech-details__panel"
        hidden={!isOpen}
        data-testid={testIdPrefix ? `${testIdPrefix}-details-panel` : undefined}
      >
        <ScrollableRegion as="pre" className="app-failure__detail" ariaLabel={ariaLabel}>
          {detail}
        </ScrollableRegion>
      </div>
    </div>
  );
}

TechnicalDetails.displayName = 'TechnicalDetails';
