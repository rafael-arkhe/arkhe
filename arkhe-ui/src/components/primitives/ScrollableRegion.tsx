import type * as React from 'react';

import { cn } from '../../lib/cn';

type ScrollableTag = 'div' | 'pre';

export type ScrollableRegionProps<T extends ScrollableTag = 'div'> = {
  /** Underlying semantic element to render (`div` or `pre`). Defaults to `'div'`. */
  as?: T;
  /** Required accessible name announced by assistive technology for `role="region"`. */
  ariaLabel: string;
  className?: string;
  children?: React.ReactNode;
} & Omit<React.ComponentPropsWithoutRef<T>, 'as' | 'role' | 'tabIndex' | 'aria-label'>;

/**
 * Keyboard-focusable scrollable region primitive.
 *
 * Guarantees `tabIndex={0}`, `role="region"`, a non-empty `aria-label`, and a
 * visible `:focus-visible` outline (`focus-ring`) so overflowing tables, JSON
 * blocks, and diagnostic `<pre>` outputs can be scrolled with a keyboard alone
 * (WCAG 2.2 2.1.1 Keyboard, 2.4.7 Focus Visible).
 */
export function ScrollableRegion<T extends ScrollableTag = 'div'>({
  as,
  ariaLabel,
  className,
  children,
  ...rest
}: ScrollableRegionProps<T>) {
  const mergedClassName = cn('focus-ring', className);

  if (as === 'pre') {
    const preProps = rest as React.HTMLAttributes<HTMLPreElement>;
    return (
      /* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */
      <pre
        {...preProps}
        data-slot="scrollable-region"
        className={mergedClassName}
        // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable region must be keyboard-focusable (WCAG 2.1.1)
        tabIndex={0}
        role="region"
        aria-label={ariaLabel}
      >
        {children}
      </pre>
    );
  }

  const divProps = rest as React.HTMLAttributes<HTMLDivElement>;
  return (
    /* biome-ignore lint/a11y/useSemanticElements: scrollable container keeps region role for axe scrollable-region-focusable */
    <div
      {...divProps}
      data-slot="scrollable-region"
      className={mergedClassName}
      // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable region must be keyboard-focusable (WCAG 2.1.1)
      tabIndex={0}
      role="region"
      aria-label={ariaLabel}
    >
      {children}
    </div>
  );
}

ScrollableRegion.displayName = 'ScrollableRegion';
