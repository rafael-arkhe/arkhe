'use client';

import { Grip, Landmark, LayoutGrid, ShieldCheck } from 'lucide-react';
import { type KeyboardEvent, useEffect, useId, useMemo, useRef, useState } from 'react';
import { useLocale } from '../../i18n';
import {
  type ArkheSurfaceId,
  DEFAULT_SURFACE_DESCRIPTIONS,
  getArkheSurfaces,
  type SurfaceDescriptions,
  type SurfaceUrlOverrides,
} from '../../surfaces';

export interface AppLauncherCopy {
  readonly triggerLabel: string;
  readonly menuLabel: string;
  readonly heading: string;
  readonly surfaceDescriptions: Readonly<SurfaceDescriptions>;
}

export type AppLauncherCopyOverrides = Partial<Omit<AppLauncherCopy, 'surfaceDescriptions'>> & {
  readonly surfaceDescriptions?: Partial<SurfaceDescriptions>;
};

export const DEFAULT_APP_LAUNCHER_COPY: Readonly<AppLauncherCopy> = Object.freeze({
  triggerLabel: 'Alternar aplicativo',
  menuLabel: 'Ecossistema Arkhe',
  heading: 'ECOSSISTEMA ARKHE',
  surfaceDescriptions: DEFAULT_SURFACE_DESCRIPTIONS,
});

export function resolveAppLauncherCopy(overrides?: AppLauncherCopyOverrides): AppLauncherCopy {
  if (!overrides) return DEFAULT_APP_LAUNCHER_COPY;
  return {
    triggerLabel: overrides.triggerLabel ?? DEFAULT_APP_LAUNCHER_COPY.triggerLabel,
    menuLabel: overrides.menuLabel ?? DEFAULT_APP_LAUNCHER_COPY.menuLabel,
    heading: overrides.heading ?? DEFAULT_APP_LAUNCHER_COPY.heading,
    surfaceDescriptions: {
      ...DEFAULT_APP_LAUNCHER_COPY.surfaceDescriptions,
      ...overrides.surfaceDescriptions,
    },
  };
}

export interface AppLauncherProps {
  current: ArkheSurfaceId;
  urls?: SurfaceUrlOverrides;
  copy?: AppLauncherCopyOverrides;
  /** Atalho opcional para abrir o modo USF P7 · Unified Studio (`?mode=usf-studio`). */
  usfStudioHref?: string;
}

const SURFACE_ICONS = {
  core: LayoutGrid,
  enterprise: ShieldCheck,
  govtech: Landmark,
} as const;

export function resolveLauncherFocusIndex(
  currentIndex: number,
  key: string,
  itemCount: number,
): number {
  if (itemCount <= 0) return -1;
  switch (key) {
    case 'ArrowDown':
      return (currentIndex + 1 + itemCount) % itemCount;
    case 'ArrowUp':
      return (currentIndex - 1 + itemCount) % itemCount;
    case 'Home':
      return 0;
    case 'End':
      return itemCount - 1;
    default:
      return -1;
  }
}

export interface LauncherKeyTransition {
  readonly open: boolean;
  readonly activeIndex: number;
  readonly focusTarget: 'none' | 'trigger' | 'item';
  readonly preventDefault: boolean;
  readonly stopPropagation: boolean;
}

export function resolveTriggerKeyTransition(
  open: boolean,
  currentIndex: number,
  key: string,
  itemCount: number,
): LauncherKeyTransition | null {
  if (itemCount <= 0) return null;
  const clampedCurrent = Math.max(0, Math.min(currentIndex, itemCount - 1));
  if (key === 'ArrowDown') {
    return {
      open: true,
      activeIndex: 0,
      focusTarget: 'item',
      preventDefault: true,
      stopPropagation: false,
    };
  }
  if (key === 'ArrowUp') {
    return {
      open: true,
      activeIndex: itemCount - 1,
      focusTarget: 'item',
      preventDefault: true,
      stopPropagation: false,
    };
  }
  if (key === 'Enter' || key === ' ') {
    if (open) {
      return {
        open: false,
        activeIndex: clampedCurrent,
        focusTarget: 'trigger',
        preventDefault: true,
        stopPropagation: false,
      };
    }
    return {
      open: true,
      activeIndex: clampedCurrent,
      focusTarget: 'item',
      preventDefault: true,
      stopPropagation: false,
    };
  }
  if (key === 'Escape' && open) {
    return {
      open: false,
      activeIndex: clampedCurrent,
      focusTarget: 'trigger',
      preventDefault: true,
      stopPropagation: true,
    };
  }
  return null;
}

export function resolveMenuKeyTransition(
  activeIndex: number,
  key: string,
  itemCount: number,
): LauncherKeyTransition | null {
  if (key === 'Escape') {
    return {
      open: false,
      activeIndex,
      focusTarget: 'trigger',
      preventDefault: true,
      stopPropagation: true,
    };
  }
  if (key === 'Tab') {
    return {
      open: false,
      activeIndex,
      focusTarget: 'none',
      preventDefault: false,
      stopPropagation: false,
    };
  }
  const nextIndex = resolveLauncherFocusIndex(activeIndex, key, itemCount);
  if (nextIndex >= 0) {
    return {
      open: true,
      activeIndex: nextIndex,
      focusTarget: 'item',
      preventDefault: true,
      stopPropagation: false,
    };
  }
  return null;
}

/**
 * Seletor compartilhado de aplicativos (grade 3x3) para alternar entre
 * Arkhe-Intra Core, Arkhe Enterprise e Arkhe GovTech.
 */
export function AppLauncher({ current, urls, copy, usfStudioHref }: AppLauncherProps) {
  const { catalog } = useLocale();
  const triggerLabel = copy?.triggerLabel ?? catalog.shell.appLauncher.triggerAriaLabel;
  const menuLabel = copy?.menuLabel ?? catalog.shell.appLauncher.menuAriaLabel;
  const heading = copy?.heading ?? catalog.shell.appLauncher.menuHeading;
  const surfaces = useMemo(
    () =>
      getArkheSurfaces(urls, {
        surfaces: catalog.surfaces,
        descriptions: copy?.surfaceDescriptions,
      }),
    [
      urls?.core,
      urls?.enterprise,
      urls?.govtech,
      urls,
      catalog.surfaces,
      copy?.surfaceDescriptions?.core,
      copy?.surfaceDescriptions?.enterprise,
      copy?.surfaceDescriptions?.govtech,
      copy?.surfaceDescriptions,
    ],
  );
  const currentIndex = Math.max(
    0,
    surfaces.findIndex((surface) => surface.id === current),
  );
  const [open, setOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState(currentIndex);
  const menuId = useId();
  const containerRef = useRef<HTMLDivElement>(null);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const itemRefs = useRef<Array<HTMLAnchorElement | null>>([]);
  const pendingFocusIndex = useRef<number | null>(null);

  useEffect(() => {
    if (surfaces.length === 0) {
      setOpen(false);
      return;
    }
    setActiveIndex((previous) => Math.max(0, Math.min(previous, surfaces.length - 1)));
  }, [surfaces.length]);

  useEffect(() => {
    if (!open || pendingFocusIndex.current === null) return;
    const targetIndex = pendingFocusIndex.current;
    pendingFocusIndex.current = null;
    itemRefs.current[targetIndex]?.focus();
  }, [open]);

  useEffect(() => {
    if (!open) return;
    function onPointerDown(event: MouseEvent) {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setOpen(false);
      }
    }
    document.addEventListener('mousedown', onPointerDown);
    return () => {
      document.removeEventListener('mousedown', onPointerDown);
    };
  }, [open]);

  if (surfaces.length === 0) {
    return null;
  }

  function openMenuAt(index: number) {
    if (surfaces.length === 0) return;
    const clamped = Math.max(0, Math.min(index, surfaces.length - 1));
    setActiveIndex(clamped);
    pendingFocusIndex.current = clamped;
    setOpen(true);
  }

  function closeMenu(restoreFocus: boolean) {
    setOpen(false);
    if (restoreFocus) {
      triggerRef.current?.focus();
    }
  }

  function handleTriggerClick() {
    if (open) {
      closeMenu(false);
    } else {
      openMenuAt(currentIndex);
    }
  }

  function handleTriggerKeyDown(event: KeyboardEvent<HTMLButtonElement>) {
    const transition = resolveTriggerKeyTransition(open, currentIndex, event.key, surfaces.length);
    if (!transition) return;
    if (transition.preventDefault) event.preventDefault();
    if (transition.stopPropagation) event.stopPropagation();
    if (transition.open) {
      openMenuAt(transition.activeIndex);
    } else {
      closeMenu(transition.focusTarget === 'trigger');
    }
  }

  function handleMenuKeyDown(event: KeyboardEvent<HTMLDivElement>) {
    const transition = resolveMenuKeyTransition(activeIndex, event.key, surfaces.length);
    if (!transition) return;
    if (transition.preventDefault) event.preventDefault();
    if (transition.stopPropagation) event.stopPropagation();
    if (!transition.open) {
      closeMenu(transition.focusTarget === 'trigger');
      return;
    }
    setActiveIndex(transition.activeIndex);
    if (transition.focusTarget === 'item') {
      itemRefs.current[transition.activeIndex]?.focus();
    }
  }

  return (
    <div className="arkhe-launcher" ref={containerRef}>
      <button
        ref={triggerRef}
        type="button"
        className="arkhe-launcher-btn"
        aria-label={triggerLabel}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-controls={open ? menuId : undefined}
        onClick={handleTriggerClick}
        onKeyDown={handleTriggerKeyDown}
      >
        <Grip size={19} aria-hidden="true" />
      </button>
      {open ? (
        <div
          id={menuId}
          className="arkhe-launcher-menu"
          role="menu"
          aria-label={menuLabel}
          onKeyDown={handleMenuKeyDown}
        >
          <div id={`${menuId}-heading`} className="arkhe-launcher-heading" role="presentation">
            {heading}
          </div>
          {/* biome-ignore lint/a11y/useSemanticElements: WAI-ARIA menu requires role="group" to group menuitem children */}
          <div role="group" aria-labelledby={`${menuId}-heading`}>
            {surfaces.map((surface, index) => {
              const Icon = SURFACE_ICONS[surface.id];
              const isCurrent = surface.id === current;
              return (
                <a
                  key={surface.id}
                  ref={(element) => {
                    itemRefs.current[index] = element;
                  }}
                  role="menuitem"
                  href={surface.href}
                  tabIndex={index === activeIndex ? 0 : -1}
                  className={`arkhe-launcher-item${isCurrent ? ' active' : ''}`}
                  aria-current={isCurrent ? 'page' : undefined}
                  onFocus={() => setActiveIndex(index)}
                  onClick={() => setOpen(false)}
                >
                  <span className={`arkhe-launcher-icon ${surface.id}`} aria-hidden="true">
                    <Icon size={18} />
                  </span>
                  <span className="arkhe-launcher-copy">
                    <strong>{surface.name}</strong>
                    <small>{surface.description}</small>
                  </span>
                </a>
              );
            })}
            {usfStudioHref ? (
              <a
                role="menuitem"
                href={usfStudioHref}
                tabIndex={-1}
                className="arkhe-launcher-item"
                data-testid="launcher-usf-studio-link"
                onClick={() => setOpen(false)}
              >
                <span className="arkhe-launcher-icon core" aria-hidden="true">
                  <LayoutGrid size={18} />
                </span>
                <span className="arkhe-launcher-copy">
                  <strong>{catalog.app.workflows.usfStudio.navLabel}</strong>
                  <small>{catalog.app.workflows.usfStudio.title}</small>
                </span>
              </a>
            ) : null}
          </div>
        </div>
      ) : null}
    </div>
  );
}
