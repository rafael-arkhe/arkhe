import axe from 'axe-core';
import { useState } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { click, render } from '../../../test/render';
import { LocaleProvider, PT_BR } from '../../i18n';
import { HiddenFileTrigger } from './HiddenFileTrigger';
import { ScrollableRegion } from './ScrollableRegion';
import { TechnicalDetails } from './TechnicalDetails';

function ControlledTechnicalDetailsHost() {
  const [open, setOpen] = useState(false);
  return (
    <TechnicalDetails
      detail="raw log line"
      ariaLabel="Detalhes controlados"
      toggleLabel="Expandir log"
      testIdPrefix="ctrl"
      open={open}
      onToggle={() => setOpen((prev) => !prev)}
    />
  );
}

describe('HiddenFileTrigger', () => {
  it('renders hidden native file input outside tab order without aria-label and invokes click from render-prop trigger', async () => {
    const onChange = vi.fn();
    const { container } = render(
      <HiddenFileTrigger
        accept=".json,application/json"
        inputTestId="trust-root-import-input"
        onChange={onChange}
      >
        {({ open, disabled }) => (
          <button type="button" data-testid="btn-upload-ovb" disabled={disabled} onClick={open}>
            Importar arquivo
          </button>
        )}
      </HiddenFileTrigger>,
    );

    const input = container.querySelector<HTMLInputElement>(
      '[data-testid="trust-root-import-input"]',
    );
    const button = container.querySelector<HTMLButtonElement>('[data-testid="btn-upload-ovb"]');

    expect(input).not.toBeNull();
    expect(button).not.toBeNull();
    expect(input?.type).toBe('file');
    expect(input?.accept).toBe('.json,application/json');
    expect(input?.tabIndex).toBe(-1);
    expect(input?.getAttribute('aria-hidden')).toBe('true');
    expect(input?.getAttribute('aria-label')).toBeNull();
    expect(input?.className).toContain('hidden');

    const inputClickSpy = vi.spyOn(input as HTMLInputElement, 'click');
    click(button as HTMLButtonElement);
    expect(inputClickSpy).toHaveBeenCalledTimes(1);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('supports default button rendering and blocks input activation when disabled', () => {
    const onChange = vi.fn();
    const { container } = render(
      <HiddenFileTrigger
        accept=".ovb"
        disabled
        buttonTestId="default-trigger-btn"
        inputTestId="default-trigger-input"
        onChange={onChange}
      >
        Selecionar pacote
      </HiddenFileTrigger>,
    );

    const button = container.querySelector<HTMLButtonElement>(
      '[data-testid="default-trigger-btn"]',
    );
    const input = container.querySelector<HTMLInputElement>(
      '[data-testid="default-trigger-input"]',
    );
    expect(button?.disabled).toBe(true);
    expect(input?.disabled).toBe(true);

    const inputClickSpy = vi.spyOn(input as HTMLInputElement, 'click');
    click(button as HTMLButtonElement);
    expect(inputClickSpy).not.toHaveBeenCalled();
  });
});

describe('ScrollableRegion', () => {
  it('renders a keyboard-focusable div region with required aria-label and focus-ring class', async () => {
    const { container } = render(
      <ScrollableRegion className="ovb-table-wrap" ariaLabel="Tabela de recibos AFiR">
        <table>
          <tbody>
            <tr>
              <td>Recibo 01</td>
            </tr>
          </tbody>
        </table>
      </ScrollableRegion>,
    );

    const region = container.querySelector<HTMLDivElement>('div.ovb-table-wrap');
    expect(region).not.toBeNull();
    expect(region?.getAttribute('data-slot')).toBe('scrollable-region');
    expect(region?.getAttribute('role')).toBe('region');
    expect(region?.getAttribute('tabindex')).toBe('0');
    expect(region?.getAttribute('aria-label')).toBe('Tabela de recibos AFiR');
    expect(region?.className).toContain('focus-ring');

    region?.focus();
    expect(document.activeElement).toBe(region);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('renders a keyboard-focusable pre region when as="pre"', async () => {
    const { container } = render(
      <ScrollableRegion as="pre" className="ovb-json-pre" ariaLabel="Relatório JSON">
        <code>{'{"ok":true}'}</code>
      </ScrollableRegion>,
    );

    const region = container.querySelector<HTMLPreElement>('pre.ovb-json-pre');
    expect(region).not.toBeNull();
    expect(region?.tagName).toBe('PRE');
    expect(region?.getAttribute('role')).toBe('region');
    expect(region?.getAttribute('tabindex')).toBe('0');
    expect(region?.getAttribute('aria-label')).toBe('Relatório JSON');
    expect(region?.className).toContain('focus-ring');

    region?.focus();
    expect(document.activeElement).toBe(region);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});

describe('TechnicalDetails', () => {
  it('toggles uncontrolled disclosure and renders focusable scrollable <pre> region', async () => {
    const { container } = render(
      <LocaleProvider>
        <TechnicalDetails
          detail="ERR_SIGNATURE_MISMATCH: ML-DSA-65"
          ariaLabel="Detalhes técnicos da falha"
          testIdPrefix="sample-error"
        />
      </LocaleProvider>,
    );

    const root = container.querySelector('[data-testid="sample-error-details"]');
    const toggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="sample-error-details-toggle"]',
    );
    const panel = container.querySelector<HTMLElement>(
      '[data-testid="sample-error-details-panel"]',
    );
    const pre = container.querySelector<HTMLPreElement>('pre.app-failure__detail');

    expect(root).not.toBeNull();
    expect(toggle?.textContent).toContain(PT_BR.app.technicalDetails.toggleLabel);
    expect(toggle?.getAttribute('aria-expanded')).toBe('false');
    expect(panel?.hidden).toBe(true);

    click(toggle as HTMLButtonElement);
    expect(toggle?.getAttribute('aria-expanded')).toBe('true');
    expect(panel?.hidden).toBe(false);

    expect(pre).not.toBeNull();
    expect(pre?.getAttribute('tabindex')).toBe('0');
    expect(pre?.getAttribute('role')).toBe('region');
    expect(pre?.getAttribute('aria-label')).toBe('Detalhes técnicos da falha');
    expect(pre?.textContent).toBe('ERR_SIGNATURE_MISMATCH: ML-DSA-65');

    pre?.focus();
    expect(document.activeElement).toBe(pre);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('supports controlled open/onToggle and custom toggleLabel', () => {
    const { container } = render(<ControlledTechnicalDetailsHost />);
    const toggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="ctrl-details-toggle"]',
    );
    const panel = container.querySelector<HTMLElement>('[data-testid="ctrl-details-panel"]');

    expect(toggle?.textContent).toContain('Expandir log');
    expect(panel?.hidden).toBe(true);

    click(toggle as HTMLButtonElement);
    expect(panel?.hidden).toBe(false);
  });
});
