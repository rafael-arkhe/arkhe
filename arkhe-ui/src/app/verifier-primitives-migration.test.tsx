import { LocaleProvider, PT_BR, TabPanel } from '@arkhe/ui';
import axe from 'axe-core';
import { useState } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

vi.mock('./verify-adapter', () => ({}));

import { cleanupAll, click, render } from '../../test/render';
import { OvbAuditConsole } from './OvbAuditConsole';
import { TrustRootSelector } from './TrustRootSelector';
import { VerifierShell } from './VerifierShell';
import type { OvbVerificationReport } from './verify-protocol';

afterEach(() => {
  cleanupAll();
});

function ShellHarness() {
  const [tab, setTab] = useState<'ovb' | 'legacy'>('ovb');
  return (
    <LocaleProvider>
      <VerifierShell
        tabs={[
          { id: 'ovb', label: 'Pacote .ovb' },
          { id: 'legacy', label: 'Atestado JSON' },
        ]}
        activeTab={tab}
        onTabChange={setTab}
        navAriaLabel="Modos de verificação"
      >
        <TabPanel value="ovb">Painel OVB</TabPanel>
        <TabPanel value="legacy">Painel legado</TabPanel>
      </VerifierShell>
    </LocaleProvider>
  );
}

const SAMPLE_REPORT: OvbVerificationReport = {
  ok: true,
  verdictKind: 'verified',
  passedPhases: 2,
  totalPhases: 2,
  passedChecks: 2,
  totalChecks: 2,
  phases: [
    {
      number: 1,
      key: 'zip_parse',
      label: 'Estrutura',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [{ id: '1.1', label: 'Manifesto válido', ok: true, detail: null }],
      error: null,
    },
    {
      number: 10,
      key: 'final_verdict',
      label: 'Veredito',
      ok: true,
      passedChecks: 1,
      totalChecks: 1,
      checks: [{ id: '10.1', label: 'Assinatura válida', ok: true, detail: null }],
      error: null,
    },
  ],
  receipts: [
    {
      index: 0,
      path: 'receipts/01.cbor',
      receiptId: 'AFIR-01',
      blake3Hex: 'a'.repeat(64),
      expectedBlake3Hex: 'a'.repeat(64),
      ok: true,
      error: null,
    },
  ],
  metadata: {
    formatVersion: 2,
    bundleId: 'b'.repeat(64),
    algorithm: 'ML-DSA-65 / BLAKE3',
    mmrRoot: 'c'.repeat(64),
    computedMmrRoot: 'c'.repeat(64),
    wasmDigest: 'e'.repeat(64),
    policyDigest: 'd'.repeat(64),
    receiptCount: 1,
    archiveBytes: 2048,
  },
  error: null,
};

describe('Migrated verifier controls use @arkhe/ui primitives', () => {
  it('VerifierShell renders TabList and Tab using @arkhe/ui primitives without .ovb-tabs classes', async () => {
    const { container } = render(<ShellHarness />);
    const tabList = container.querySelector('[data-slot="tab-list"]');
    const ovbTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-ovb"]');
    const legacyTab = container.querySelector<HTMLButtonElement>('[data-testid="nav-tab-legacy"]');

    expect(tabList).not.toBeNull();
    expect(tabList?.className).toContain('border-border-control');
    expect(tabList?.className).not.toContain('ovb-tabs');
    expect(ovbTab?.className).not.toContain('ovb-tabs__item');
    expect(ovbTab?.getAttribute('aria-selected')).toBe('true');

    if (legacyTab) click(legacyTab);
    expect(legacyTab?.getAttribute('aria-selected')).toBe('true');

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('TrustRootSelector renders Select, Button, and Badge primitives with preserved testids', async () => {
    const { container } = render(
      <LocaleProvider>
        <TrustRootSelector collapsible defaultExpanded />
      </LocaleProvider>,
    );

    const select = container.querySelector('[data-testid="trust-root-profile-select"]');
    const importBtn = container.querySelector('[data-testid="trust-root-import-btn"]');
    const exportBtn = container.querySelector('[data-testid="trust-root-export-btn"]');
    const toggleBtn = container.querySelector('[data-testid="trust-root-toggle-btn"]');
    const kindBadge = container.querySelector('[data-testid="trust-root-kind-badge"]');

    expect(select?.getAttribute('data-slot')).toBe('select');
    expect(importBtn?.getAttribute('data-slot')).toBe('button');
    expect(importBtn?.getAttribute('data-variant')).toBe('secondary');
    expect(exportBtn?.getAttribute('data-slot')).toBe('button');
    expect(toggleBtn?.getAttribute('data-slot')).toBe('button');
    expect(toggleBtn?.getAttribute('data-variant')).toBe('ghost');
    expect(kindBadge?.getAttribute('data-slot')).toBe('badge');

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });

  it('OvbAuditConsole renders Input, SegmentedControl, and Button primitives with preserved testids', async () => {
    const onSimulateTamper = vi.fn();
    const { container } = render(
      <LocaleProvider>
        <OvbAuditConsole
          bundleName="demo.ovb"
          report={SAMPLE_REPORT}
          verifying={false}
          disabled={false}
          tamperedReceiptIndex={null}
          catalog={PT_BR}
          onSimulateTamper={onSimulateTamper}
          onRestoreOriginal={vi.fn()}
        />
      </LocaleProvider>,
    );

    const phaseFilterAll = container.querySelector('[data-testid="phase-filter-all"]');
    expect(phaseFilterAll?.getAttribute('data-slot')).toBe('segmented-control-item');
    expect(phaseFilterAll?.getAttribute('aria-pressed')).toBe('true');

    const receiptsTab = container.querySelector<HTMLButtonElement>('[data-testid="tab-receipts"]');
    if (receiptsTab) click(receiptsTab);

    const searchInput = container.querySelector('[data-testid="receipt-search-input"]');
    const receiptFilterAll = container.querySelector('[data-testid="receipt-filter-all"]');
    const tamperBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-tamper-receipt-0"]',
    );

    expect(searchInput?.getAttribute('data-slot')).toBe('input');
    expect(receiptFilterAll?.getAttribute('data-slot')).toBe('segmented-control-item');
    expect(tamperBtn?.getAttribute('data-slot')).toBe('button');
    expect(tamperBtn?.getAttribute('data-variant')).toBe('secondary');

    if (tamperBtn) click(tamperBtn);
    expect(onSimulateTamper).toHaveBeenCalledWith(0);

    const results = await axe.run(container);
    expect(results.violations).toEqual([]);
  });
});
