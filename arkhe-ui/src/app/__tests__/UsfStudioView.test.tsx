import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, render } from '../../../test/render';
import * as browserIo from '../browser-io';
import { UsfStudioView } from '../UsfStudioView';
import {
  buildUsfStudioAuditBundle,
  canonicalizeRfc8785Jcs,
  exportUsfBundleRfc8785Jcs,
  filterNegativeVectors,
  filterXcfFindings,
  INITIAL_CONFORMANCE_TESTS,
  INITIAL_NEGATIVE_VECTORS,
  resolveNegativeVectorDetail,
  resolveXcfFindingDetail,
  USF_AUTHORITY_BANNER,
  USF_JCS_EXPORTER,
  USF_XCF_FINDINGS,
  type UsfStudioAuditBundle,
} from '../usf-studio-model';

function makeValidAuditBundle(): UsfStudioAuditBundle {
  return buildUsfStudioAuditBundle({
    activeView: 'conformance',
    profile: 'USF-C4-SECURITY',
    fsTests: INITIAL_CONFORMANCE_TESTS,
    negVectors: INITIAL_NEGATIVE_VECTORS,
    reviewedXcfIds: new Set(['XCF-001']),
    quarantineActiveCount: 2,
  });
}

function renderUsfStudio(props: Parameters<typeof UsfStudioView>[0] = {}) {
  return render(
    <LocaleProvider defaultLocale="pt-BR">
      <ThemeProvider>
        <LiveAnnouncerProvider>
          <UsfStudioView {...props} />
        </LiveAnnouncerProvider>
      </ThemeProvider>
    </LocaleProvider>,
  );
}

describe('UsfStudioView — filtros por categoria/portão, inspeção NEG/XCF, RFC 8785 JCS fail-closed e WCAG 2.2 AA', () => {
  afterEach(() => {
    cleanupAll();
    document.documentElement.removeAttribute('data-theme');
    vi.restoreAllMocks();
  });

  it('preserva integralmente os quatro portões normativos obrigatórios na barra de autoridade em pt-BR', () => {
    const { container } = renderUsfStudio({ initialView: 'workspace' });

    expect(
      container.querySelector('[data-testid="usf-no-security-authority"]')?.textContent,
    ).toContain('Sem autoridade de segurança');
    expect(container.querySelector('[data-testid="usf-policy-authority"]')?.textContent).toContain(
      'USF-FND-003',
    );
    expect(container.querySelector('[data-testid="usf-freeze-gate-badge"]')?.textContent).toContain(
      'Freeze Gate: NOT_AUTHORIZED',
    );
    expect(container.querySelector('[data-testid="usf-rc4-source-status"]')?.textContent).toContain(
      'ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED',
    );
    expect(USF_AUTHORITY_BANNER.originalRc4SourceStatus).toBe('NOT_RECOVERED');
  });

  it('filtra vetores NEG e achados XCF por categoria e portão normativo via UsfFilterCriteria e na interface', () => {
    // Validação pura do contrato de filtro
    const depFreezeVectors = filterNegativeVectors(INITIAL_NEGATIVE_VECTORS, {
      category: 'DEP_HOST',
      normativeGate: 'FREEZE_GATE',
      search: '',
    });
    expect(depFreezeVectors.map((v) => v.id)).toEqual(['NEG-017', 'NEG-029', 'NEG-031', 'NEG-032']);

    const blockerRc4Findings = filterXcfFindings(USF_XCF_FINDINGS, {
      category: 'BLOCKER',
      normativeGate: 'RC4_CANON_NOT_RECOVERED',
      search: '',
    });
    expect(blockerRc4Findings.map((f) => f.id)).toEqual(['XCF-002', 'XCF-003', 'XCF-004']);

    // Validação de consumidor na UI — aba de vetores NEG
    const { container } = renderUsfStudio({ initialView: 'conformance' });
    const negTabBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-conf-tab-neg"]',
    );
    expect(negTabBtn).not.toBeNull();
    act(() => {
      negTabBtn?.click();
    });

    expect(container.querySelector('[data-testid="usf-neg-filter-count"]')?.textContent).toContain(
      'Exibindo 35 de 35 vetores',
    );

    const depCatBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-neg-cat-DEP_HOST"]',
    );
    const freezeGateBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-neg-gate-FREEZE_GATE"]',
    );
    act(() => {
      depCatBtn?.click();
      freezeGateBtn?.click();
    });

    expect(depCatBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(freezeGateBtn?.getAttribute('aria-pressed')).toBe('true');
    expect(container.querySelector('[data-testid="usf-neg-filter-count"]')?.textContent).toContain(
      'Exibindo 4 de 35 vetores',
    );

    const clearNegBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-neg-clear-filters"]',
    );
    expect(clearNegBtn).not.toBeNull();
    act(() => {
      clearNegBtn?.click();
    });
    expect(container.querySelector('[data-testid="usf-neg-filter-count"]')?.textContent).toContain(
      'Exibindo 35 de 35 vetores',
    );

    // Validação de consumidor na UI — visão XCF
    const xcfNavBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-nav-xcf-review"]',
    );
    act(() => {
      xcfNavBtn?.click();
    });

    const xcfBlockerBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-xcf-filter-BLOCKER"]',
    );
    const xcfRc4Btn = container.querySelector<HTMLButtonElement>(
      '[data-testid="usf-xcf-gate-RC4_CANON_NOT_RECOVERED"]',
    );
    act(() => {
      xcfBlockerBtn?.click();
      xcfRc4Btn?.click();
    });

    expect(container.querySelector('[data-testid="usf-xcf-filter-count"]')?.textContent).toContain(
      'Exibindo 3 de 9 achados',
    );
  });

  it('abre painel de inspeção detalhada NEG e XCF com navegação cruzada bidirecional NEG <-> XCF', () => {
    const neg28 = INITIAL_NEGATIVE_VECTORS.find((v) => v.id === 'NEG-028');
    expect(neg28).toBeDefined();
    if (!neg28) throw new Error('NEG-028 ausente no catálogo.');
    const negDetail = resolveNegativeVectorDetail(neg28);
    expect(negDetail.freezeGateImpact).toBe('BLOCKS_FREEZE');
    expect(negDetail.relatedXcfIds).toContain('XCF-002');
    expect(negDetail.originalRc4SourceStatus).toBe('NOT_RECOVERED');

    const xcf02 = USF_XCF_FINDINGS.find((f) => f.id === 'XCF-002');
    expect(xcf02).toBeDefined();
    if (!xcf02) throw new Error('XCF-002 ausente no catálogo.');
    const xcfDetail = resolveXcfFindingDetail(xcf02, new Set(['XCF-002']));
    expect(xcfDetail.reviewed).toBe(true);
    expect(xcfDetail.relatedNegIds).toContain('NEG-028');

    const { container } = renderUsfStudio({ initialView: 'conformance' });
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-conf-tab-neg"]')?.click();
    });
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-inspect-NEG-028"]')?.click();
    });

    const negInspector = container.querySelector<HTMLElement>('[data-testid="usf-neg-inspector"]');
    expect(negInspector).not.toBeNull();
    expect(negInspector?.textContent).toContain('NEG-028');
    expect(negInspector?.textContent).toContain('BLOCKS_FREEZE');
    expect(negInspector?.textContent).toContain('USF-FND-003');
    expect(negInspector?.textContent).toContain('NOT_AUTHORIZED');
    expect(negInspector?.textContent).toContain('ORIGINAL_RC4_SOURCE_127ED848');
    expect(negInspector?.textContent).toContain('NOT_RECOVERED');

    // Navegação cruzada NEG-028 -> XCF-002
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-neg-jump-XCF-002"]')?.click();
    });

    const xcfDrawer = container.querySelector<HTMLElement>('[data-testid="usf-xcf-drawer"]');
    expect(xcfDrawer).not.toBeNull();
    expect(xcfDrawer?.textContent).toContain('XCF-002');
    expect(xcfDrawer?.textContent).toContain('BLOCKS_FREEZE');
    expect(xcfDrawer?.textContent).toContain('ORIGINAL_RC4_SOURCE_127ED848');
    expect(xcfDrawer?.textContent).toContain('NOT_RECOVERED');

    // Navegação cruzada XCF-002 -> NEG-016
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-xcf-jump-NEG-016"]')?.click();
    });
    const neg16Inspector = container.querySelector<HTMLElement>(
      '[data-testid="usf-neg-inspector"]',
    );
    expect(neg16Inspector).not.toBeNull();
    expect(neg16Inspector?.textContent).toContain('NEG-016');
  });

  it('exporta JSON determinístico RFC 8785 JCS e bloqueia em modo fail-closed quando o contrato está inválido', () => {
    // 1. Determinismo RFC 8785 JCS independente da ordem de inserção das chaves e normalização de -0
    const canonicalA = canonicalizeRfc8785Jcs({ z: 1, a: { c: -0, b: 'ok' } });
    const canonicalB = canonicalizeRfc8785Jcs({ a: { b: 'ok', c: 0 }, z: 1 });
    expect(canonicalA).toBe('{"a":{"b":"ok","c":0},"z":1}');
    expect(canonicalA).toBe(canonicalB);

    expect(() => canonicalizeRfc8785Jcs({ bad: Number.NaN })).toThrow(/RFC 8785 JCS/);
    expect(() => canonicalizeRfc8785Jcs({ bad: Number.POSITIVE_INFINITY })).toThrow(/RFC 8785 JCS/);

    // 2. Exportação válida via contrato USF_JCS_EXPORTER
    const validBundle = makeValidAuditBundle();
    const okResult = USF_JCS_EXPORTER.exportCanonicalJson(validBundle);
    expect(okResult.ok).toBe(true);
    if (okResult.ok) {
      expect(okResult.rfc).toBe('RFC-8785-JCS');
      expect(okResult.sha256Hex).toMatch(/^[0-9a-f]{64}$/);
      expect(okResult.canonicalJson).toContain('"freeze_gate_status":"NOT_AUTHORIZED"');
      expect(okResult.canonicalJson).toContain('"policy_authority_id":"USF-FND-003"');
      expect(okResult.canonicalJson).toContain(
        '"security_authority_label":"Sem autoridade de segurança"',
      );
      expect(okResult.canonicalJson).toContain('"original_rc4_source_127ed848":"NOT_RECOVERED"');
      // Segunda chamada sobre objeto com chaves permutadas deve gerar o mesmo SHA-256
      const reordered = {
        xcf_review: validBundle.xcf_review,
        schema: validBundle.schema,
        quarantine_active_count: validBundle.quarantine_active_count,
        epistemic_tau: validBundle.epistemic_tau,
        contract_version: validBundle.contract_version,
        conformance_report: validBundle.conformance_report,
        catalog_summary: validBundle.catalog_summary,
        authority_banner: validBundle.authority_banner,
        active_view: validBundle.active_view,
      };
      const okReordered = exportUsfBundleRfc8785Jcs(reordered);
      expect(okReordered.ok).toBe(true);
      if (okReordered.ok) {
        expect(okReordered.sha256Hex).toBe(okResult.sha256Hex);
        expect(okReordered.canonicalJson).toBe(okResult.canonicalJson);
      }
    }

    // 3. Bloqueio fail-closed para violações normativas e estruturais
    const tamperedFreeze = {
      ...validBundle,
      authority_banner: {
        ...validBundle.authority_banner,
        freeze_gate_status: 'AUTHORIZED',
        original_rc4_source_127ed848: 'RECOVERED',
      },
    };
    const blockedFreeze = exportUsfBundleRfc8785Jcs(tamperedFreeze);
    expect(blockedFreeze.ok).toBe(false);
    if (!blockedFreeze.ok) {
      expect(blockedFreeze.blocked).toBe(true);
      const codes = blockedFreeze.issues.map((i) => i.code);
      expect(codes).toContain('NORMATIVE_GATE_FREEZE_GATE');
      expect(codes).toContain('NORMATIVE_GATE_RC4_SOURCE');
    }

    const forgedPass = {
      ...validBundle,
      conformance_report: {
        ...validBundle.conformance_report,
        verdict: 'CONFORMANT (PASS)',
        not_run_tests: ['NEG-001'],
      },
    };
    const blockedPass = exportUsfBundleRfc8785Jcs(forgedPass);
    expect(blockedPass.ok).toBe(false);
    if (!blockedPass.ok) {
      expect(blockedPass.issues.map((i) => i.code)).toContain('CONFORMANCE_FORGED_PASS');
    }

    // 4. Comportamento na UI: download permitido quando válido, bloqueado com role="alert" quando inválido
    const downloadSpy = vi.spyOn(browserIo, 'downloadTextFile').mockImplementation(() => {});
    const validRender = renderUsfStudio({ initialView: 'conformance' });
    const exportBtn = validRender.container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-export-audit"]',
    );
    expect(exportBtn?.disabled).toBe(false);
    expect(
      validRender.container.querySelector('[data-testid="usf-jcs-export-blocked-alert"]'),
    ).toBeNull();
    act(() => {
      exportBtn?.click();
    });
    expect(downloadSpy).toHaveBeenCalledTimes(1);
    expect(downloadSpy.mock.calls[0]?.[0]).toBe('usf-p7-audit-bundle.jcs.json');
    expect(downloadSpy.mock.calls[0]?.[1]).toContain(
      '"original_rc4_source_127ed848":"NOT_RECOVERED"',
    );
    cleanupAll();

    downloadSpy.mockClear();
    const invalidRender = renderUsfStudio({
      initialView: 'conformance',
      auditBundleOverride: tamperedFreeze,
    });
    const blockedExportBtn = invalidRender.container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-export-audit"]',
    );
    const blockedCopyBtn = invalidRender.container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-copy-jcs"]',
    );
    expect(blockedExportBtn?.disabled).toBe(true);
    expect(blockedCopyBtn?.disabled).toBe(true);
    const alertBanner = invalidRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-jcs-export-blocked-alert"]',
    );
    expect(alertBanner).not.toBeNull();
    expect(alertBanner?.getAttribute('role')).toBe('alert');
    expect(alertBanner?.textContent).toContain('NORMATIVE_GATE_FREEZE_GATE');
    expect(alertBanner?.textContent).toContain('NORMATIVE_GATE_RC4_SOURCE');
    act(() => {
      blockedExportBtn?.click();
    });
    expect(downloadSpy).not.toHaveBeenCalled();
  });

  it('cumpre WCAG 2.2 AA (axe-core zero violações) nos painéis de filtros, inspeção NEG/XCF e alerta fail-closed nos temas claro e escuro', async () => {
    const tamperedBundle = {
      ...makeValidAuditBundle(),
      authority_banner: {
        ...makeValidAuditBundle().authority_banner,
        freeze_gate_status: 'AUTHORIZED',
      },
    };

    for (const theme of ['dark', 'light'] as const) {
      document.documentElement.setAttribute('data-theme', theme);

      // 1. Visão Conformidade -> aba NEG com inspetor aberto
      const negRender = renderUsfStudio({ initialView: 'conformance' });
      act(() => {
        negRender.container
          .querySelector<HTMLButtonElement>('[data-testid="usf-conf-tab-neg"]')
          ?.click();
      });
      act(() => {
        negRender.container
          .querySelector<HTMLButtonElement>('[data-testid="btn-inspect-NEG-017"]')
          ?.click();
      });
      const negAxe = await axe.run(negRender.container);
      expect(negAxe.violations).toEqual([]);
      cleanupAll();

      // 2. Visão XCF com inspetor aberto + alerta fail-closed de exportação JCS
      const xcfRender = renderUsfStudio({
        initialView: 'xcf-review',
        auditBundleOverride: tamperedBundle,
      });
      act(() => {
        xcfRender.container
          .querySelector<HTMLButtonElement>('[data-testid="btn-inspect-XCF-001"]')
          ?.click();
      });
      const xcfAxe = await axe.run(xcfRender.container);
      expect(xcfAxe.violations).toEqual([]);
      cleanupAll();
    }
  });
});
