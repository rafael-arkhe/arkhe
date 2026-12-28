import { LiveAnnouncerProvider, LocaleProvider, ThemeProvider } from '@arkhe/ui';
import axe from 'axe-core';
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, render } from '../../../test/render';
import * as browserIo from '../browser-io';
import { sha256Hex } from '../ovb-export';
import { UsfStudioView } from '../UsfStudioView';
import {
  buildUsfStudioAuditBundle,
  canonicalizeRfc8785Jcs,
  computeUsfAcMatrixTelemetryJcsSha256,
  evaluateUsfAcMatrixTelemetry,
  exportUsfBundleRfc8785Jcs,
  filterNegativeVectors,
  filterXcfFindings,
  INITIAL_CONFORMANCE_TESTS,
  INITIAL_NEGATIVE_VECTORS,
  resolveNegativeVectorDetail,
  resolveXcfFindingDetail,
  USF_AC_MATRIX_TELEMETRY_SCHEMA,
  USF_AUTHORITY_BANNER,
  USF_CANONICAL_AC_MATRIX_IDS,
  USF_CANONICAL_LAB_CATALOG,
  USF_JCS_EXPORTER,
  USF_TELEMETRY_AUTHORITY_NOTICE,
  USF_TELEMETRY_FREEZE_GATE_STATUS,
  USF_TELEMETRY_POLICY_AUTHORITY_REF,
  USF_TELEMETRY_RC4_SOURCE_STATUS,
  USF_XCF_FINDINGS,
  type UsfAcGateTelemetryEntry,
  type UsfAcMatrixTelemetryV1,
  type UsfLabTelemetryEntry,
  type UsfStudioAuditBundle,
} from '../usf-studio-model';

const TELEMETRY_MEASURED_UTC = '2026-12-27T12:00:00Z';
const TELEMETRY_FRESH_NOW_UTC = '2026-12-27T12:00:45Z';

function makeValidAcMatrixTelemetry(
  overrides: { measured_at_utc?: string; max_age_seconds?: number } = {},
): UsfAcMatrixTelemetryV1 {
  const acGates: UsfAcGateTelemetryEntry[] = USF_CANONICAL_AC_MATRIX_IDS.map((acId) => ({
    ac_id: acId,
    criterion: `Critério arquitetural ${acId}`,
    expected_evidence: `Evidência verificável ${acId}`,
    test_symbol: `ac_probe_${acId.toLowerCase().replace('-', '_')}`,
    verdict: 'PASS',
    evidence_digest: `sha256:${sha256Hex(`evidence:${acId}`)}`,
    summary_pt_br: `Sonda executável ${acId} verificada em modo determinístico.`,
  }));

  const pendingLabs = new Set(['LAB-08', 'LAB-19']);
  const labs: UsfLabTelemetryEntry[] = USF_CANONICAL_LAB_CATALOG.map((spec) => {
    const implemented = !pendingLabs.has(spec.lab_id);
    return {
      lab_id: spec.lab_id,
      domain: spec.domain,
      implemented,
      epistemic_claim: implemented ? 'VERIFIED' : 'DECLARED',
      verdict: implemented ? 'PASS' : 'NOT_RUN',
      probe_digest: `sha256:${sha256Hex(`lab:${spec.lab_id}:${spec.domain}`)}`,
      summary_pt_br: implemented
        ? `Laboratório ${spec.lab_id} (${spec.domain}) validado com UCC/LabManifest fechados.`
        : `Laboratório ${spec.lab_id} (${spec.domain}) declarado no catálogo canônico (pendente F9b).`,
    };
  });

  const base: Omit<UsfAcMatrixTelemetryV1, 'jcs_sha256'> = {
    schema_version: USF_AC_MATRIX_TELEMETRY_SCHEMA,
    measured_at_utc: overrides.measured_at_utc ?? TELEMETRY_MEASURED_UTC,
    max_age_seconds: overrides.max_age_seconds ?? 120,
    status: 'VERIFIED',
    normative_gates: {
      freeze_gate: USF_TELEMETRY_FREEZE_GATE_STATUS,
      authority_notice: USF_TELEMETRY_AUTHORITY_NOTICE,
      policy_authority_ref: USF_TELEMETRY_POLICY_AUTHORITY_REF,
      original_rc4_source_127ed848: USF_TELEMETRY_RC4_SOURCE_STATUS,
    },
    ac_gates: acGates,
    labs,
  };

  return {
    ...base,
    jcs_sha256: computeUsfAcMatrixTelemetryJcsSha256(base),
  };
}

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

  it('renderiza telemetria viva AC-01..AC-16 VERIFIED com 23 labs implementados e 2 DECLARED/NOT_RUN (LAB-08 e LAB-19)', () => {
    const validTelemetry = makeValidAcMatrixTelemetry();
    const evalResult = evaluateUsfAcMatrixTelemetry(validTelemetry, TELEMETRY_FRESH_NOW_UTC);
    expect(evalResult.status).toBe('VERIFIED');
    expect(evalResult.ageSeconds).toBe(45);
    expect(evalResult.snapshot?.jcs_sha256).toBe(validTelemetry.jcs_sha256);

    const { container } = renderUsfStudio({
      initialView: 'workspace',
      acMatrixTelemetryOverride: validTelemetry,
      telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });

    expect(container.querySelector('[data-testid="usf-ac-telemetry-alert"]')).toBeNull();
    expect(
      container.querySelector('[data-testid="usf-ac-telemetry-status-badge"]')?.textContent,
    ).toBe('VERIFICADO');
    expect(container.querySelector('[data-testid="usf-ac-telemetry-ac-count"]')?.textContent).toBe(
      '16/16 AC PASS',
    );
    expect(
      container.querySelector('[data-testid="usf-ac-telemetry-lab-count"]')?.textContent,
    ).toContain('23/25 implementados · 2 declarados (NOT_RUN)');
    expect(container.querySelector('[data-testid="usf-ac-telemetry-age"]')?.textContent).toContain(
      '45s / 120s',
    );
    expect(container.querySelector('[data-testid="usf-ac-telemetry-digest"]')?.textContent).toBe(
      validTelemetry.jcs_sha256,
    );
    expect(container.querySelector('[data-testid="usf-workspace-ac-kpi"]')?.textContent).toBe(
      '16/16 AC PASS',
    );

    // Honestidade epistêmica: LAB-08 e LAB-19 permanecem DECLARED / NOT_RUN
    for (const pendingLab of ['LAB-08', 'LAB-19']) {
      const row = container.querySelector(`[data-testid="usf-telemetry-lab-${pendingLab}"]`);
      expect(row?.textContent).toContain('DECLARED');
      expect(row?.textContent).toContain('NOT_RUN');
      expect(row?.textContent).not.toContain('VERIFIED');
    }
  });

  it('copia o digest JCS e o evidence_digest integrais (sem reticências) com title completo, rótulo único por linha e anúncio aria-live="polite" em pt-BR', async () => {
    const validTelemetry = makeValidAcMatrixTelemetry();
    const ac01Gate = validTelemetry.ac_gates[0];
    if (!ac01Gate) throw new Error('AC-01 ausente na telemetria de teste.');
    const copySpy = vi.spyOn(browserIo, 'copyToClipboardSafe').mockResolvedValue(true);

    const { container } = renderUsfStudio({
      initialView: 'workspace',
      acMatrixTelemetryOverride: validTelemetry,
      telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });

    const jcsDigestEl = container.querySelector<HTMLElement>(
      '[data-testid="usf-ac-telemetry-digest"]',
    );
    expect(jcsDigestEl?.getAttribute('title')).toBe(validTelemetry.jcs_sha256);

    const copyJcsBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-copy-telemetry-jcs"]',
    );
    expect(copyJcsBtn).not.toBeNull();
    expect(copyJcsBtn?.textContent).toContain('Copiar digest JCS');

    await act(async () => {
      copyJcsBtn?.click();
      await Promise.resolve();
    });

    expect(copySpy).toHaveBeenCalledWith(validTelemetry.jcs_sha256);
    expect(validTelemetry.jcs_sha256).not.toContain('…');

    const politeRegion = document.querySelector('[aria-live="polite"]');
    expect(politeRegion).not.toBeNull();
    expect(politeRegion?.textContent).toContain('Digest JCS (RFC 8785) copiado');

    // Abre o inspetor AC-01..AC-16 e valida title + botão de cópia único por linha
    const detailsEl = container.querySelector<HTMLDetailsElement>(
      '[data-testid="usf-ac-telemetry-details"]',
    );
    if (detailsEl) {
      detailsEl.open = true;
    }

    const ac01DigestSpan = container.querySelector<HTMLElement>(
      `[title="${ac01Gate.evidence_digest}"]`,
    );
    expect(ac01DigestSpan).not.toBeNull();
    expect(ac01DigestSpan?.textContent).toContain('…');

    const copyAc01Btn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-copy-evidence-AC-01"]',
    );
    const copyAc02Btn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-copy-evidence-AC-02"]',
    );
    expect(copyAc01Btn).not.toBeNull();
    expect(copyAc02Btn).not.toBeNull();
    expect(copyAc01Btn?.textContent).toContain('Copiar digest AC-01');
    expect(copyAc02Btn?.textContent).toContain('Copiar digest AC-02');
    expect(copyAc01Btn?.textContent).not.toBe(copyAc02Btn?.textContent);

    await act(async () => {
      copyAc01Btn?.click();
      await Promise.resolve();
    });

    expect(copySpy).toHaveBeenLastCalledWith(ac01Gate.evidence_digest);
    expect(copySpy.mock.calls.at(-1)?.[0]).not.toContain('…');
    expect(politeRegion?.textContent).toContain('Digest de evidência AC-01 copiado');
  });

  it('bloqueia em modo FAIL_CLOSED_MISSING quando telemetria AC-01..AC-16 está ausente sem fabricar estado verde', () => {
    const evalMissing = evaluateUsfAcMatrixTelemetry(undefined, TELEMETRY_FRESH_NOW_UTC);
    expect(evalMissing.status).toBe('FAIL_CLOSED_MISSING');
    expect(evalMissing.snapshot).toBeNull();
    expect(evalMissing.ageSeconds).toBeNull();

    const { container } = renderUsfStudio({
      initialView: 'workspace',
      telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });

    const alert = container.querySelector<HTMLElement>('[data-testid="usf-ac-telemetry-alert"]');
    expect(alert).not.toBeNull();
    expect(alert?.getAttribute('role')).toBe('alert');
    expect(alert?.textContent).toContain('INDISPONIVEL_FAIL_CLOSED');
    expect(alert?.textContent).toContain('FAIL_CLOSED_MISSING');
    expect(container.querySelector('[data-testid="usf-ac-telemetry-verified"]')).toBeNull();
    expect(container.querySelector('[data-testid="usf-workspace-ac-kpi"]')?.textContent).toBe(
      'INDISPONIVEL_FAIL_CLOSED',
    );
    expect(container.textContent).not.toContain('16/16 AC PASS');
  });

  it('bloqueia em modo FAIL_CLOSED_EXPIRED quando snapshot excede o TTL (max_age_seconds)', () => {
    const telemetry = makeValidAcMatrixTelemetry({ max_age_seconds: 60 });

    // Fronteira exata (60s) -> VERIFIED; +1ms e +1s -> FAIL_CLOSED_EXPIRED
    expect(evaluateUsfAcMatrixTelemetry(telemetry, '2026-12-27T12:01:00Z').status).toBe('VERIFIED');
    const expiredMs = evaluateUsfAcMatrixTelemetry(telemetry, '2026-12-27T12:01:00.001Z');
    expect(expiredMs.status).toBe('FAIL_CLOSED_EXPIRED');
    expect(expiredMs.snapshot).toBeNull();

    const expiredNow = '2026-12-27T12:01:05Z';
    const expiredSec = evaluateUsfAcMatrixTelemetry(telemetry, expiredNow);
    expect(expiredSec.status).toBe('FAIL_CLOSED_EXPIRED');
    expect(expiredSec.ageSeconds).toBe(65);
    expect(expiredSec.snapshot).toBeNull();

    const { container } = renderUsfStudio({
      initialView: 'workspace',
      acMatrixTelemetryOverride: telemetry,
      telemetryNowUtcOverride: expiredNow,
    });

    const alert = container.querySelector<HTMLElement>('[data-testid="usf-ac-telemetry-alert"]');
    expect(alert).not.toBeNull();
    expect(alert?.getAttribute('role')).toBe('alert');
    expect(alert?.textContent).toContain('INDISPONIVEL_FAIL_CLOSED');
    expect(alert?.textContent).toContain('FAIL_CLOSED_EXPIRED');
    expect(container.querySelector('[data-testid="usf-ac-telemetry-verified"]')).toBeNull();
  });

  it('bloqueia em modo FAIL_CLOSED_INVALID para digest jcs_sha256 adulterado, portão normativo violado, timestamp futuro ou lab desonesto', () => {
    const valid = makeValidAcMatrixTelemetry();

    // 1. Digest jcs_sha256 adulterado
    const tamperedDigest: UsfAcMatrixTelemetryV1 = {
      ...valid,
      jcs_sha256: `sha256:${sha256Hex('digest-adulterado')}`,
    };
    const digestEval = evaluateUsfAcMatrixTelemetry(tamperedDigest, TELEMETRY_FRESH_NOW_UTC);
    expect(digestEval.status).toBe('FAIL_CLOSED_INVALID');
    expect(digestEval.snapshot).toBeNull();

    const digestRender = renderUsfStudio({
      initialView: 'workspace',
      acMatrixTelemetryOverride: tamperedDigest,
      telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });
    const digestAlert = digestRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-ac-telemetry-alert"]',
    );
    expect(digestAlert?.getAttribute('role')).toBe('alert');
    expect(digestAlert?.textContent).toContain('INDISPONIVEL_FAIL_CLOSED');
    expect(digestAlert?.textContent).toContain('FAIL_CLOSED_INVALID');
    expect(
      digestRender.container.querySelector('[data-testid="usf-ac-telemetry-verified"]'),
    ).toBeNull();
    cleanupAll();

    // 2. Portão normativo adulterado (mesmo recalculando jcs_sha256)
    const tamperedGateBase: Omit<UsfAcMatrixTelemetryV1, 'jcs_sha256'> = {
      ...valid,
      normative_gates: {
        ...valid.normative_gates,
        freeze_gate: 'Freeze Gate: AUTHORIZED',
      },
    };
    const tamperedGate: UsfAcMatrixTelemetryV1 = {
      ...tamperedGateBase,
      jcs_sha256: computeUsfAcMatrixTelemetryJcsSha256(tamperedGateBase),
    };
    const gateEval = evaluateUsfAcMatrixTelemetry(tamperedGate, TELEMETRY_FRESH_NOW_UTC);
    expect(gateEval.status).toBe('FAIL_CLOSED_INVALID');
    expect(gateEval.snapshot).toBeNull();

    const gateRender = renderUsfStudio({
      initialView: 'workspace',
      acMatrixTelemetryOverride: tamperedGate,
      telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
    });
    const gateAlert = gateRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-ac-telemetry-alert"]',
    );
    expect(gateAlert?.getAttribute('role')).toBe('alert');
    expect(gateAlert?.textContent).toContain('FAIL_CLOSED_INVALID');
    expect(gateAlert?.textContent).toContain('freeze_gate');
    cleanupAll();

    // 3. Timestamp no futuro (clock skew)
    const futureEval = evaluateUsfAcMatrixTelemetry(valid, '2026-12-27T11:59:59Z');
    expect(futureEval.status).toBe('FAIL_CLOSED_INVALID');
    expect(futureEval.snapshot).toBeNull();

    // 4. Disciplina epistêmica: LAB-08 não implementado declarando VERIFIED/PASS
    const dishonestLabs = valid.labs.map((lab) =>
      lab.lab_id === 'LAB-08'
        ? {
            ...lab,
            implemented: false,
            epistemic_claim: 'VERIFIED' as const,
            verdict: 'PASS' as const,
          }
        : lab,
    );
    const dishonestBase: Omit<UsfAcMatrixTelemetryV1, 'jcs_sha256'> = {
      ...valid,
      labs: dishonestLabs,
    };
    const dishonestSnap: UsfAcMatrixTelemetryV1 = {
      ...dishonestBase,
      jcs_sha256: computeUsfAcMatrixTelemetryJcsSha256(dishonestBase),
    };
    const dishonestEval = evaluateUsfAcMatrixTelemetry(dishonestSnap, TELEMETRY_FRESH_NOW_UTC);
    expect(dishonestEval.status).toBe('FAIL_CLOSED_INVALID');
    expect(dishonestEval.snapshot).toBeNull();
  });

  it('cumpre WCAG 2.2 AA (axe-core zero violações) no painel de telemetria viva VERIFIED e alerta FAIL_CLOSED nos temas claro e escuro', async () => {
    const validTelemetry = makeValidAcMatrixTelemetry();

    for (const theme of ['dark', 'light'] as const) {
      document.documentElement.setAttribute('data-theme', theme);

      // Estado VERIFIED
      const verifiedRender = renderUsfStudio({
        initialView: 'workspace',
        acMatrixTelemetryOverride: validTelemetry,
        telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
      });
      const verifiedAxe = await axe.run(verifiedRender.container);
      expect(verifiedAxe.violations).toEqual([]);
      cleanupAll();

      // Estado FAIL_CLOSED_MISSING
      const missingRender = renderUsfStudio({
        initialView: 'workspace',
        telemetryNowUtcOverride: TELEMETRY_FRESH_NOW_UTC,
      });
      const missingAxe = await axe.run(missingRender.container);
      expect(missingAxe.violations).toEqual([]);
      cleanupAll();
    }
  });

  it('exibe contador/limpeza no Workspace e linha padronizada de estado vazio com botão "Limpar filtros" nas 3 tabelas filtráveis (Labs, NEG e XCF)', () => {
    const setInputValue = (input: HTMLInputElement | null, value: string) => {
      expect(input).not.toBeNull();
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
      if (!setter || !input) throw new Error('Input não encontrado para preenchimento.');
      act(() => {
        setter.call(input, value);
        input.dispatchEvent(new Event('input', { bubbles: true }));
      });
    };

    // 1. Tabela de laboratórios no Workspace
    const { container } = renderUsfStudio({ initialView: 'workspace' });
    expect(
      container.querySelector('[data-testid="usf-workspace-filter-count"]')?.textContent,
    ).toContain('Exibindo 25 de 25 laboratórios');
    expect(container.querySelector('[data-testid="btn-usf-workspace-clear-filters"]')).toBeNull();
    expect(container.querySelector('[data-testid="usf-labs-empty-state"]')).toBeNull();

    const labSearch = container.querySelector<HTMLInputElement>('[data-testid="usf-lab-search"]');
    setInputValue(labSearch, 'termo-inexistente-labs');

    expect(
      container.querySelector('[data-testid="usf-workspace-filter-count"]')?.textContent,
    ).toContain('Exibindo 0 de 25 laboratórios');
    expect(
      container.querySelector('[data-testid="btn-usf-workspace-clear-filters"]'),
    ).not.toBeNull();

    const labsEmpty = container.querySelector<HTMLElement>('[data-testid="usf-labs-empty-state"]');
    expect(labsEmpty).not.toBeNull();
    expect(labsEmpty?.closest('td')?.colSpan).toBe(6);
    expect(labsEmpty?.textContent).toContain('Nenhum laboratório corresponde aos filtros ativos.');
    const labsClearBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-labs-empty-clear"]',
    );
    expect(labsClearBtn?.textContent).toBe('Limpar filtros');
    act(() => {
      labsClearBtn?.click();
    });
    expect(container.querySelector('[data-testid="usf-labs-empty-state"]')).toBeNull();
    expect(labSearch?.value).toBe('');
    expect(
      container.querySelector('[data-testid="usf-workspace-filter-count"]')?.textContent,
    ).toContain('Exibindo 25 de 25 laboratórios');

    // 2. Tabela de vetores negativos (NEG) em Conformidade
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-conformance"]')?.click();
    });
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-conf-tab-neg"]')?.click();
    });
    const negSearch = container.querySelector<HTMLInputElement>('[data-testid="usf-neg-search"]');
    setInputValue(negSearch, 'termo-inexistente-neg');

    const negEmpty = container.querySelector<HTMLElement>('[data-testid="usf-neg-empty-state"]');
    expect(negEmpty).not.toBeNull();
    expect(negEmpty?.closest('td')?.colSpan).toBe(6);
    expect(negEmpty?.textContent).toContain(
      'Nenhum vetor negativo corresponde aos filtros ativos.',
    );
    const negClearBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-neg-empty-clear"]',
    );
    expect(negClearBtn?.textContent).toBe('Limpar filtros');
    act(() => {
      negClearBtn?.click();
    });
    expect(container.querySelector('[data-testid="usf-neg-empty-state"]')).toBeNull();
    expect(container.querySelector('[data-testid="usf-neg-filter-count"]')?.textContent).toContain(
      'Exibindo 35 de 35 vetores',
    );

    // 3. Tabela de achados cruzados (XCF)
    act(() => {
      container.querySelector<HTMLButtonElement>('[data-testid="usf-nav-xcf-review"]')?.click();
    });
    const xcfSearch = container.querySelector<HTMLInputElement>('[data-testid="usf-xcf-search"]');
    setInputValue(xcfSearch, 'termo-inexistente-xcf');

    const xcfEmpty = container.querySelector<HTMLElement>('[data-testid="usf-xcf-empty-state"]');
    expect(xcfEmpty).not.toBeNull();
    expect(xcfEmpty?.closest('td')?.colSpan).toBe(6);
    expect(xcfEmpty?.textContent).toContain(
      'Nenhum achado cruzado corresponde aos filtros ativos.',
    );
    const xcfClearBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-usf-xcf-empty-clear"]',
    );
    expect(xcfClearBtn?.textContent).toBe('Limpar filtros');
    act(() => {
      xcfClearBtn?.click();
    });
    expect(container.querySelector('[data-testid="usf-xcf-empty-state"]')).toBeNull();
    expect(container.querySelector('[data-testid="usf-xcf-filter-count"]')?.textContent).toContain(
      'Exibindo 9 de 9 achados',
    );
  });

  it('exibe feedback visual e anúncio acessível via useClipboardFeedback em falha (role="alert"/assertive) e sucesso (role="status"/polite)', async () => {
    const copySpy = vi.spyOn(browserIo, 'copyToClipboardSafe');
    const { container } = renderUsfStudio({ initialView: 'workspace' });

    expect(container.querySelector('[data-testid="usf-clipboard-feedback"]')).toBeNull();

    // Falha de cópia -> role="alert" + aria-live="assertive" + live-announcer-assertive
    copySpy.mockResolvedValueOnce(false);
    await act(async () => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-usf-copy-link"]')?.click();
      await Promise.resolve();
    });

    const alertFeedback = container.querySelector<HTMLElement>(
      '[data-testid="usf-clipboard-feedback"]',
    );
    expect(alertFeedback).not.toBeNull();
    expect(alertFeedback?.getAttribute('role')).toBe('alert');
    expect(alertFeedback?.getAttribute('aria-live')).toBe('assertive');
    expect(alertFeedback?.className).toContain('usf-banner--err');
    expect(alertFeedback?.textContent).toContain(
      'Não foi possível copiar para a área de transferência neste navegador.',
    );
    expect(
      container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent,
    ).toContain('Não foi possível copiar para a área de transferência neste navegador.');

    // Sucesso de cópia -> role="status" + aria-live="polite" + live-announcer-polite
    copySpy.mockResolvedValueOnce(true);
    await act(async () => {
      container.querySelector<HTMLButtonElement>('[data-testid="btn-usf-copy-jcs"]')?.click();
      await Promise.resolve();
    });

    const statusFeedback = container.querySelector<HTMLElement>(
      '[data-testid="usf-clipboard-feedback"]',
    );
    expect(statusFeedback).not.toBeNull();
    expect(statusFeedback?.getAttribute('role')).toBe('status');
    expect(statusFeedback?.getAttribute('aria-live')).toBe('polite');
    expect(statusFeedback?.className).toContain('usf-banner--ok');
    expect(container.querySelector('[data-slot="live-announcer-polite"]')?.textContent).toContain(
      statusFeedback?.querySelector('span')?.textContent ?? '',
    );

    // Fechamento manual do banner
    act(() => {
      container
        .querySelector<HTMLButtonElement>('[data-testid="btn-usf-clipboard-feedback-close"]')
        ?.click();
    });
    expect(container.querySelector('[data-testid="usf-clipboard-feedback"]')).toBeNull();
  });

  it('bloqueia submissão fail-closed com erro inline nos 3 modais de formulário sem fabricar fallbacks silenciosos', () => {
    const setInputValue = (input: HTMLInputElement | null, value: string) => {
      expect(input).not.toBeNull();
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
      if (!setter || !input) throw new Error('Input não encontrado para preenchimento.');
      act(() => {
        setter.call(input, value);
        input.dispatchEvent(new Event('input', { bubbles: true }));
      });
    };

    // 1. Modal Solicitar Projeção / Intercâmbio (request-projection)
    const projRender = renderUsfStudio({ initialView: 'policy-mount' });
    act(() => {
      projRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-usf-request-projection"]')
        ?.click();
    });
    const execInput = projRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-proj-exec-input"]',
    );
    const sourceInput = projRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-proj-source-input"]',
    );
    const limitsInput = projRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-proj-limits-input"]',
    );
    const policyInput = projRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-proj-policy-input"]',
    );
    expect(execInput?.required).toBe(true);
    expect(sourceInput?.required).toBe(true);
    expect(limitsInput?.required).toBe(true);
    expect(policyInput?.required).toBe(true);

    setInputValue(sourceInput, '   ');
    act(() => {
      projRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-request-projection"]')
        ?.click();
    });
    const projError = projRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-proj-form-error"]',
    );
    expect(projError).not.toBeNull();
    expect(projError?.getAttribute('role')).toBe('alert');
    expect(sourceInput?.getAttribute('aria-invalid')).toBe('true');
    expect(
      projRender.container.querySelector('[data-testid="usf-modal-request-projection"]'),
    ).not.toBeNull();
    expect(
      projRender.container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent,
    ).toContain('Submissão bloqueada');
    cleanupAll();

    // 2. Modal Publicação Atômica (atomic-publish)
    const pubRender = renderUsfStudio({ initialView: 'artifacts-worm' });
    act(() => {
      pubRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-usf-atomic-publish"]')
        ?.click();
    });
    const pubNameInput = pubRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-pub-name-input"]',
    );
    const pubDigestInput = pubRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-pub-digest-input"]',
    );
    expect(pubNameInput?.required).toBe(true);
    expect(pubDigestInput?.required).toBe(true);

    setInputValue(pubNameInput, '   ');
    act(() => {
      pubRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-atomic-publish"]')
        ?.click();
    });
    const pubError = pubRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-pub-form-error"]',
    );
    expect(pubError).not.toBeNull();
    expect(pubError?.getAttribute('role')).toBe('alert');
    expect(pubNameInput?.getAttribute('aria-invalid')).toBe('true');
    expect(pubRender.container.textContent).not.toContain('artefato-sem-nome.bin');

    // Editar limpa o erro inline
    setInputValue(pubNameInput, 'artefato-valido.bin');
    expect(pubRender.container.querySelector('[data-testid="usf-pub-form-error"]')).toBeNull();

    // Digest inválido (sem prefixo sha256:) também é bloqueado
    setInputValue(pubDigestInput, 'digest-sem-prefixo');
    act(() => {
      pubRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-atomic-publish"]')
        ?.click();
    });
    expect(
      pubRender.container.querySelector('[data-testid="usf-pub-form-error"]')?.getAttribute('role'),
    ).toBe('alert');
    expect(pubDigestInput?.getAttribute('aria-invalid')).toBe('true');
    expect(pubRender.container.textContent).not.toContain('sha256:0000...');
    cleanupAll();

    // 3. Modal Reconciliar Registro (reconcile-record)
    const recRender = renderUsfStudio({ initialView: 'artifacts-worm' });
    act(() => {
      recRender.container
        .querySelector<HTMLButtonElement>('[data-testid="usf-worm-tab-quarantine"]')
        ?.click();
    });
    act(() => {
      recRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-reconcile-rec-q-402"]')
        ?.click();
    });
    const proofInput = recRender.container.querySelector<HTMLInputElement>(
      '[data-testid="usf-reconcile-proof-input"]',
    );
    expect(proofInput?.required).toBe(true);
    setInputValue(proofInput, '   ');
    act(() => {
      recRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-submit-reconcile"]')
        ?.click();
    });
    const recError = recRender.container.querySelector<HTMLElement>(
      '[data-testid="usf-reconcile-form-error"]',
    );
    expect(recError).not.toBeNull();
    expect(recError?.getAttribute('role')).toBe('alert');
    expect(proofInput?.getAttribute('aria-invalid')).toBe('true');
    expect(recRender.container.querySelector('[data-testid="usf-modal-reconcile"]')).not.toBeNull();
    expect(
      recRender.container.querySelector('[data-testid="usf-quarantine-state-rec-q-402"]')
        ?.textContent,
    ).toBe('EFFECT_UNKNOWN_QUARANTINED');
    expect(
      recRender.container.querySelector('[data-slot="live-announcer-assertive"]')?.textContent,
    ).toContain('Reconciliação bloqueada');

    // Fechar e reabrir limpa o erro anterior
    act(() => {
      recRender.container
        .querySelector<HTMLButtonElement>('[data-testid="usf-modal-reconcile-close"]')
        ?.click();
    });
    act(() => {
      recRender.container
        .querySelector<HTMLButtonElement>('[data-testid="btn-reconcile-rec-q-402"]')
        ?.click();
    });
    expect(
      recRender.container.querySelector('[data-testid="usf-reconcile-form-error"]'),
    ).toBeNull();
    act(() => {
      recRender.container
        .querySelector<HTMLButtonElement>('[data-testid="usf-modal-reconcile-close"]')
        ?.click();
    });

    // Verifica aba de registros WORM: nenhum placeholder gravado
    const wormTabBtn = Array.from(
      recRender.container.querySelectorAll<HTMLButtonElement>('[role="tab"]'),
    ).find((btn) => btn.textContent?.includes('Registros WORM'));
    act(() => {
      wormTabBtn?.click();
    });
    expect(recRender.container.textContent).not.toContain('rcpt:none');
    expect(recRender.container.textContent).not.toContain('artefato-sem-nome.bin');
  });

  it('cumpre WCAG 2.2 AA (axe-core zero violações) nos estados vazios, banner de erro de cópia e alerta inline de validação', async () => {
    vi.spyOn(browserIo, 'copyToClipboardSafe').mockResolvedValue(false);
    const setInputValue = (input: HTMLInputElement | null, value: string) => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
      if (!setter || !input) throw new Error('Input não encontrado.');
      act(() => {
        setter.call(input, value);
        input.dispatchEvent(new Event('input', { bubbles: true }));
      });
    };

    for (const theme of ['dark', 'light'] as const) {
      document.documentElement.setAttribute('data-theme', theme);
      const { container } = renderUsfStudio({ initialView: 'workspace' });

      // Estado vazio + banner de erro de cópia
      setInputValue(
        container.querySelector<HTMLInputElement>('[data-testid="usf-lab-search"]'),
        'nenhum-lab-corresponde',
      );
      await act(async () => {
        container.querySelector<HTMLButtonElement>('[data-testid="btn-usf-copy-link"]')?.click();
        await Promise.resolve();
      });
      const emptyAndBannerAxe = await axe.run(container);
      expect(emptyAndBannerAxe.violations).toEqual([]);

      // Modal com erro inline de validação
      act(() => {
        container
          .querySelector<HTMLButtonElement>('[data-testid="usf-nav-artifacts-worm"]')
          ?.click();
      });
      act(() => {
        container
          .querySelector<HTMLButtonElement>('[data-testid="btn-usf-atomic-publish"]')
          ?.click();
      });
      setInputValue(
        container.querySelector<HTMLInputElement>('[data-testid="usf-pub-name-input"]'),
        '',
      );
      act(() => {
        container
          .querySelector<HTMLButtonElement>('[data-testid="btn-submit-atomic-publish"]')
          ?.click();
      });
      const modalErrorAxe = await axe.run(container);
      expect(modalErrorAxe.violations).toEqual([]);
      cleanupAll();
    }
  });
});
