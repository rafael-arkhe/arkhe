import { LiveAnnouncerProvider, LocaleProvider } from '@arkhe/ui';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, render } from '../../test/render';
import { PT_BR } from '../i18n/pt-BR';
import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';
import { OvbAuditConsole } from './OvbAuditConsole';
import type { OvbVerificationReport } from './verify-protocol';

function makeSessionModel(
  tensorCount: number | null,
  metadataKvCount: number | null,
): GgufSessionModel {
  return {
    id: 'model-1',
    inspection: {
      path: '/models/llama-3-8b.gguf',
      bytes: 4_096,
      digest_hex: 'a'.repeat(64),
      header: {
        ok: true,
        magic_ok: true,
        available_bytes: 4_096,
        version: 3,
        tensor_count: tensorCount,
        metadata_kv_count: metadataKvCount,
        error: null,
      },
      metadata_entries: [
        {
          key: 'general.architecture',
          value_type: 'string',
          value: 'llama',
          truncated: false,
        },
      ],
      metadata_truncated: false,
      metadata_error: null,
    },
    attestationReport: null,
    attestationError: null,
    attestationJson: '',
  };
}

function getStatValue(container: HTMLElement, label: string): string | null {
  const cards = Array.from(container.querySelectorAll('.gguf-stat-card'));
  const match = cards.find(
    (card) => card.querySelector('.gguf-stat-card__label')?.textContent?.trim() === label,
  );
  return match?.querySelector('.gguf-stat-card__value')?.textContent?.trim() ?? null;
}

describe('GgufWorkbenchView locale formatting', () => {
  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it('formata tensor_count e metadata_kv_count em pt-BR via formatLocaleCount', () => {
    const model = makeSessionModel(12_500, 1_234);
    const { container } = render(
      <LocaleProvider>
        <GgufWorkbenchView
          models={[model]}
          selectedModelId={model.id}
          onAddOrUpdateModel={vi.fn()}
          onSelectModel={vi.fn()}
          defaultTrustRootJson="{}"
          isNativeAvailable={false}
        />
      </LocaleProvider>,
    );

    const tensorsValue = getStatValue(container, PT_BR.app.ggufWorkbench.overviewTensors);
    const kvCountValue = getStatValue(container, PT_BR.app.ggufWorkbench.overviewKvCount);

    expect(tensorsValue).toBe('12.500');
    expect(kvCountValue).toBe('1.234');
  });

  it('mantém traço (—) quando tensor_count ou metadata_kv_count são nulos', () => {
    const model = makeSessionModel(null, null);
    const { container } = render(
      <LocaleProvider>
        <GgufWorkbenchView
          models={[model]}
          selectedModelId={model.id}
          onAddOrUpdateModel={vi.fn()}
          onSelectModel={vi.fn()}
          defaultTrustRootJson="{}"
          isNativeAvailable={false}
        />
      </LocaleProvider>,
    );

    expect(getStatValue(container, PT_BR.app.ggufWorkbench.overviewTensors)).toBe('—');
    expect(getStatValue(container, PT_BR.app.ggufWorkbench.overviewKvCount)).toBe('—');
  });

  it('renderiza TauBadge ACAL derivado do veredito criptográfico (header-valid, verified e stale)', () => {
    const headerValidModel = makeSessionModel(10, 5);
    const { container: c1 } = render(
      <LocaleProvider>
        <GgufWorkbenchView
          models={[headerValidModel]}
          selectedModelId={headerValidModel.id}
          onAddOrUpdateModel={vi.fn()}
          onSelectModel={vi.fn()}
          defaultTrustRootJson="[]"
          isNativeAvailable={false}
        />
      </LocaleProvider>,
    );
    const b1 = c1.querySelector('[data-testid="gguf-tau-badge"]');
    expect(b1?.getAttribute('data-tau')).toBe('REPORTADO');
    expect(b1?.textContent).toContain('τ: REPORTADO');
    expect(b1?.getAttribute('data-degraded')).toBeNull();
    cleanupAll();

    const verifiedModel: GgufSessionModel = {
      ...makeSessionModel(10, 5),
      attestationJson: '{"ok":true}',
      attestationReport: {
        ok: true,
        binding_mode: 'full_payload',
        header: makeSessionModel(10, 5).inspection.header,
        model_digest_hex: 'a'.repeat(64),
        declared_payload_digest_hex: 'a'.repeat(64),
        link: 'matches',
        attestation: {
          verdict: 'verified',
          stages: {
            sha256: { ok: true, error: null },
            signature: { ok: true, error: null },
            inclusion: { ok: true, error: null },
            quorum: { ok: true, error: null },
          },
          payload_digest_hex: 'a'.repeat(64),
          merkle_root_hex: 'b'.repeat(64),
          witnesses_verified: 2,
          witnesses_required: 2,
        },
        error: null,
      } as unknown as GgufSessionModel['attestationReport'],
      verifiedSnapshot: {
        attestationJson: '{"ok":true}',
        trustRootJson: '[]',
      },
    };
    const { container: c2 } = render(
      <LocaleProvider>
        <GgufWorkbenchView
          models={[verifiedModel]}
          selectedModelId={verifiedModel.id}
          onAddOrUpdateModel={vi.fn()}
          onSelectModel={vi.fn()}
          defaultTrustRootJson="[]"
          isNativeAvailable={false}
        />
      </LocaleProvider>,
    );
    const b2 = c2.querySelector('[data-testid="gguf-tau-badge"]');
    expect(b2?.getAttribute('data-tau')).toBe('CONFIRMADO');
    expect(b2?.textContent).toContain('τ: CONFIRMADO');
    expect(b2?.getAttribute('data-degraded')).toBeNull();
    cleanupAll();

    const staleModel: GgufSessionModel = {
      ...verifiedModel,
      attestationJson: '{"ok":false}',
    };
    const { container: c3 } = render(
      <LocaleProvider>
        <GgufWorkbenchView
          models={[staleModel]}
          selectedModelId={staleModel.id}
          onAddOrUpdateModel={vi.fn()}
          onSelectModel={vi.fn()}
          defaultTrustRootJson="[]"
          isNativeAvailable={false}
        />
      </LocaleProvider>,
    );
    const b3 = c3.querySelector('[data-testid="gguf-tau-badge"]');
    expect(b3?.getAttribute('data-tau')).toBe('HIPÓTESE');
    expect(b3?.textContent).toContain('τ: HIPÓTESE');
    expect(b3?.getAttribute('data-degraded')).toBe('true');
    expect(b3?.textContent).toContain('ACAL degradado');
  });
});

describe('OvbAuditConsole ACAL TauBadge', () => {
  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  function makeOvbReport(verdictKind: OvbVerificationReport['verdictKind']): OvbVerificationReport {
    return {
      ok: verdictKind === 'verified',
      verdictKind,
      passedPhases: verdictKind === 'verified' ? 10 : 9,
      totalPhases: 10,
      passedChecks: verdictKind === 'verified' ? 20 : 19,
      totalChecks: 20,
      phases: [],
      receipts: [],
      metadata: null,
      diagnostics: [],
    } as unknown as OvbVerificationReport;
  }

  it('mapeia verified -> CONFIRMADO, untrusted_signer -> REPORTADO e integrity_violation -> NÃO ENCONTRADO degradado', () => {
    const cases: Array<{
      kind: OvbVerificationReport['verdictKind'];
      expectedTau: string;
      expectedDegraded: boolean;
    }> = [
      { kind: 'verified', expectedTau: 'CONFIRMADO', expectedDegraded: false },
      { kind: 'untrusted_signer', expectedTau: 'REPORTADO', expectedDegraded: false },
      { kind: 'integrity_violation', expectedTau: 'NÃO ENCONTRADO', expectedDegraded: true },
    ];

    for (const c of cases) {
      const { container } = render(
        <LocaleProvider>
          <LiveAnnouncerProvider>
            <OvbAuditConsole
              bundleName="sample.ovb"
              report={makeOvbReport(c.kind)}
              verifying={false}
              disabled={false}
              tamperedReceiptIndex={null}
              catalog={PT_BR}
              onSimulateTamper={vi.fn()}
              onRestoreOriginal={vi.fn()}
            />
          </LiveAnnouncerProvider>
        </LocaleProvider>,
      );
      const badge = container.querySelector('[data-testid="ovb-tau-badge"]');
      expect(badge?.getAttribute('data-tau')).toBe(c.expectedTau);
      expect(badge?.textContent).toContain(`τ: ${c.expectedTau}`);
      if (c.expectedDegraded) {
        expect(badge?.getAttribute('data-degraded')).toBe('true');
        expect(badge?.textContent).toContain('ACAL degradado');
      } else {
        expect(badge?.getAttribute('data-degraded')).toBeNull();
      }
      cleanupAll();
    }
  });
});
