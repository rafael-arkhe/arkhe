import { LiveAnnouncerProvider, LocaleProvider } from '@arkhe/ui';
import { act, useRef, useState } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const tauriMocks = vi.hoisted(() => ({
  invoke: vi.fn(),
  isTauri: vi.fn(() => false),
  listen: vi.fn(async () => () => {}),
}));

vi.mock('@tauri-apps/api/core', () => ({
  invoke: tauriMocks.invoke,
  isTauri: tauriMocks.isTauri,
}));

vi.mock('@tauri-apps/api/event', () => ({
  listen: tauriMocks.listen,
}));

import { cleanupAll, click, render } from '../../test/render';
import { PT_BR } from '../i18n/pt-BR';
import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';
import { ARKHE_GGUF_PATH_NOT_APPROVED } from './gguf-adapter';
import {
  DEMO_GGUF_ATTESTATION_JSON,
  DEMO_GGUF_DIGEST_HEX,
  DEMO_GGUF_FILENAME,
  DEMO_GGUF_TRUST_ROOT_JSON,
} from './gguf-demo-fixture';
import * as ggufExport from './gguf-export';
import { OvbAuditConsole } from './OvbAuditConsole';
import { compareReplicationBundle, parseReplicationBundle } from './replication-diff';
import { TrustRootProvider } from './TrustRootProvider';
import { useGgufSessionState } from './useGgufSessionState';
import type { VerifyApi } from './verify-adapter';
import type { OvbVerificationReport } from './verify-protocol';

const VALID_LOCAL_MODEL_DIGEST = '1a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f809';
const VALID_LOCAL_MANIFEST_HASH =
  '2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a';
const VALID_DRIFT_MANIFEST_HASH =
  '3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b';
const VALID_DRIFT_MODEL_DIGEST = '4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c';

function makeSessionModel(
  tensorCount: number | null,
  metadataKvCount: number | null,
): GgufSessionModel {
  return {
    id: 'model-1',
    inspection: {
      path: '/models/llama-3-8b.gguf',
      bytes: 4_096,
      digest_hex: VALID_LOCAL_MODEL_DIGEST,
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

async function waitForCondition(predicate: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 15));
    });
  }
  throw new Error('Timed out waiting for condition');
}

function makeVerifiedReport(digestHex = DEMO_GGUF_DIGEST_HEX) {
  return {
    ok: true,
    header: {
      ok: true,
      magic_ok: true,
      available_bytes: 374,
      version: 3,
      tensor_count: 1,
      metadata_kv_count: 1,
      error: null,
    },
    model_digest_hex: digestHex,
    declared_payload_digest_hex: digestHex,
    link: {
      ok: true,
      expected_hex: digestHex,
      computed_hex: digestHex,
      error: null,
    },
    payload_is_model: true,
    binding_mode: 'full_payload' as const,
    attestation: {
      ok: true,
      sha256: true,
      signature: true,
      inclusion: true,
      quorum: true,
      error: null,
    },
    error: null,
  };
}

function StatefulWorkbenchHarness({
  initialModels = [],
  defaultTrustRootJson = DEMO_GGUF_TRUST_ROOT_JSON,
  verifyApi = null,
  isNativeAvailable = false,
  onRegisterTrustRootSetter,
}: {
  initialModels?: GgufSessionModel[];
  defaultTrustRootJson?: string;
  verifyApi?: VerifyApi | null;
  isNativeAvailable?: boolean;
  onRegisterTrustRootSetter?: (setter: (next: string) => void) => void;
}) {
  const session = useGgufSessionState();
  const [trustRootJson, setTrustRootJson] = useState(defaultTrustRootJson);
  const seededRef = useRef(false);
  onRegisterTrustRootSetter?.(setTrustRootJson);
  if (!seededRef.current && session.models.length === 0 && initialModels.length > 0) {
    seededRef.current = true;
    for (const model of initialModels) {
      session.addOrUpdateModel(model);
    }
  }
  return (
    <LocaleProvider>
      <GgufWorkbenchView
        models={session.models}
        selectedModelId={session.selectedModelId}
        onAddOrUpdateModel={session.addOrUpdateModel}
        onSelectModel={session.selectModel}
        onRemoveModel={session.removeModel}
        onClearModels={session.clearModels}
        defaultTrustRootJson={trustRootJson}
        verifyApi={verifyApi}
        isNativeAvailable={isNativeAvailable}
      />
    </LocaleProvider>
  );
}

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 6; i += 1) {
    await act(async () => {
      await Promise.resolve();
    });
  }
}

function StatefulWorkbench({ verifyApi }: { verifyApi: VerifyApi }) {
  const [models, setModels] = useState<GgufSessionModel[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  return (
    <LocaleProvider>
      <TrustRootProvider verifyApi={verifyApi}>
        <GgufWorkbenchView
          models={models}
          selectedModelId={selectedId}
          onAddOrUpdateModel={(model) => {
            setModels((prev) => {
              const idx = prev.findIndex((item) => item.id === model.id);
              if (idx === -1) return [model, ...prev];
              const next = [...prev];
              next[idx] = model;
              return next;
            });
            setSelectedId(model.id);
          }}
          onSelectModel={setSelectedId}
          defaultTrustRootJson="{}"
          verifyApi={verifyApi}
          isNativeAvailable={true}
        />
      </TrustRootProvider>
    </LocaleProvider>
  );
}

describe('GgufWorkbenchView locale formatting', () => {
  beforeEach(() => {
    tauriMocks.invoke.mockReset();
    tauriMocks.isTauri.mockReset();
    tauriMocks.isTauri.mockReturnValue(false);
    tauriMocks.listen.mockReset();
    tauriMocks.listen.mockResolvedValue(() => {});
  });

  afterEach(() => {
    cleanupAll();
    tauriMocks.invoke.mockReset();
    tauriMocks.isTauri.mockReset();
    tauriMocks.isTauri.mockReturnValue(false);
    tauriMocks.listen.mockReset();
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
        model_digest_hex: VALID_LOCAL_MODEL_DIGEST,
        declared_payload_digest_hex: VALID_LOCAL_MODEL_DIGEST,
        link: 'matches',
        attestation: {
          verdict: 'verified',
          stages: {
            sha256: { ok: true, error: null },
            signature: { ok: true, error: null },
            inclusion: { ok: true, error: null },
            quorum: { ok: true, error: null },
          },
          payload_digest_hex: VALID_LOCAL_MODEL_DIGEST,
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

  it('verifies_in_memory_demo_via_wasm_even_when_tauri_is_true', async () => {
    tauriMocks.isTauri.mockReturnValue(true);
    tauriMocks.listen.mockResolvedValue(() => {});
    tauriMocks.invoke.mockRejectedValue(
      `[${ARKHE_GGUF_PATH_NOT_APPROVED}] identificador de modelo não aprovado ou revogado nesta sessão`,
    );

    const demoHeader = {
      ok: true,
      magic_ok: true,
      available_bytes: 374,
      version: 3,
      tensor_count: 1,
      metadata_kv_count: 2,
      error: null,
    };

    const inspectGgufStream = vi.fn(async () => ({
      bytes: 374,
      digest_hex: DEMO_GGUF_DIGEST_HEX,
      header: demoHeader,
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
    }));

    const verifyGgufAttestationDigest = vi.fn(async () => ({
      ok: true,
      header: demoHeader,
      model_digest_hex: DEMO_GGUF_DIGEST_HEX,
      declared_payload_digest_hex: DEMO_GGUF_DIGEST_HEX,
      link: {
        ok: true,
        expected_hex: DEMO_GGUF_DIGEST_HEX,
        computed_hex: DEMO_GGUF_DIGEST_HEX,
        error: null,
      },
      payload_is_model: true,
      binding_mode: 'full_payload' as const,
      attestation: {
        ok: true,
        sha256: true,
        signature: true,
        inclusion: true,
        quorum: true,
        error: null,
      },
      error: null,
    }));

    const verifyApi: VerifyApi = {
      verifyAttestation: vi.fn(),
      validateTrustRoot: vi.fn(async () => ({
        ok: true,
        keyCount: 1,
        fingerprints: ['aaaa…aaaa'],
        error: null,
      })),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      inspectGgufStream,
      verifyGgufAttestationDigest,
      dispose: vi.fn(),
    };

    const { container } = render(<StatefulWorkbench verifyApi={verifyApi} />);
    const loadSampleBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-load-sample-gguf-sidebar"]',
    );
    expect(loadSampleBtn).not.toBeNull();
    click(loadSampleBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(inspectGgufStream).toHaveBeenCalledTimes(1);
    expect(verifyGgufAttestationDigest).toHaveBeenCalledTimes(1);
    expect(tauriMocks.invoke).not.toHaveBeenCalled();

    const statusBadge = container.querySelector(
      `[data-testid="gguf-session-status-${DEMO_GGUF_FILENAME}"]`,
    );
    expect(statusBadge?.textContent?.trim()).toBe(PT_BR.app.ggufWorkbench.statusVerified);

    // Re-verifying the in-memory demo model from the Attestation tab also uses WASM instead of Tauri IPC
    const attestationTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="gguf-tab-attestation"]',
    );
    expect(attestationTab).not.toBeNull();
    click(attestationTab as HTMLButtonElement);
    await flushMicrotasks();

    const verifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-verify-gguf-attestation"]',
    );
    expect(verifyBtn).not.toBeNull();
    click(verifyBtn as HTMLButtonElement);
    await flushMicrotasks();

    expect(verifyGgufAttestationDigest).toHaveBeenCalledTimes(2);
    expect(tauriMocks.invoke).not.toHaveBeenCalled();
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

  it('mapeia verified -> CONFIRMADO, untrusted_signer -> HIPÓTESE e integrity_violation -> NÃO ENCONTRADO em emblema canônico único', () => {
    const cases: Array<{
      kind: OvbVerificationReport['verdictKind'];
      expectedState: string;
      expectedTau: string;
      expectedPromotionBlocked: boolean;
    }> = [
      {
        kind: 'verified',
        expectedState: 'VERIFICADO',
        expectedTau: 'CONFIRMADO',
        expectedPromotionBlocked: false,
      },
      {
        kind: 'untrusted_signer',
        expectedState: 'INDETERMINATE',
        expectedTau: 'HIPÓTESE',
        expectedPromotionBlocked: true,
      },
      {
        kind: 'integrity_violation',
        expectedState: 'NAO_DEMONSTRADO',
        expectedTau: 'NÃO ENCONTRADO',
        expectedPromotionBlocked: true,
      },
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
      expect(container.querySelector('[data-testid="ovb-tau-badge"]')).toBeNull();
      const badge = container.querySelector('[data-testid="ovb-epistemic-tau-badge"]');
      expect(badge?.getAttribute('data-epistemic-tau')).toBe(c.expectedState);
      expect(badge?.getAttribute('data-tau')).toBe(c.expectedTau);
      expect(badge?.getAttribute('data-promotion-blocked')).toBe(
        c.expectedPromotionBlocked ? 'true' : 'false',
      );
      expect(badge?.textContent).toContain(c.expectedTau);
      cleanupAll();
    }
  });
});

describe('GgufWorkbenchView demo attestation in Tauri & stale export guard', () => {
  beforeEach(() => {
    tauriMocks.invoke.mockReset();
    tauriMocks.isTauri.mockReset();
    tauriMocks.isTauri.mockReturnValue(false);
    tauriMocks.listen.mockReset();
    tauriMocks.listen.mockResolvedValue(() => {});
  });

  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it('verifica modelo demo em memória via WASM mesmo em modo Tauri sem chamar invoke(verify_model_attestation)', async () => {
    tauriMocks.isTauri.mockReturnValue(true);

    const inspectGgufStream = vi.fn().mockResolvedValue({
      bytes: 374,
      digest_hex: DEMO_GGUF_DIGEST_HEX,
      header: {
        ok: true,
        magic_ok: true,
        available_bytes: 374,
        version: 3,
        tensor_count: 1,
        metadata_kv_count: 1,
        error: null,
      },
      metadata_entries: [
        { key: 'general.architecture', value_type: 'string', value: 'llama', truncated: false },
      ],
      metadata_truncated: false,
      metadata_error: null,
    });
    const verifyGgufAttestationDigest = vi.fn().mockResolvedValue(makeVerifiedReport());
    const verifyApi: VerifyApi = {
      verifyAttestation: vi.fn(),
      validateTrustRoot: vi.fn(),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      inspectGgufStream,
      verifyGgufAttestationDigest,
      dispose: vi.fn(),
    };

    const { container } = render(
      <StatefulWorkbenchHarness verifyApi={verifyApi} isNativeAvailable={true} />,
    );

    const loadDemoBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-load-sample-gguf"]',
    );
    expect(loadDemoBtn).not.toBeNull();
    click(loadDemoBtn as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="gguf-active-model-name"]') !== null,
    );

    expect(container.querySelector('[data-testid="gguf-active-model-name"]')?.textContent).toBe(
      DEMO_GGUF_FILENAME,
    );
    expect(tauriMocks.invoke).not.toHaveBeenCalled();
    expect(verifyGgufAttestationDigest).toHaveBeenCalledTimes(1);
    expect(container.querySelector('[data-testid="gguf-attestation-error"]')).toBeNull();

    // Também garante que re-verificação manual do modelo demo em modo Tauri continua usando WASM (handle === null)
    const attestationTab = container.querySelector<HTMLButtonElement>(
      '[data-testid="gguf-tab-attestation"]',
    );
    expect(attestationTab).not.toBeNull();
    click(attestationTab as HTMLElement);

    const verifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-verify-gguf-attestation"]',
    );
    expect(verifyBtn).not.toBeNull();
    click(verifyBtn as HTMLElement);

    await waitForCondition(() => verifyGgufAttestationDigest.mock.calls.length === 2);
    expect(tauriMocks.invoke).not.toHaveBeenCalled();
  });

  it('desabilita e sinaliza exportações JSON/CSV/SARIF quando selectedIsStale é true e reabilita após reverificação', async () => {
    const downloadJsonSpy = vi
      .spyOn(ggufExport, 'downloadGgufJson')
      .mockImplementation(() => ({ filename: 'mock.json', content: '{}' }));
    const downloadCsvSpy = vi
      .spyOn(ggufExport, 'downloadGgufCsv')
      .mockImplementation(() => ({ filename: 'mock.csv', content: '' }));
    const downloadSarifSpy = vi
      .spyOn(ggufExport, 'downloadGgufSarif')
      .mockImplementation(() => ({ filename: 'mock.sarif.json', content: '{}' }));

    const verifyGgufAttestationDigest = vi
      .fn()
      .mockResolvedValue(makeVerifiedReport(VALID_LOCAL_MODEL_DIGEST));
    const verifyApi: VerifyApi = {
      verifyAttestation: vi.fn(),
      validateTrustRoot: vi.fn(),
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      verifyGgufAttestationDigest,
      dispose: vi.fn(),
    };

    const initialModel: GgufSessionModel = {
      ...makeSessionModel(10, 2),
      attestationReport: makeVerifiedReport(VALID_LOCAL_MODEL_DIGEST),
      attestationJson: DEMO_GGUF_ATTESTATION_JSON,
      verifiedSnapshot: {
        attestationJson: DEMO_GGUF_ATTESTATION_JSON,
        trustRootJson: DEMO_GGUF_TRUST_ROOT_JSON,
      },
    };

    let setTrustRoot!: (next: string) => void;
    const { container } = render(
      <StatefulWorkbenchHarness
        initialModels={[initialModel]}
        defaultTrustRootJson={DEMO_GGUF_TRUST_ROOT_JSON}
        verifyApi={verifyApi}
        isNativeAvailable={false}
        onRegisterTrustRootSetter={(setter) => {
          setTrustRoot = setter;
        }}
      />,
    );

    const jsonBtn = () =>
      container.querySelector<HTMLButtonElement>('[data-testid="btn-export-gguf-json"]');
    const csvBtn = () =>
      container.querySelector<HTMLButtonElement>('[data-testid="btn-export-gguf-csv"]');
    const sarifBtn = () =>
      container.querySelector<HTMLButtonElement>('[data-testid="btn-export-gguf-sarif"]');

    // Estado atual (não obsoleto): botões habilitados e sem aviso
    expect(jsonBtn()?.disabled).toBe(false);
    expect(csvBtn()?.disabled).toBe(false);
    expect(sarifBtn()?.disabled).toBe(false);
    expect(container.querySelector('[data-testid="gguf-export-stale-hint"]')).toBeNull();

    // Alterar trust root ativo torna o veredito obsoleto (selectedIsStale === true)
    await act(async () => {
      setTrustRoot('["ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"]');
    });

    const staleHint = container.querySelector('[data-testid="gguf-export-stale-hint"]');
    expect(staleHint).not.toBeNull();
    expect(staleHint?.textContent).toContain(PT_BR.app.ggufWorkbench.exportStaleHint);

    expect(jsonBtn()?.disabled).toBe(true);
    expect(csvBtn()?.disabled).toBe(true);
    expect(sarifBtn()?.disabled).toBe(true);
    expect(jsonBtn()?.getAttribute('aria-describedby')).toBe(staleHint?.id);
    expect(csvBtn()?.getAttribute('aria-describedby')).toBe(staleHint?.id);
    expect(sarifBtn()?.getAttribute('aria-describedby')).toBe(staleHint?.id);

    // Cliques nos botões bloqueados não disparam nenhum download
    click(jsonBtn() as HTMLElement);
    click(csvBtn() as HTMLElement);
    click(sarifBtn() as HTMLElement);
    expect(downloadJsonSpy).not.toHaveBeenCalled();
    expect(downloadCsvSpy).not.toHaveBeenCalled();
    expect(downloadSarifSpy).not.toHaveBeenCalled();

    // Reverificar na aba de atestação limpa o estado stale e reabilita exportações
    click(container.querySelector('[data-testid="gguf-tab-attestation"]') as HTMLElement);
    const reverifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-reverify-gguf-attestation"]',
    );
    expect(reverifyBtn).not.toBeNull();
    click(reverifyBtn as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="gguf-export-stale-hint"]') === null,
    );

    expect(jsonBtn()?.disabled).toBe(false);
    expect(csvBtn()?.disabled).toBe(false);
    expect(sarifBtn()?.disabled).toBe(false);

    click(jsonBtn() as HTMLElement);
    click(csvBtn() as HTMLElement);
    click(sarifBtn() as HTMLElement);
    expect(downloadJsonSpy).toHaveBeenCalledTimes(1);
    expect(downloadCsvSpy).toHaveBeenCalledTimes(1);
    expect(downloadSarifSpy).toHaveBeenCalledTimes(1);
    expect(downloadSarifSpy).toHaveBeenCalledWith(
      initialModel.inspection,
      expect.objectContaining({ ok: true }),
      PT_BR,
    );
  });
});

describe('GgufWorkbenchView quantization & weight memory summary', () => {
  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it('renders quantization breakdown and weight memory estimate from parsed GGUF', () => {
    const model: GgufSessionModel = {
      id: 'quant-model-1',
      inspection: {
        path: '/models/arkhe-llama-8b-q4km.gguf',
        bytes: 13_905_920,
        digest_hex: 'b'.repeat(64),
        inspection_scope: 'full_file',
        header: {
          ok: true,
          magic_ok: true,
          available_bytes: 13_905_920,
          version: 3,
          tensor_count: 3,
          metadata_kv_count: 4,
          error: null,
        },
        metadata_entries: [
          { key: 'general.architecture', value_type: 'string', value: 'llama', truncated: false },
          {
            key: 'general.name',
            value_type: 'string',
            value: 'Arkhe Llama 8B Q4_K_M',
            truncated: false,
          },
          { key: 'general.file_type', value_type: 'uint32', value: '15', truncated: false },
          { key: 'llama.context_length', value_type: 'uint32', value: '4096', truncated: false },
        ],
        metadata_truncated: false,
        metadata_error: null,
        tensors: [
          {
            name: 'blk.0.attn_q.weight',
            dimensions: [4096, 4096],
            ggml_type: 12,
            ggml_type_name: 'Q4_K',
            offset: 0,
          },
          {
            name: 'blk.0.attn_k.weight',
            dimensions: [4096, 1024],
            ggml_type: 8,
            ggml_type_name: 'Q8_0',
            offset: 9_437_184,
          },
          {
            name: 'blk.0.attn_norm.weight',
            dimensions: [4096],
            ggml_type: 1,
            ggml_type_name: 'F16',
            offset: 13_893_632,
          },
        ],
      },
      attestationReport: null,
      attestationError: null,
      attestationJson: '',
    };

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

    expect(container.querySelector('[data-testid="gguf-quantization-summary"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="gguf-quant-model-name"]')?.textContent).toBe(
      'Arkhe Llama 8B Q4_K_M',
    );
    expect(container.querySelector('[data-testid="gguf-quant-dominant"]')?.textContent).toBe(
      'Q4_K_M',
    );
    expect(container.querySelector('[data-testid="gguf-quant-parameters"]')?.textContent).toBe(
      '20,98 M',
    );
    expect(container.querySelector('[data-testid="gguf-quant-memory"]')?.textContent).toBe(
      '13.3 MiB',
    );
    expect(container.querySelector('[data-testid="gguf-quant-context"]')?.textContent).toBe(
      '4.096',
    );

    const q4Chip = container.querySelector('[data-testid="gguf-quant-type-Q4_K"]');
    const q8Chip = container.querySelector('[data-testid="gguf-quant-type-Q8_0"]');
    const f16Chip = container.querySelector('[data-testid="gguf-quant-type-F16"]');
    expect(q4Chip?.textContent).toContain('Q4_K');
    expect(q4Chip?.textContent).toContain('80%');
    expect(q8Chip?.textContent).toContain('Q8_0');
    expect(q8Chip?.textContent).toContain('20%');
    expect(f16Chip?.textContent).toContain('F16');

    expect(container.querySelector('[data-testid="gguf-quant-partial-notice"]')).toBeNull();
    expect(container.querySelector('[data-testid="gguf-quant-weights-note"]')?.textContent).toBe(
      PT_BR.app.ggufWorkbench.quantizationWeightsOnlyNote,
    );
  });

  it('sinaliza estimativa parcial quando apenas o prefixo do arquivo foi inspecionado', () => {
    const partialModel: GgufSessionModel = {
      id: 'partial-model-1',
      inspection: {
        path: '/models/large-70b-q4km.gguf',
        bytes: 40 * 1024 * 1024 * 1024,
        digest_hex: '',
        inspection_scope: 'prefix_only',
        header: {
          ok: true,
          magic_ok: true,
          available_bytes: 2 * 1024 * 1024,
          version: 3,
          tensor_count: 10,
          metadata_kv_count: 2,
          error: null,
        },
        metadata_entries: [
          { key: 'general.architecture', value_type: 'string', value: 'llama', truncated: false },
          { key: 'general.file_type', value_type: 'uint32', value: '15', truncated: false },
        ],
        metadata_truncated: false,
        metadata_error: null,
        tensors: [
          {
            name: 'blk.0.attn_q.weight',
            dimensions: [4096, 4096],
            ggml_type: 12,
            ggml_type_name: 'Q4_K',
            offset: 0,
          },
          {
            name: 'blk.0.attn_k.weight',
            dimensions: [4096, 1024],
            ggml_type: 8,
            ggml_type_name: 'Q8_0',
            offset: 9_437_184,
          },
        ],
      },
      attestationReport: null,
      attestationError: null,
      attestationJson: '',
    };

    const { container } = render(
      <LocaleProvider>
        <GgufWorkbenchView
          models={[partialModel]}
          selectedModelId={partialModel.id}
          onAddOrUpdateModel={vi.fn()}
          onSelectModel={vi.fn()}
          defaultTrustRootJson="{}"
          isNativeAvailable={false}
        />
      </LocaleProvider>,
    );

    const partialNotice = container.querySelector('[data-testid="gguf-quant-partial-notice"]');
    expect(partialNotice).not.toBeNull();
    expect(partialNotice?.textContent).toBe(
      PT_BR.app.ggufWorkbench.quantizationPartialTensorsNotice(2, 10),
    );
    expect(container.querySelector('[data-testid="gguf-quant-weights-note"]')).toBeNull();
  });
});

describe('GgufWorkbenchView independent replication diff comparator', () => {
  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  async function importReplicationJson(
    container: HTMLElement,
    filename: string,
    contents: string,
  ): Promise<void> {
    const fileInput = container.querySelector<HTMLInputElement>(
      '[data-testid="gguf-replication-file-input"]',
    );
    expect(fileInput).not.toBeNull();
    const file = new File([contents], filename, { type: 'application/json' });
    Object.defineProperty(file, 'text', {
      value: () => Promise.resolve(contents),
    });
    Object.defineProperty(fileInput, 'files', {
      value: [file],
      configurable: true,
    });
    await act(async () => {
      fileInput?.dispatchEvent(new Event('change', { bubbles: true }));
      await Promise.resolve();
      await Promise.resolve();
    });
  }

  it('renders_third_party_replication_diff_verdict', async () => {
    const localDigest = VALID_LOCAL_MODEL_DIGEST;
    const localManifest = VALID_LOCAL_MANIFEST_HASH;
    const model: GgufSessionModel = {
      ...makeSessionModel(12, 4),
      inspection: {
        ...makeSessionModel(12, 4).inspection,
        digest_hex: localDigest,
        metadata_entries: [
          { key: 'general.architecture', value_type: 'string', value: 'llama', truncated: false },
          {
            key: 'arkhe.manifest_hash',
            value_type: 'string',
            value: localManifest,
            truncated: false,
          },
          { key: 'arkhe.seed', value_type: 'uint32', value: '42', truncated: false },
          {
            key: 'arkhe.metric.perplexity',
            value_type: 'float32',
            value: '5.125',
            truncated: false,
          },
        ],
      },
    };

    const { container } = render(
      <LocaleProvider>
        <LiveAnnouncerProvider>
          <GgufWorkbenchView
            models={[model]}
            selectedModelId={model.id}
            onAddOrUpdateModel={vi.fn()}
            onSelectModel={vi.fn()}
            defaultTrustRootJson="[]"
            isNativeAvailable={false}
          />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    const verifyBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-verify-independent-replication"]',
    );
    expect(verifyBtn).not.toBeNull();
    expect(verifyBtn?.textContent).toContain('Verificar Replicação Independente');

    // 1. Pacote de terceiro compatível -> REPLICATED + τ: CONFIRMADO
    await importReplicationJson(
      container,
      'external-replicated.json',
      JSON.stringify({
        sourceLabel: 'auditoria-externa-v1',
        manifestHash: localManifest,
        seed: 42,
        modelSha256: localDigest,
        metrics: {
          bytes: 4_096,
          tensor_count: 12,
          perplexity: 5.1250004,
        },
        metricTolerances: {
          perplexity: 1e-4,
        },
      }),
    );

    const replicatedCard = container.querySelector('[data-testid="gguf-replication-verdict"]');
    expect(replicatedCard?.getAttribute('data-verdict')).toBe('REPLICATED');
    expect(
      container.querySelector('[data-testid="gguf-replication-verdict-status"]')?.textContent,
    ).toContain('REPLICATED');

    const replicatedTau = container.querySelector('[data-testid="gguf-replication-tau-badge"]');
    expect(replicatedTau?.getAttribute('data-tau')).toBe('CONFIRMADO');
    expect(replicatedTau?.getAttribute('data-degraded')).toBeNull();
    expect(
      container.querySelector('[data-testid="gguf-replication-degradation-warning"]'),
    ).toBeNull();
    expect(
      container
        .querySelector('[data-testid="gguf-replication-check-manifestHash"]')
        ?.getAttribute('data-matched'),
    ).toBe('true');
    expect(
      container
        .querySelector('[data-testid="gguf-replication-check-seed"]')
        ?.getAttribute('data-matched'),
    ).toBe('true');
    expect(
      container
        .querySelector('[data-testid="gguf-replication-check-modelSha256"]')
        ?.getAttribute('data-matched'),
    ).toBe('true');
    expect(
      container
        .querySelector('[data-testid="gguf-replication-metric-perplexity"]')
        ?.getAttribute('data-within-tolerance'),
    ).toBe('true');

    // 2. Pacote de terceiro com hashes/seed/métricas divergentes -> DRIFT_DETECTED + τ: HIPÓTESE degradado
    await importReplicationJson(
      container,
      'external-drift.json',
      JSON.stringify({
        sourceLabel: 'auditoria-externa-drift',
        manifestHash: VALID_DRIFT_MANIFEST_HASH,
        seed: 99,
        modelSha256: VALID_DRIFT_MODEL_DIGEST,
        metrics: {
          bytes: 4_096,
          perplexity: 6.5,
        },
        metricTolerances: {
          perplexity: 0.01,
        },
      }),
    );

    const driftCard = container.querySelector('[data-testid="gguf-replication-verdict"]');
    expect(driftCard?.getAttribute('data-verdict')).toBe('DRIFT_DETECTED');
    const driftTau = container.querySelector('[data-testid="gguf-replication-tau-badge"]');
    expect(driftTau?.getAttribute('data-tau')).toBe('HIPÓTESE');
    expect(driftTau?.getAttribute('data-degraded')).toBe('true');

    const warningBanner = container.querySelector(
      '[data-testid="gguf-replication-degradation-warning"]',
    );
    expect(warningBanner).not.toBeNull();
    expect(warningBanner?.textContent).toContain('manifestHash');
    expect(warningBanner?.textContent).toContain('seed');
    expect(warningBanner?.textContent).toContain('perplexity');
    expect(
      container
        .querySelector('[data-testid="gguf-replication-check-manifestHash"]')
        ?.getAttribute('data-matched'),
    ).toBe('false');
    expect(
      container
        .querySelector('[data-testid="gguf-replication-metric-perplexity"]')
        ?.getAttribute('data-within-tolerance'),
    ).toBe('false');

    // 3. Pacote JSON malformado -> INVALID_BUNDLE + τ: NÃO ENCONTRADO degradado
    await importReplicationJson(container, 'broken.json', '{invalid-json');
    const invalidCard = container.querySelector('[data-testid="gguf-replication-verdict"]');
    expect(invalidCard?.getAttribute('data-verdict')).toBe('INVALID_BUNDLE');
    const invalidTau = container.querySelector('[data-testid="gguf-replication-tau-badge"]');
    expect(invalidTau?.getAttribute('data-tau')).toBe('NÃO ENCONTRADO');
    expect(invalidTau?.getAttribute('data-degraded')).toBe('true');
    expect(
      container.querySelector('[data-testid="gguf-replication-degradation-warning"]'),
    ).not.toBeNull();

    // 4. Limpar pacote remove o veredito
    const clearBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-clear-replication-diff"]',
    );
    expect(clearBtn).not.toBeNull();
    click(clearBtn as HTMLElement);
    expect(container.querySelector('[data-testid="gguf-replication-verdict"]')).toBeNull();
  });

  it('rejects_trivial_placeholder_sha256_digests_in_replication_bundle_and_local_run', () => {
    const validLocalRun = {
      manifestHash: VALID_LOCAL_MANIFEST_HASH,
      seed: 42,
      modelSha256: VALID_LOCAL_MODEL_DIGEST,
      metrics: { bytes: 4_096, perplexity: 5.125 },
    };

    const placeholderModelBundle = JSON.stringify({
      sourceLabel: 'bundle-placeholder-model',
      manifestHash: VALID_LOCAL_MANIFEST_HASH,
      seed: 42,
      modelSha256: '0'.repeat(64),
      metrics: { bytes: 4_096, perplexity: 5.125 },
    });
    const parsedPlaceholderModel = parseReplicationBundle(placeholderModelBundle);
    expect(parsedPlaceholderModel.ok).toBe(false);

    const verdictPlaceholderModel = compareReplicationBundle(validLocalRun, placeholderModelBundle);
    expect(verdictPlaceholderModel.status).toBe('INVALID_BUNDLE');
    expect(verdictPlaceholderModel.tau).toBe('NÃO ENCONTRADO');
    expect(verdictPlaceholderModel.degraded).toBe(true);

    const placeholderManifestBundle = JSON.stringify({
      sourceLabel: 'bundle-placeholder-manifest',
      manifestHash: 'a'.repeat(64),
      seed: 42,
      modelSha256: VALID_LOCAL_MODEL_DIGEST,
      metrics: { bytes: 4_096, perplexity: 5.125 },
    });
    const parsedPlaceholderManifest = parseReplicationBundle(placeholderManifestBundle);
    expect(parsedPlaceholderManifest.ok).toBe(false);

    const verdictPlaceholderManifest = compareReplicationBundle(
      validLocalRun,
      placeholderManifestBundle,
    );
    expect(verdictPlaceholderManifest.status).toBe('INVALID_BUNDLE');
    expect(verdictPlaceholderManifest.tau).toBe('NÃO ENCONTRADO');
    expect(verdictPlaceholderManifest.degraded).toBe(true);

    const validExternalBundle = {
      sourceLabel: 'bundle-valid-external',
      manifestHash: VALID_LOCAL_MANIFEST_HASH,
      seed: 42,
      modelSha256: VALID_LOCAL_MODEL_DIGEST,
      metrics: { bytes: 4_096, perplexity: 5.125 },
    };

    const verdictLocalPlaceholderSha = compareReplicationBundle(
      { ...validLocalRun, modelSha256: '0'.repeat(64) },
      validExternalBundle,
    );
    expect(verdictLocalPlaceholderSha.status).toBe('INVALID_BUNDLE');
    expect(verdictLocalPlaceholderSha.tau).toBe('NÃO ENCONTRADO');
    expect(verdictLocalPlaceholderSha.degraded).toBe(true);

    const verdictLocalPlaceholderManifest = compareReplicationBundle(
      { ...validLocalRun, manifestHash: 'f'.repeat(64) },
      validExternalBundle,
    );
    expect(verdictLocalPlaceholderManifest.status).toBe('INVALID_BUNDLE');
    expect(verdictLocalPlaceholderManifest.tau).toBe('NÃO ENCONTRADO');
    expect(verdictLocalPlaceholderManifest.degraded).toBe(true);
  });

  it('rejeita fail-closed pacotes de replicação com digests SHA-256 placeholder triviais em modelSha256 ou manifestHash', async () => {
    const validLocalDigest = '1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef';
    const validLocalManifest = 'fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321';
    const placeholders = ['0'.repeat(64), 'a'.repeat(64), 'f'.repeat(64), 'F'.repeat(64)];

    for (const placeholder of placeholders) {
      const badModelParsed = parseReplicationBundle(
        JSON.stringify({
          manifestHash: validLocalManifest,
          seed: 42,
          modelSha256: placeholder,
          metrics: { bytes: 4_096 },
        }),
      );
      expect(badModelParsed.ok).toBe(false);
      if (!badModelParsed.ok) {
        expect(badModelParsed.error).toMatch(/placeholder/i);
      }

      const badManifestParsed = parseReplicationBundle(
        JSON.stringify({
          manifestHash: placeholder,
          seed: 42,
          modelSha256: validLocalDigest,
          metrics: { bytes: 4_096 },
        }),
      );
      expect(badManifestParsed.ok).toBe(false);
      if (!badManifestParsed.ok) {
        expect(badManifestParsed.error).toMatch(/placeholder/i);
      }
    }

    const prefixedManifestParsed = parseReplicationBundle(
      JSON.stringify({
        manifestHash: `sha256:${'0'.repeat(64)}`,
        seed: 42,
        modelSha256: validLocalDigest,
        metrics: { bytes: 4_096 },
      }),
    );
    expect(prefixedManifestParsed.ok).toBe(false);

    const directVerdict = compareReplicationBundle(
      {
        manifestHash: validLocalManifest,
        seed: 42,
        modelSha256: validLocalDigest,
        metrics: { bytes: 4_096 },
      },
      {
        manifestHash: validLocalManifest,
        seed: 42,
        modelSha256: '0'.repeat(64),
        metrics: { bytes: 4_096 },
      },
    );
    expect(directVerdict.status).toBe('INVALID_BUNDLE');
    expect(directVerdict.tau).toBe('NÃO ENCONTRADO');
    expect(directVerdict.degraded).toBe(true);
    expect(directVerdict.reasons.join(' ')).toMatch(/placeholder/i);

    const model: GgufSessionModel = {
      ...makeSessionModel(12, 4),
      inspection: {
        ...makeSessionModel(12, 4).inspection,
        digest_hex: validLocalDigest,
        metadata_entries: [
          {
            key: 'arkhe.manifest_hash',
            value_type: 'string',
            value: validLocalManifest,
            truncated: false,
          },
          { key: 'arkhe.seed', value_type: 'uint32', value: '42', truncated: false },
        ],
      },
    };

    const { container } = render(
      <LocaleProvider>
        <LiveAnnouncerProvider>
          <GgufWorkbenchView
            models={[model]}
            selectedModelId={model.id}
            onAddOrUpdateModel={vi.fn()}
            onSelectModel={vi.fn()}
            defaultTrustRootJson="[]"
            isNativeAvailable={false}
          />
        </LiveAnnouncerProvider>
      </LocaleProvider>,
    );

    await importReplicationJson(
      container,
      'placeholder-bundle.json',
      JSON.stringify({
        sourceLabel: 'bundle-placeholder',
        manifestHash: validLocalManifest,
        seed: 42,
        modelSha256: 'a'.repeat(64),
        metrics: { bytes: 4_096 },
      }),
    );

    const verdictCard = container.querySelector('[data-testid="gguf-replication-verdict"]');
    expect(verdictCard?.getAttribute('data-verdict')).toBe('INVALID_BUNDLE');
    const tauBadge = container.querySelector('[data-testid="gguf-replication-tau-badge"]');
    expect(tauBadge?.getAttribute('data-tau')).toBe('NÃO ENCONTRADO');
    expect(tauBadge?.getAttribute('data-degraded')).toBe('true');
  });
});
