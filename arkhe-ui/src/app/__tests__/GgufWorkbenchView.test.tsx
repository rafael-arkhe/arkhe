import { LocaleProvider } from '@arkhe/ui';
import { afterEach, describe, expect, it, vi } from 'vitest';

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

import { cleanupAll, click, render } from '../../../test/render';
import {
  type GgufInferenceOutcome,
  type GgufSessionModel,
  GgufWorkbenchView,
  type InferenceOutcomeKind,
} from '../GgufWorkbenchView';

function makeBaseModel(overrides: Partial<GgufSessionModel> = {}): GgufSessionModel {
  return {
    id: 'model-outcome-1',
    inspection: {
      path: '/models/qwen-7b-q4.gguf',
      bytes: 4_096,
      digest_hex: 'b'.repeat(64),
      header: {
        ok: true,
        magic_ok: true,
        available_bytes: 4_096,
        version: 3,
        tensor_count: 32,
        metadata_kv_count: 16,
        error: null,
      },
      metadata_entries: [
        {
          key: 'general.architecture',
          value_type: 'string',
          value: 'qwen2',
          truncated: false,
        },
      ],
      metadata_truncated: false,
      metadata_error: null,
    },
    attestationReport: null,
    attestationError: null,
    attestationJson: '',
    ...overrides,
  };
}

describe('GgufWorkbenchView — distinção entre Abstenção Calibrada e Erro Técnico', () => {
  afterEach(() => {
    cleanupAll();
    vi.restoreAllMocks();
  });

  it('distinguishes_calibrated_abstention_from_runtime_error', () => {
    const abstentionKind: InferenceOutcomeKind = 'calibrated_abstention';
    const runtimeErrorKind: InferenceOutcomeKind = 'runtime_error';

    const abstentionOutcome: GgufInferenceOutcome = {
      kind: abstentionKind,
      ruleChange: {
        ruleId: 'POL-RISK-42',
        ruleVersion: 'v2.4',
        reason:
          'Limiar de risco alterado em tempo real exige confirmação humana antes de prosseguir.',
        holdLabel: 'HOLD',
      },
    };

    const runtimeErrorOutcome: GgufInferenceOutcome = {
      kind: runtimeErrorKind,
      error: {
        diagnosticCode: 'ARKHE_GGUF_EXEC_TIMEOUT',
        message: 'Worker timed out after 30000ms while decoding tensor metadata',
      },
    };

    const onConfirmAbstentionReevaluation = vi.fn();
    const onRetryRuntimeError = vi.fn();

    // 1. Fluxo de Abstenção Calibrada (mudança de regra em tempo real)
    const abstentionModel = makeBaseModel({
      id: 'model-abstention',
      inferenceOutcome: abstentionOutcome,
    });

    const { container: abstentionRoot } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <GgufWorkbenchView
          models={[abstentionModel]}
          selectedModelId={abstentionModel.id}
          onAddOrUpdateModel={vi.fn()}
          onSelectModel={vi.fn()}
          defaultTrustRootJson="[]"
          isNativeAvailable={false}
          onConfirmAbstentionReevaluation={onConfirmAbstentionReevaluation}
          onRetryRuntimeError={onRetryRuntimeError}
        />
      </LocaleProvider>,
    );

    const abstentionBanner = abstentionRoot.querySelector<HTMLElement>(
      '[data-testid="gguf-abstention-banner"]',
    );
    expect(abstentionBanner).not.toBeNull();
    expect(abstentionBanner?.getAttribute('role')).toBe('status');
    expect(abstentionBanner?.getAttribute('data-outcome')).toBe('calibrated_abstention');
    expect(abstentionBanner?.textContent).toContain('Abstenção Calibrada');
    expect(abstentionBanner?.textContent).toContain('POL-RISK-42');
    expect(abstentionBanner?.textContent).toContain(
      'Limiar de risco alterado em tempo real exige confirmação humana antes de prosseguir.',
    );

    // Não deve renderizar banner de erro técnico para abstenção calibrada
    expect(abstentionRoot.querySelector('[data-testid="gguf-runtime-error-banner"]')).toBeNull();

    // TauBadge deve refletir τ: HIPÓTESE / HOLD (sem colapsar em NÃO ENCONTRADO / degradado)
    const abstentionHeaderTau = abstentionRoot.querySelector('[data-testid="gguf-tau-badge"]');
    expect(abstentionHeaderTau?.getAttribute('data-tau')).toBe('HIPÓTESE');
    expect(abstentionHeaderTau?.getAttribute('data-degraded')).toBeNull();
    expect(abstentionHeaderTau?.textContent).toContain('τ: HIPÓTESE');
    expect(abstentionHeaderTau?.textContent).toContain('HOLD');

    const abstentionBannerTau = abstentionRoot.querySelector(
      '[data-testid="gguf-abstention-tau-badge"]',
    );
    expect(abstentionBannerTau?.getAttribute('data-tau')).toBe('HIPÓTESE');
    expect(abstentionBannerTau?.textContent).toContain('HOLD');

    // Ação explícita de confirmação/reavaliação
    const confirmBtn = abstentionRoot.querySelector<HTMLButtonElement>(
      '[data-testid="btn-confirm-gguf-abstention"]',
    );
    expect(confirmBtn).not.toBeNull();
    expect(confirmBtn?.textContent).toContain('Confirmar e reavaliar');
    click(confirmBtn as HTMLButtonElement);
    expect(onConfirmAbstentionReevaluation).toHaveBeenCalledTimes(1);
    expect(onConfirmAbstentionReevaluation).toHaveBeenCalledWith(abstentionModel);
    expect(onRetryRuntimeError).not.toHaveBeenCalled();

    cleanupAll();

    // 2. Fluxo de Erro Técnico (falha de execução no runtime)
    const runtimeErrorModel = makeBaseModel({
      id: 'model-runtime-error',
      inferenceOutcome: runtimeErrorOutcome,
    });

    const { container: errorRoot } = render(
      <LocaleProvider defaultLocale="pt-BR">
        <GgufWorkbenchView
          models={[runtimeErrorModel]}
          selectedModelId={runtimeErrorModel.id}
          onAddOrUpdateModel={vi.fn()}
          onSelectModel={vi.fn()}
          defaultTrustRootJson="[]"
          isNativeAvailable={false}
          onConfirmAbstentionReevaluation={onConfirmAbstentionReevaluation}
          onRetryRuntimeError={onRetryRuntimeError}
        />
      </LocaleProvider>,
    );

    const runtimeErrorBanner = errorRoot.querySelector<HTMLElement>(
      '[data-testid="gguf-runtime-error-banner"]',
    );
    expect(runtimeErrorBanner).not.toBeNull();
    expect(runtimeErrorBanner?.getAttribute('role')).toBe('alert');
    expect(runtimeErrorBanner?.getAttribute('data-outcome')).toBe('runtime_error');
    expect(runtimeErrorBanner?.textContent).toContain('Erro Técnico');

    const diagnosticCode = errorRoot.querySelector('[data-testid="gguf-runtime-error-code"]');
    expect(diagnosticCode?.textContent).toContain('ARKHE_GGUF_EXEC_TIMEOUT');
    expect(runtimeErrorBanner?.textContent).toContain(
      'Worker timed out after 30000ms while decoding tensor metadata',
    );

    // Não deve renderizar banner de abstenção calibrada para erro técnico
    expect(errorRoot.querySelector('[data-testid="gguf-abstention-banner"]')).toBeNull();

    // TauBadge deve refletir falha técnica (τ: NÃO ENCONTRADO degradado)
    const errorHeaderTau = errorRoot.querySelector('[data-testid="gguf-tau-badge"]');
    expect(errorHeaderTau?.getAttribute('data-tau')).toBe('NÃO ENCONTRADO');
    expect(errorHeaderTau?.getAttribute('data-degraded')).toBe('true');

    // Ação explícita de nova tentativa
    const retryBtn = errorRoot.querySelector<HTMLButtonElement>(
      '[data-testid="btn-retry-gguf-runtime-error"]',
    );
    expect(retryBtn).not.toBeNull();
    expect(retryBtn?.textContent).toContain('Tentar novamente');
    click(retryBtn as HTMLButtonElement);
    expect(onRetryRuntimeError).toHaveBeenCalledTimes(1);
    expect(onRetryRuntimeError).toHaveBeenCalledWith(runtimeErrorModel);
    expect(onConfirmAbstentionReevaluation).toHaveBeenCalledTimes(1);
  });
});
