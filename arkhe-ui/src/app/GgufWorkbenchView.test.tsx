import { LocaleProvider } from '@arkhe/ui';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, render } from '../../test/render';
import { PT_BR } from '../i18n/pt-BR';
import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';

function makeSessionModel(
  tensorCount: number | null,
  metadataKvCount: number | null,
): GgufSessionModel {
  return {
    id: 'model-1',
    inspection: {
      path: '/models/llama-3-8b.gguf',
      bytes: 4_096,
      inspection_scope: 'full_file',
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
});
