import { LocaleProvider } from '@arkhe/ui';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, render } from '../../test/render';
import { type GgufSessionModel, GgufWorkbenchView } from './GgufWorkbenchView';

function makeSessionModel(overrides?: Partial<GgufSessionModel>): GgufSessionModel {
  return {
    id: 'model-1',
    inspection: {
      path: '/models/arkhe-7b.gguf',
      bytes: 4_096,
      inspection_scope: 'full_file',
      digest_hex: 'a'.repeat(64),
      header: {
        ok: true,
        magic_ok: true,
        available_bytes: 4_096,
        version: 3,
        tensor_count: 12_500,
        metadata_kv_count: 1_234,
        error: null,
      },
      metadata_entries: [
        {
          key: 'general.architecture',
          value_type: 'String',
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
    ...overrides,
  };
}

describe('GgufWorkbenchView locale formatting', () => {
  afterEach(() => {
    cleanupAll();
    vi.clearAllMocks();
  });

  it('formats tensor_count and metadata_kv_count with pt-BR thousands separators', () => {
    const model = makeSessionModel();
    const { container } = render(
      <LocaleProvider initialLocale="pt-BR">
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

    const values = Array.from(container.querySelectorAll('.gguf-stat-card__value')).map(
      (node) => node.textContent?.trim() ?? '',
    );

    expect(values).toContain('12.500');
    expect(values).toContain('1.234');
    expect(values).not.toContain('12,500');
    expect(values).not.toContain('1,234');
  });

  it('renders em dash fallback when tensor_count or metadata_kv_count is null', () => {
    const model = makeSessionModel({
      inspection: {
        ...makeSessionModel().inspection,
        header: {
          ok: true,
          magic_ok: true,
          available_bytes: 4_096,
          version: 3,
          tensor_count: null,
          metadata_kv_count: null,
          error: null,
        },
      },
    });
    const { container } = render(
      <LocaleProvider initialLocale="pt-BR">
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

    const values = Array.from(container.querySelectorAll('.gguf-stat-card__value')).map(
      (node) => node.textContent?.trim() ?? '',
    );

    expect(values.filter((v) => v === '—').length).toBeGreaterThanOrEqual(2);
  });
});
