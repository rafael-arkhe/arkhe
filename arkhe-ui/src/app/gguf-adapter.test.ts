/**
 * A fiação do IPC — o teste que prova que o `src/app/` chama mesmo
 * `inspect_gguf_model`, e que se porta bem quando **não** há Tauri.
 *
 * # O que um mock prova, e o que não prova
 *
 * Isto prova a **fiação**: que o nome do comando, a forma dos argumentos e a
 * leitura da resposta são os que o `src-tauri/src/lib.rs` declara; que o
 * `invoke` é chamado quando há runtime e **não** é chamado quando não há; e que
 * a degradação fora do Tauri é um caminho próprio, e não um `catch` genérico.
 *
 * Isto **não** prova que o IPC real funciona. Um mock substitui precisamente a
 * peça que só existe dentro de um webview — `window.__TAURI_INTERNALS__` — e
 * portanto não diz nada sobre o runtime. Essa parte exige `npm run tauri:dev`
 * numa sessão gráfica; nenhum teste deste ficheiro a substitui.
 *
 * Os valores esperados vêm das constantes conhecidas do NIST (`SHA-256("")`),
 * como no lado Rust, para que o teste não seja a implementação a concordar
 * consigo mesma.
 */
import { beforeEach, describe, expect, it, vi } from 'vitest';

// `vi.hoisted` e não `const` no escopo do ficheiro: as fábricas do `vi.mock` são
// içadas para cima dos `import`, e os `import` são avaliados antes de qualquer
// `const` deste ficheiro — referenciar um `const` de fora daria
// "Cannot access before initialization".
const mocks = vi.hoisted(() => ({
  invoke: vi.fn(),
  isTauri: vi.fn(),
  listen: vi.fn(),
}));

vi.mock('@tauri-apps/api/core', () => ({
  invoke: mocks.invoke,
  isTauri: mocks.isTauri,
}));

vi.mock('@tauri-apps/api/event', () => ({
  listen: mocks.listen,
}));

import { EN } from '../i18n/en';
import { PT_PT } from '../i18n/pt-PT';
import {
  ARKHE_GGUF_PATH_NOT_APPROVED,
  GGUF_DRAG_DROP_EVENT,
  inspectGgufFile,
  inspectGgufModel,
  nativeInspectionAvailable,
  parseInspection,
  parseModelAttestationReport,
  pickGgufModelFile,
  subscribeGgufFileDrop,
  verifyModelAttestation,
} from './gguf-adapter';
import type { VerifyWorkerRequest, VerifyWorkerResponse } from './verify-protocol';
import { createVerifyWorkerHandler, type GgufStreamInspectorLike } from './verify-worker';
import { createWorkerVerifyApi, type WorkerLike } from './verify-worker-supervisor';

const HANDLE = 'gguf-0000000000000001-deadbeefcafebabe';
const DISPLAY_NAME = 'arkhe.gguf';

/** `SHA-256("")`, do NIST — a mesma constante que o teste de `src-tauri`. */
const SHA256_VAZIO = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

/** Uma resposta com a forma que `ModelInspection` (Rust) serializa. */
const RESPOSTA_VALIDA = {
  handle: HANDLE,
  path: DISPLAY_NAME,
  bytes: 217204,
  digest_hex: SHA256_VAZIO,
  header: {
    ok: true,
    magic_ok: true,
    available_bytes: 217204,
    version: 3,
    tensor_count: 0,
    metadata_kv_count: 0,
    error: null,
  },
};

beforeEach(() => {
  mocks.invoke.mockReset();
  mocks.isTauri.mockReset();
  mocks.listen.mockReset();
});

describe('inspectGgufModel — dentro do Tauri', () => {
  beforeEach(() => {
    mocks.isTauri.mockReturnValue(true);
  });

  it('chama `inspect_gguf_model` com o handle opaco e devolve a inspeção', async () => {
    mocks.invoke.mockResolvedValue(RESPOSTA_VALIDA);

    const resultado = await inspectGgufModel(HANDLE);

    expect(mocks.invoke).toHaveBeenCalledTimes(1);
    expect(mocks.invoke).toHaveBeenCalledWith('inspect_gguf_model', { handle: HANDLE });

    expect(resultado).toEqual({
      kind: 'inspected',
      inspection: {
        handle: HANDLE,
        path: DISPLAY_NAME,
        bytes: 217204,
        digest_hex: SHA256_VAZIO,
        header: {
          ok: true,
          magic_ok: true,
          available_bytes: 217204,
          version: 3,
          tensor_count: 0,
          metadata_kv_count: 0,
          error: null,
        },
      },
    });
  });

  it('propaga `[ARKHE_GGUF_PATH_NOT_APPROVED]` quando o handle não é aprovado pelo backend', async () => {
    mocks.invoke.mockRejectedValue(
      `[${ARKHE_GGUF_PATH_NOT_APPROVED}] identificador de modelo não aprovado ou revogado nesta sessão`,
    );

    const resultado = await inspectGgufModel('/etc/passwd');

    expect(mocks.invoke).toHaveBeenCalledWith('inspect_gguf_model', { handle: '/etc/passwd' });
    expect(resultado.kind).toBe('failed');
    if (resultado.kind !== 'failed') throw new Error('esperava `failed`');
    expect(resultado.message).toContain(`[${ARKHE_GGUF_PATH_NOT_APPROVED}]`);
  });

  it('o eco do `handle` e do `path` permite correlacionar respostas', async () => {
    mocks.invoke.mockResolvedValue({ ...RESPOSTA_VALIDA, handle: HANDLE, path: DISPLAY_NAME });

    const resultado = await inspectGgufModel(HANDLE);
    expect(resultado.kind === 'inspected' && resultado.inspection.handle).toBe(HANDLE);
    expect(resultado.kind === 'inspected' && resultado.inspection.path).toBe(DISPLAY_NAME);
  });

  it('conteúdo inválido é um RESULTADO, não uma falha — digest e cabeçalho separados', async () => {
    mocks.invoke.mockResolvedValue({
      handle: HANDLE,
      path: DISPLAY_NAME,
      bytes: 16,
      digest_hex: SHA256_VAZIO,
      header: {
        ok: false,
        magic_ok: false,
        available_bytes: 16,
        version: null,
        tensor_count: null,
        metadata_kv_count: null,
        error: 'magic inválido: esperado "GGUF"',
      },
    });

    const resultado = await inspectGgufModel(HANDLE);

    expect(resultado.kind).toBe('inspected');
    if (resultado.kind !== 'inspected') throw new Error('esperava `inspected`');

    expect(resultado.inspection.header.ok).toBe(false);
    expect(resultado.inspection.digest_hex).toBe(SHA256_VAZIO);
    expect(resultado.inspection.header.error).toContain('magic');
    expect(resultado.inspection.header.version).toBeNull();
    expect(resultado.inspection.header.tensor_count).toBeNull();
  });

  it('o `Err` do comando chega como STRING e vira `failed`, não uma exceção', async () => {
    mocks.invoke.mockRejectedValue(
      `não foi possível ler ${DISPLAY_NAME}: o sistema não consegue encontrar o arquivo`,
    );

    const resultado = await inspectGgufModel(HANDLE);

    expect(resultado.kind).toBe('failed');
    if (resultado.kind !== 'failed') throw new Error('esperava `failed`');
    expect(resultado.message).toContain('não foi possível ler');
  });

  it('uma resposta com forma inesperada é `failed` — nada é adivinhado', async () => {
    mocks.invoke.mockResolvedValue({ handle: HANDLE, path: DISPLAY_NAME, header: {} });

    const resultado = await inspectGgufModel(HANDLE);

    expect(resultado.kind).toBe('failed');
    if (resultado.kind !== 'failed') throw new Error('esperava `failed`');
    expect(resultado.message).toContain('forma declarada');
    expect(resultado.message).not.toContain('`');
    expect(resultado.message).not.toContain('inspect_gguf_model');
  });

  it('devolve `cancelled` imediatamente se o AbortSignal já estiver abortado sem chamar `invoke`', async () => {
    const controller = new AbortController();
    controller.abort();

    const resultado = await inspectGgufModel(HANDLE, { signal: controller.signal });

    expect(resultado).toEqual({ kind: 'cancelled' });
    expect(mocks.invoke).not.toHaveBeenCalled();
  });

  it('devolve `cancelled` ao abortar durante um `invoke` pendente e ignora a resolução tardia', async () => {
    let resolveInvoke!: (value: unknown) => void;
    mocks.invoke.mockReturnValue(
      new Promise((resolve) => {
        resolveInvoke = resolve;
      }),
    );

    const controller = new AbortController();
    const pending = inspectGgufModel(HANDLE, { signal: controller.signal, timeoutMs: 30_000 });
    controller.abort();

    const resultado = await pending;
    expect(resultado).toEqual({ kind: 'cancelled' });

    resolveInvoke(RESPOSTA_VALIDA);
    await Promise.resolve();
  });

  it('devolve `failed` com mensagem clara de timeout quando excede `timeoutMs`', async () => {
    vi.useFakeTimers();
    try {
      let resolveInvoke!: (value: unknown) => void;
      mocks.invoke.mockReturnValue(
        new Promise((resolve) => {
          resolveInvoke = resolve;
        }),
      );

      const pending = inspectGgufModel(HANDLE, { timeoutMs: 5000 });
      await vi.advanceTimersByTimeAsync(5000);

      const resultado = await pending;
      expect(resultado.kind).toBe('failed');
      if (resultado.kind !== 'failed') throw new Error('esperava `failed`');
      expect(resultado.message).toContain('5s');
      expect(resultado.message.toLowerCase()).toContain('tempo limite');
      expect(resultado.message.toLowerCase()).not.toContain('timeout');

      resolveInvoke(RESPOSTA_VALIDA);
      await Promise.resolve();
    } finally {
      vi.useRealTimers();
    }
  });
});

describe('inspectGgufModel — fora do Tauri', () => {
  beforeEach(() => {
    mocks.isTauri.mockReturnValue(false);
  });

  it('devolve `unavailable` e NÃO chama o `invoke`', async () => {
    const resultado = await inspectGgufModel(HANDLE);

    expect(resultado).toEqual({ kind: 'unavailable' });
    expect(mocks.invoke).not.toHaveBeenCalled();
  });

  it('não lança: o caminho de degradação é um valor, não uma exceção', async () => {
    await expect(inspectGgufModel(HANDLE)).resolves.toEqual({ kind: 'unavailable' });
  });

  it('`unavailable` não é `failed` — não há erro nenhum a reportar', async () => {
    const resultado = await inspectGgufModel(HANDLE);
    expect(resultado.kind).not.toBe('failed');
  });

  it('`nativeInspectionAvailable()` reflete o runtime, sem cache', () => {
    expect(nativeInspectionAvailable()).toBe(false);

    mocks.isTauri.mockReturnValue(true);
    expect(nativeInspectionAvailable()).toBe(true);
  });
});

describe('parseInspection', () => {
  it('interpreta a forma declarada', () => {
    expect(parseInspection(RESPOSTA_VALIDA)).toEqual(RESPOSTA_VALIDA);
  });

  it('recusa o que não é objecto', () => {
    for (const entrada of [null, undefined, 42, 'texto', [], true]) {
      expect(parseInspection(entrada)).toBeNull();
    }
  });

  it('recusa campos obrigatórios em falta ou com o tipo errado', () => {
    expect(parseInspection({ ...RESPOSTA_VALIDA, bytes: '217204' })).toBeNull();
    expect(parseInspection({ ...RESPOSTA_VALIDA, digest_hex: undefined })).toBeNull();
    expect(parseInspection({ ...RESPOSTA_VALIDA, path: null })).toBeNull();
    expect(parseInspection({ ...RESPOSTA_VALIDA, header: null })).toBeNull();
    expect(
      parseInspection({ ...RESPOSTA_VALIDA, header: { ...RESPOSTA_VALIDA.header, ok: 'true' } }),
    ).toBeNull();
  });

  it('recusa uma `error` presente mas ilegível, em vez de engolir a causa', () => {
    expect(
      parseInspection({ ...RESPOSTA_VALIDA, header: { ...RESPOSTA_VALIDA.header, error: 7 } }),
    ).toBeNull();
  });

  it('`null` e ausente são a mesma coisa nos campos opcionais — e não zero', () => {
    const interpretado = parseInspection({
      ...RESPOSTA_VALIDA,
      header: { ...RESPOSTA_VALIDA.header, version: null, tensor_count: null },
    });

    expect(interpretado).not.toBeNull();
    expect(interpretado?.header.version).toBeNull();
    expect(interpretado?.header.tensor_count).toBeNull();
  });
});

const RELATORIO_LIGADO_VALIDO = {
  ok: true,
  header: RESPOSTA_VALIDA.header,
  model_digest_hex: SHA256_VAZIO,
  declared_payload_digest_hex: SHA256_VAZIO,
  link: {
    ok: true,
    expected_hex: SHA256_VAZIO,
    computed_hex: SHA256_VAZIO,
    error: null,
  },
  payload_is_model: true,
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

describe('pickGgufModelFile', () => {
  it('devolve `unavailable` fora do Tauri sem chamar o IPC', async () => {
    mocks.isTauri.mockReturnValue(false);
    await expect(pickGgufModelFile()).resolves.toEqual({ kind: 'unavailable' });
    expect(mocks.invoke).not.toHaveBeenCalled();
  });

  it('invoca `pick_gguf_model` no backend e devolve `ModelSelection` com handle opaco', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.invoke.mockResolvedValue({ handle: HANDLE, display_name: DISPLAY_NAME });

    const resultado = await pickGgufModelFile();
    expect(mocks.invoke).toHaveBeenCalledWith('pick_gguf_model', {
      filterName: 'Modelo GGUF',
    });
    expect(resultado).toEqual({
      kind: 'selected',
      selection: { handle: HANDLE, display_name: DISPLAY_NAME },
    });
  });

  it('usa o rótulo de filtro localizado do catálogo activo (EN e pt-PT)', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.invoke.mockResolvedValue({ handle: HANDLE, display_name: 'llama.gguf' });

    const resultado = await pickGgufModelFile({ catalog: EN });
    expect(mocks.invoke).toHaveBeenLastCalledWith('pick_gguf_model', {
      filterName: 'GGUF model',
    });
    expect(resultado).toEqual({
      kind: 'selected',
      selection: { handle: HANDLE, display_name: 'llama.gguf' },
    });

    await pickGgufModelFile({ catalog: PT_PT });
    expect(mocks.invoke).toHaveBeenLastCalledWith('pick_gguf_model', {
      filterName: 'Modelo GGUF',
    });
  });

  it('devolve `cancelled` quando o diálogo é cancelado', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.invoke.mockResolvedValue(null);
    await expect(pickGgufModelFile()).resolves.toEqual({ kind: 'cancelled' });
  });

  it('devolve `failed` quando o backend rejeita', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.invoke.mockRejectedValue(new Error('dialog blocked'));
    await expect(pickGgufModelFile()).resolves.toEqual({
      kind: 'failed',
      message: 'dialog blocked',
    });
  });
});

describe('subscribeGgufFileDrop', () => {
  it('escuta o evento nativo `arkhe://gguf-file-drop` e entrega `ModelSelection` ao onDrop', async () => {
    mocks.isTauri.mockReturnValue(true);
    const unlistenSpy = vi.fn();
    let capturedHandler: ((event: { payload: unknown }) => void) | null = null;
    mocks.listen.mockImplementation(async (_eventName, cb) => {
      capturedHandler = cb as (event: { payload: unknown }) => void;
      return unlistenSpy;
    });

    const onEnter = vi.fn();
    const onLeave = vi.fn();
    const onDrop = vi.fn();
    const onError = vi.fn();

    const unsubscribe = subscribeGgufFileDrop({ onEnter, onLeave, onDrop, onError });
    await Promise.resolve();

    expect(mocks.listen).toHaveBeenCalledWith(GGUF_DRAG_DROP_EVENT, expect.any(Function));
    expect(capturedHandler).not.toBeNull();

    const emit = capturedHandler as unknown as (event: { payload: unknown }) => void;
    emit({ payload: { type: 'enter' } });
    expect(onEnter).toHaveBeenCalledTimes(1);

    emit({
      payload: {
        type: 'drop',
        selection: { handle: HANDLE, display_name: DISPLAY_NAME },
      },
    });
    expect(onLeave).toHaveBeenCalledTimes(1);
    expect(onDrop).toHaveBeenCalledWith({ handle: HANDLE, display_name: DISPLAY_NAME });

    emit({
      payload: {
        type: 'error',
        message: '[ARKHE_GGUF_NOT_REGULAR_FILE] não é arquivo regular',
      },
    });
    expect(onError).toHaveBeenCalledWith('[ARKHE_GGUF_NOT_REGULAR_FILE] não é arquivo regular');

    unsubscribe();
    expect(unlistenSpy).toHaveBeenCalledTimes(1);
  });
});

describe('verifyModelAttestation', () => {
  it('devolve `unavailable` fora do Tauri sem chamar `invoke`', async () => {
    mocks.isTauri.mockReturnValue(false);
    await expect(verifyModelAttestation(HANDLE, '{}', '[]')).resolves.toEqual({
      kind: 'unavailable',
    });
    expect(mocks.invoke).not.toHaveBeenCalled();
  });

  it('invoca `verify_model_attestation` com handle opaco e argumentos camelCase e devolve `verified`', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.invoke.mockResolvedValue(RELATORIO_LIGADO_VALIDO);

    const resultado = await verifyModelAttestation(HANDLE, '{"a":1}', '["ff"]');
    expect(mocks.invoke).toHaveBeenCalledWith('verify_model_attestation', {
      handle: HANDLE,
      attestationJson: '{"a":1}',
      trustRootJson: '["ff"]',
    });
    expect(resultado).toEqual({ kind: 'verified', report: RELATORIO_LIGADO_VALIDO });
  });

  it('propaga `[ARKHE_GGUF_PATH_NOT_APPROVED]` quando o handle não é aprovado pelo backend', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.invoke.mockRejectedValueOnce(
      `[${ARKHE_GGUF_PATH_NOT_APPROVED}] identificador de modelo não aprovado ou revogado nesta sessão`,
    );

    const resultado = await verifyModelAttestation('/etc/shadow', '{}', '[]');
    expect(resultado.kind).toBe('failed');
    if (resultado.kind !== 'failed') throw new Error('esperava `failed`');
    expect(resultado.message).toContain(`[${ARKHE_GGUF_PATH_NOT_APPROVED}]`);
  });

  it('devolve `failed` quando o comando rejeita ou a forma diverge', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.invoke.mockRejectedValueOnce('arquivo excede o limite');
    await expect(verifyModelAttestation(HANDLE, '{}', '[]')).resolves.toEqual({
      kind: 'failed',
      message: 'arquivo excede o limite',
    });

    mocks.invoke.mockResolvedValueOnce({ ok: true });
    const malformado = await verifyModelAttestation(HANDLE, '{}', '[]');
    expect(malformado.kind).toBe('failed');
    if (malformado.kind === 'failed') {
      expect(malformado.message).toContain('forma declarada');
    }
  });
});

describe('parseModelAttestationReport', () => {
  it('aceita link=null e declared_payload_digest_hex=null quando atestação não interpretou', () => {
    const parsed = parseModelAttestationReport({
      ...RELATORIO_LIGADO_VALIDO,
      ok: false,
      declared_payload_digest_hex: null,
      link: null,
      payload_is_model: false,
      error: 'entrada: JSON inválido',
    });
    expect(parsed).not.toBeNull();
    expect(parsed?.link).toBeNull();
    expect(parsed?.declared_payload_digest_hex).toBeNull();
  });

  it('recusa objectos com tipos inválidos', () => {
    expect(parseModelAttestationReport(null)).toBeNull();
    expect(
      parseModelAttestationReport({ ...RELATORIO_LIGADO_VALIDO, link: { ok: 'yes' } }),
    ).toBeNull();
    expect(
      parseModelAttestationReport({ ...RELATORIO_LIGADO_VALIDO, attestation: null }),
    ).toBeNull();
    expect(
      parseModelAttestationReport({ ...RELATORIO_LIGADO_VALIDO, binding_mode: 'invalid_mode' }),
    ).toBeNull();
  });

  it('valida binding_mode full_payload e streaming_digest', () => {
    const full = parseModelAttestationReport({
      ...RELATORIO_LIGADO_VALIDO,
      binding_mode: 'full_payload',
    });
    expect(full?.binding_mode).toBe('full_payload');

    const streaming = parseModelAttestationReport({
      ...RELATORIO_LIGADO_VALIDO,
      payload_is_model: false,
      binding_mode: 'streaming_digest',
    });
    expect(streaming?.binding_mode).toBe('streaming_digest');
    expect(streaming?.payload_is_model).toBe(false);
  });
});

describe('parseInspection metadata fields', () => {
  it('aceita metadata_entries, metadata_truncated e metadata_error válidos', () => {
    const parsed = parseInspection({
      handle: HANDLE,
      path: DISPLAY_NAME,
      bytes: 4096,
      digest_hex: 'aa'.repeat(32),
      header: {
        ok: true,
        magic_ok: true,
        available_bytes: 4096,
        version: 3,
        tensor_count: 10,
        metadata_kv_count: 2,
        error: null,
      },
      metadata_entries: [
        { key: 'general.architecture', value_type: 'string', value: 'llama', truncated: false },
        { key: 'llama.context_length', value_type: 'uint32', value: '8192', truncated: false },
      ],
      metadata_truncated: true,
      metadata_error: null,
    });
    expect(parsed).not.toBeNull();
    expect(parsed?.metadata_entries).toHaveLength(2);
    expect(parsed?.metadata_truncated).toBe(true);
    expect(parsed?.metadata_error).toBeNull();
  });

  it('recusa metadata_entries ou metadata_truncated malformados', () => {
    const base = {
      handle: HANDLE,
      path: DISPLAY_NAME,
      bytes: 28,
      digest_hex: 'aa'.repeat(32),
      header: {
        ok: true,
        magic_ok: true,
        available_bytes: 28,
        version: 3,
        tensor_count: 1,
        metadata_kv_count: 1,
        error: null,
      },
    };
    expect(parseInspection({ ...base, metadata_entries: 'not-array' })).toBeNull();
    expect(parseInspection({ ...base, metadata_entries: [{ key: 123 }] })).toBeNull();
    expect(parseInspection({ ...base, metadata_truncated: 'yes' })).toBeNull();
    expect(parseInspection({ ...base, metadata_error: 42 })).toBeNull();
  });
});

/**
 * Cria um par `WorkerLike` em memória ligado a `createVerifyWorkerHandler` para
 * testar o protocolo de streaming GGUF (backpressure, progresso, cancelamento e
 * libertação do handle WASM) sem precisar de Worker real do browser.
 */
function createInMemoryGgufWorker(options: {
  inspectorFactory: () => GgufStreamInspectorLike;
  verifyGgufAttestationDigest?: (
    headerJson: string,
    modelDigestHex: string,
    modelBytes: number,
    attestationJson: string,
    trustRootJson: string,
  ) => string;
  onRequest?: (request: VerifyWorkerRequest, transfer?: Transferable[]) => void;
}) {
  const messageListeners = new Set<(event: MessageEvent<VerifyWorkerResponse>) => void>();
  const handler = createVerifyWorkerHandler({
    initWasm: async () => {},
    verifyAttestation: () => '{}',
    createGgufStreamInspector: options.inspectorFactory,
    verifyGgufAttestationDigest: options.verifyGgufAttestationDigest,
    postMessage: (message) => {
      queueMicrotask(() => {
        const event = { data: message } as MessageEvent<VerifyWorkerResponse>;
        for (const listener of messageListeners) {
          listener(event);
        }
      });
    },
  });

  const worker: WorkerLike = {
    postMessage(message, transfer) {
      options.onRequest?.(message, transfer);
      void handler(message);
    },
    terminate() {
      messageListeners.clear();
    },
    addEventListener(type, listener) {
      if (type === 'message') {
        messageListeners.add(listener as (event: MessageEvent<VerifyWorkerResponse>) => void);
      }
    },
    removeEventListener(type, listener) {
      if (type === 'message') {
        messageListeners.delete(listener as (event: MessageEvent<VerifyWorkerResponse>) => void);
      }
    },
  };

  return worker;
}

describe('inspectGgufFile (browser streaming via Web Worker)', () => {
  beforeEach(() => {
    mocks.invoke.mockReset();
    mocks.isTauri.mockReset();
    mocks.isTauri.mockReturnValue(false);
  });

  it('transmite blocos sequencialmente com backpressure (<= 1 bloco em voo), emite progresso e chama free()', async () => {
    let processed = 0;
    const freeSpy = vi.fn();
    let inFlightChunks = 0;
    let maxInFlightChunks = 0;
    const requests: VerifyWorkerRequest['type'][] = [];
    const transferredCounts: number[] = [];

    const api = await createWorkerVerifyApi(() =>
      createInMemoryGgufWorker({
        inspectorFactory: () => ({
          push_chunk(chunk: Uint8Array) {
            processed += chunk.byteLength;
            inFlightChunks = Math.max(0, inFlightChunks - 1);
            return processed;
          },
          bytes_processed() {
            return processed;
          },
          finalize_json() {
            return JSON.stringify({
              bytes: processed,
              digest_hex: SHA256_VAZIO,
              header: RESPOSTA_VALIDA.header,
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
            });
          },
          free: freeSpy,
        }),
        onRequest(req, transfer) {
          requests.push(req.type);
          if (req.type === 'gguf-stream-chunk') {
            inFlightChunks += 1;
            maxInFlightChunks = Math.max(maxInFlightChunks, inFlightChunks);
            transferredCounts.push(transfer?.length ?? 0);
          }
        },
      }),
    );

    const payload = new Uint8Array(200);
    payload.fill(0x41);
    const file = new File([payload], 'demo.gguf', { type: 'application/octet-stream' });
    const progressEvents: Array<{ bytesProcessed: number; totalBytes: number }> = [];

    const result = await inspectGgufFile(file, {
      verifyApi: api,
      chunkSizeBytes: 64,
      onProgress: (p) => progressEvents.push(p),
    });

    api.dispose();

    expect(result.kind).toBe('inspected');
    if (result.kind === 'inspected') {
      expect(result.inspection.path).toBe('demo.gguf');
      expect(result.inspection.bytes).toBe(200);
      expect(result.inspection.digest_hex).toBe(SHA256_VAZIO);
      expect(result.inspection.metadata_entries).toHaveLength(1);
    }
    expect(maxInFlightChunks).toBe(1);
    expect(transferredCounts).toEqual([1, 1, 1, 1]);
    expect(progressEvents.map((p) => p.bytesProcessed)).toEqual([0, 64, 128, 192, 200]);
    expect(requests.filter((r) => r === 'gguf-stream-chunk')).toHaveLength(4);
    expect(freeSpy).toHaveBeenCalledTimes(1);
    expect(mocks.invoke).not.toHaveBeenCalled();
  });

  it('cancela a meio do streaming via AbortSignal, envia gguf-stream-cancel e chama free()', async () => {
    let processed = 0;
    const freeSpy = vi.fn();
    const requestTypes: VerifyWorkerRequest['type'][] = [];

    const api = await createWorkerVerifyApi(() =>
      createInMemoryGgufWorker({
        inspectorFactory: () => ({
          push_chunk(chunk: Uint8Array) {
            processed += chunk.byteLength;
            return processed;
          },
          bytes_processed() {
            return processed;
          },
          finalize_json() {
            return JSON.stringify({
              bytes: processed,
              digest_hex: SHA256_VAZIO,
              header: RESPOSTA_VALIDA.header,
              metadata_entries: [],
              metadata_truncated: false,
              metadata_error: null,
            });
          },
          free: freeSpy,
        }),
        onRequest(req) {
          requestTypes.push(req.type);
        },
      }),
    );

    const payload = new Uint8Array(256);
    const file = new File([payload], 'cancel.gguf');
    const controller = new AbortController();

    const result = await inspectGgufFile(file, {
      verifyApi: api,
      chunkSizeBytes: 64,
      signal: controller.signal,
      onProgress: (p) => {
        if (p.bytesProcessed >= 64) {
          controller.abort();
        }
      },
    });

    // Aguarda um microtick para o handler processar `gguf-stream-cancel`.
    await new Promise((resolve) => setTimeout(resolve, 0));
    api.dispose();

    expect(result).toEqual({ kind: 'cancelled' });
    expect(requestTypes).toContain('gguf-stream-cancel');
    expect(requestTypes).not.toContain('gguf-stream-finalize');
    expect(freeSpy).toHaveBeenCalledTimes(1);
  });
});

describe('verifyModelAttestation (browser WASM fallback)', () => {
  beforeEach(() => {
    mocks.invoke.mockReset();
    mocks.isTauri.mockReset();
    mocks.isTauri.mockReturnValue(false);
  });

  it('verifica atestação GGUF via Web Worker WASM fora do Tauri quando há contexto', async () => {
    const verifyDigestSpy = vi.fn(() =>
      JSON.stringify({
        ...RELATORIO_LIGADO_VALIDO,
        binding_mode: 'full_payload',
      }),
    );

    const api = await createWorkerVerifyApi(() =>
      createInMemoryGgufWorker({
        inspectorFactory: () => ({
          push_chunk: () => 0,
          bytes_processed: () => 0,
          finalize_json: () => '{}',
          free: () => {},
        }),
        verifyGgufAttestationDigest: verifyDigestSpy,
      }),
    );

    const resultado = await verifyModelAttestation(
      'demo.gguf',
      '{"attestation":true}',
      '{"keys":[]}',
      undefined,
      {
        header: RESPOSTA_VALIDA.header,
        digestHex: SHA256_VAZIO,
        bytes: 374,
        verifyApi: api,
      },
    );

    api.dispose();

    expect(mocks.invoke).not.toHaveBeenCalled();
    expect(verifyDigestSpy).toHaveBeenCalledWith(
      JSON.stringify(RESPOSTA_VALIDA.header),
      SHA256_VAZIO,
      374,
      '{"attestation":true}',
      '{"keys":[]}',
    );
    expect(resultado.kind).toBe('verified');
    if (resultado.kind === 'verified') {
      expect(resultado.report.ok).toBe(true);
      expect(resultado.report.binding_mode).toBe('full_payload');
    }
  });

  it('usa o fallback WASM quando handle é null mesmo com isTauri() === true', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.invoke.mockRejectedValue(
      `[${ARKHE_GGUF_PATH_NOT_APPROVED}] identificador de modelo não aprovado ou revogado nesta sessão`,
    );
    const verifyDigestSpy = vi.fn(() =>
      JSON.stringify({
        ...RELATORIO_LIGADO_VALIDO,
        binding_mode: 'full_payload',
      }),
    );

    const api = await createWorkerVerifyApi(() =>
      createInMemoryGgufWorker({
        inspectorFactory: () => ({
          push_chunk: () => 0,
          bytes_processed: () => 0,
          finalize_json: () => '{}',
          free: () => {},
        }),
        verifyGgufAttestationDigest: verifyDigestSpy,
      }),
    );

    const resultado = await verifyModelAttestation(
      null,
      '{"attestation":true}',
      '{"keys":[]}',
      undefined,
      {
        header: RESPOSTA_VALIDA.header,
        digestHex: SHA256_VAZIO,
        bytes: 374,
        verifyApi: api,
      },
    );

    api.dispose();

    expect(mocks.invoke).not.toHaveBeenCalled();
    expect(verifyDigestSpy).toHaveBeenCalledTimes(1);
    expect(resultado.kind).toBe('verified');
    if (resultado.kind === 'verified') {
      expect(resultado.report.ok).toBe(true);
    }
  });

  it('devolve `unavailable` sem chamar `invoke` quando handle é null e context é omitido mesmo com isTauri() === true', async () => {
    mocks.isTauri.mockReturnValue(true);

    await expect(
      verifyModelAttestation(null, '{"attestation":true}', '{"keys":[]}'),
    ).resolves.toEqual({
      kind: 'unavailable',
    });
    expect(mocks.invoke).not.toHaveBeenCalled();
  });
});
