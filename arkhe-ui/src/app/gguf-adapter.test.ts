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
  open: vi.fn(),
}));

vi.mock('@tauri-apps/api/core', () => ({
  invoke: mocks.invoke,
  isTauri: mocks.isTauri,
}));

vi.mock('@tauri-apps/plugin-dialog', () => ({
  open: mocks.open,
}));

import { EN } from '../i18n/en';
import { PT_PT } from '../i18n/pt-PT';
import {
  inspectGgufFile,
  inspectGgufModel,
  nativeInspectionAvailable,
  parseInspection,
  parseModelAttestationReport,
  pickGgufModelFile,
  verifyModelAttestation,
} from './gguf-adapter';
import type { VerifyWorkerRequest, VerifyWorkerResponse } from './verify-protocol';
import { createVerifyWorkerHandler, type GgufStreamInspectorLike } from './verify-worker';
import { createWorkerVerifyApi, type WorkerLike } from './verify-worker-supervisor';

const CAMINHO = 'C:/modelos/arkhe.gguf';

/** `SHA-256("")`, do NIST — a mesma constante que o teste de `src-tauri`. */
const SHA256_VAZIO = 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855';

/** Uma resposta com a forma que `ModelInspection` (Rust) serializa. */
const RESPOSTA_VALIDA = {
  path: CAMINHO,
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
  mocks.open.mockReset();
});

describe('inspectGgufModel — dentro do Tauri', () => {
  beforeEach(() => {
    mocks.isTauri.mockReturnValue(true);
  });

  it('chama `inspect_gguf_model` com o caminho e devolve a inspecção', async () => {
    mocks.invoke.mockResolvedValue(RESPOSTA_VALIDA);

    const resultado = await inspectGgufModel(CAMINHO);

    // O nome do comando e a chave do argumento têm de ser exactamente os que o
    // `#[tauri::command] fn inspect_gguf_model(path: String)` espera: um `path`
    // mal escrito não é um erro de tipo, é uma rejeição em tempo de execução.
    expect(mocks.invoke).toHaveBeenCalledTimes(1);
    expect(mocks.invoke).toHaveBeenCalledWith('inspect_gguf_model', { path: CAMINHO });

    expect(resultado).toEqual({
      kind: 'inspected',
      inspection: {
        path: CAMINHO,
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

  it('o eco do `path` é o que foi pedido — a correlação de respostas é possível', async () => {
    mocks.invoke.mockResolvedValue({ ...RESPOSTA_VALIDA, path: CAMINHO });

    const resultado = await inspectGgufModel(CAMINHO);
    expect(resultado.kind === 'inspected' && resultado.inspection.path).toBe(CAMINHO);
  });

  it('conteúdo inválido é um RESULTADO, não uma falha — digest e cabeçalho separados', async () => {
    // O caso do ficheiro truncado: digest calculável, cabeçalho recusado. O
    // comando só devolve `Err` quando a leitura falha; isso tem de sobreviver à
    // fronteira do IPC em vez de colapsar num erro genérico.
    mocks.invoke.mockResolvedValue({
      path: CAMINHO,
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

    const resultado = await inspectGgufModel(CAMINHO);

    expect(resultado.kind).toBe('inspected');
    if (resultado.kind !== 'inspected') throw new Error('esperava `inspected`');

    expect(resultado.inspection.header.ok).toBe(false);
    // O digest existe e é mostrado apesar de o cabeçalho ter falhado.
    expect(resultado.inspection.digest_hex).toBe(SHA256_VAZIO);
    expect(resultado.inspection.header.error).toContain('magic');
    // `null` é "ausente", não zero.
    expect(resultado.inspection.header.version).toBeNull();
    expect(resultado.inspection.header.tensor_count).toBeNull();
  });

  it('o `Err` do comando chega como STRING e vira `failed`, não uma excepção', async () => {
    // É o que o Rust produz numa falha de leitura:
    // `Err(format!("não foi possível ler {path}: {err}"))`.
    mocks.invoke.mockRejectedValue(
      `não foi possível ler ${CAMINHO}: o sistema não consegue encontrar o ficheiro`,
    );

    const resultado = await inspectGgufModel(CAMINHO);

    expect(resultado.kind).toBe('failed');
    if (resultado.kind !== 'failed') throw new Error('esperava `failed`');
    expect(resultado.message).toContain('não foi possível ler');
  });

  it('uma resposta com forma inesperada é `failed` — nada é adivinhado', async () => {
    mocks.invoke.mockResolvedValue({ path: CAMINHO, header: {} });

    const resultado = await inspectGgufModel(CAMINHO);

    expect(resultado.kind).toBe('failed');
    // O ponto: não devolve `bytes: 0` nem um digest vazio como se fossem medidos.
    if (resultado.kind !== 'failed') throw new Error('esperava `failed`');
    expect(resultado.message).toContain('forma declarada');
    expect(resultado.message).not.toContain('`');
    expect(resultado.message).not.toContain('inspect_gguf_model');
  });

  it('devolve `cancelled` imediatamente se o AbortSignal já estiver abortado sem chamar `invoke`', async () => {
    const controller = new AbortController();
    controller.abort();

    const resultado = await inspectGgufModel(CAMINHO, { signal: controller.signal });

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
    const pending = inspectGgufModel(CAMINHO, { signal: controller.signal, timeoutMs: 30_000 });
    controller.abort();

    const resultado = await pending;
    expect(resultado).toEqual({ kind: 'cancelled' });

    // Resolver tarde não altera o resultado nem lança erro.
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

      const pending = inspectGgufModel(CAMINHO, { timeoutMs: 5000 });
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
    const resultado = await inspectGgufModel(CAMINHO);

    expect(resultado).toEqual({ kind: 'unavailable' });
    // A asserção que importa: o `invoke` desreferencia
    // `window.__TAURI_INTERNALS__` e lançaria no navegador. A guarda é o que
    // impede que a app quebre fora do Tauri — e é isso que aqui se mede.
    expect(mocks.invoke).not.toHaveBeenCalled();
  });

  it('não lança: o caminho de degradação é um valor, não uma excepção', async () => {
    await expect(inspectGgufModel(CAMINHO)).resolves.toEqual({ kind: 'unavailable' });
  });

  it('`unavailable` não é `failed` — não há erro nenhum a reportar', async () => {
    const resultado = await inspectGgufModel(CAMINHO);
    expect(resultado.kind).not.toBe('failed');
  });

  it('`nativeInspectionAvailable()` reflecte o runtime, sem cache', () => {
    expect(nativeInspectionAvailable()).toBe(false);

    mocks.isTauri.mockReturnValue(true);
    // Lido em tempo de chamada: se fosse capturado numa constante de módulo,
    // isto continuaria `false`.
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
  it('devolve `unavailable` fora do Tauri sem chamar o plugin de diálogo', async () => {
    mocks.isTauri.mockReturnValue(false);
    await expect(pickGgufModelFile()).resolves.toEqual({ kind: 'unavailable' });
    expect(mocks.open).not.toHaveBeenCalled();
  });

  it('abre diálogo filtrado para .gguf e devolve o caminho seleccionado', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.open.mockResolvedValue('/modelos/arkhe.gguf');

    const resultado = await pickGgufModelFile();
    expect(mocks.open).toHaveBeenCalledWith({
      multiple: false,
      directory: false,
      filters: [{ name: 'Modelo GGUF', extensions: ['gguf'] }],
    });
    expect(resultado).toEqual({ kind: 'selected', path: '/modelos/arkhe.gguf' });
  });

  it('usa o rótulo de filtro localizado do catálogo activo (EN e pt-PT)', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.open.mockResolvedValue('/models/arkhe.gguf');

    const resultado = await pickGgufModelFile({ catalog: EN });
    expect(mocks.open).toHaveBeenLastCalledWith({
      multiple: false,
      directory: false,
      filters: [{ name: 'GGUF model', extensions: ['gguf'] }],
    });
    expect(resultado).toEqual({ kind: 'selected', path: '/models/arkhe.gguf' });

    await pickGgufModelFile({ catalog: PT_PT });
    expect(mocks.open).toHaveBeenLastCalledWith({
      multiple: false,
      directory: false,
      filters: [{ name: 'Modelo GGUF', extensions: ['gguf'] }],
    });
  });

  it('devolve `cancelled` quando o diálogo é cancelado', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.open.mockResolvedValue(null);
    await expect(pickGgufModelFile()).resolves.toEqual({ kind: 'cancelled' });
  });

  it('devolve `failed` quando o plugin rejeita', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.open.mockRejectedValue(new Error('dialog blocked'));
    await expect(pickGgufModelFile()).resolves.toEqual({
      kind: 'failed',
      message: 'dialog blocked',
    });
  });
});

describe('verifyModelAttestation', () => {
  it('devolve `unavailable` fora do Tauri sem chamar `invoke`', async () => {
    mocks.isTauri.mockReturnValue(false);
    await expect(verifyModelAttestation(CAMINHO, '{}', '[]')).resolves.toEqual({
      kind: 'unavailable',
    });
    expect(mocks.invoke).not.toHaveBeenCalled();
  });

  it('invoca `verify_model_attestation` com argumentos camelCase e devolve `verified`', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.invoke.mockResolvedValue(RELATORIO_LIGADO_VALIDO);

    const resultado = await verifyModelAttestation(CAMINHO, '{"a":1}', '["ff"]');
    expect(mocks.invoke).toHaveBeenCalledWith('verify_model_attestation', {
      path: CAMINHO,
      attestationJson: '{"a":1}',
      trustRootJson: '["ff"]',
    });
    expect(resultado).toEqual({ kind: 'verified', report: RELATORIO_LIGADO_VALIDO });
  });

  it('devolve `failed` quando o comando rejeita ou a forma diverge', async () => {
    mocks.isTauri.mockReturnValue(true);
    mocks.invoke.mockRejectedValueOnce('ficheiro excede o limite');
    await expect(verifyModelAttestation(CAMINHO, '{}', '[]')).resolves.toEqual({
      kind: 'failed',
      message: 'ficheiro excede o limite',
    });

    mocks.invoke.mockResolvedValueOnce({ ok: true });
    const malformado = await verifyModelAttestation(CAMINHO, '{}', '[]');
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
      path: CAMINHO,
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
      path: CAMINHO,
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
});
