/**
 * A fronteira com o **núcleo nativo** — o único módulo da app que sabe que
 * existe um processo Rust do outro lado, e o único que sabe o nome do comando.
 * O resto da app fala só com `inspectGgufModel`.
 *
 * # Porque é que isto **não** vive no `verify-adapter.ts`
 *
 * Os dois são fronteiras de verificação, e são fronteiras **diferentes** em
 * quatro eixos — juntá-las obrigaria a que uma delas mentisse sobre o contrato:
 *
 * 1. **Disponibilidade.** O `verify-adapter` funciona sempre: é WASM, corre
 *    tanto no navegador como dentro do Tauri. Este só funciona dentro do Tauri.
 *    O cabeçalho do `verify-adapter` diz que é "o único módulo da app que sabe
 *    que existe um WebAssembly"; meter-lhe dentro conhecimento de um *runtime
 *    que pode não existir* tornaria essa frase falsa.
 * 2. **A entrada é outra coisa.** Ali entram duas *strings* JSON que já estão em
 *    memória. Aqui entra um **caminho**, e quem lê o ficheiro é o processo Rust
 *    — os bytes nunca passam pelo heap do webview. É deliberado: um modelo de
 *    vários GB não deve atravessar o IPC.
 * 3. **Outro ponto de entrada do core.** Ali é `verify_attestation` (a fachada,
 *    o pipeline de quatro estágios). Aqui é `arkhe_verify::gguf::{model_digest,
 *    parse_header}` — inspecção de um modelo, que não é um veredito sobre uma
 *    atestação. Não se implicam: um modelo pode ter digest calculável e
 *    cabeçalho truncado.
 * 4. **Escada de degradação diferente.** Ali, "sem WASM" é uma falha a reportar.
 *    Aqui, "sem Tauri" é o **estado normal** quando a app corre no navegador —
 *    um `dist-app` servido estaticamente é um alvo suportado, não um erro.
 *
 * O que os dois partilham é só o idioma: resultado como união discriminada, em
 * vez de `null`s que se confundem. Ver `WasmState` em `App.tsx`.
 *
 * # O que este módulo **faz** e **não** faz
 *
 * Além de invocar `inspect_gguf_model`, expõe o selector nativo de ficheiros
 * (`pickGgufModelFile`, via `@tauri-apps/plugin-dialog` com permissão
 * `dialog:allow-open`) e a subscrição de arrasto nativo da janela
 * (`subscribeGgufFileDrop`, via `@tauri-apps/api/webview`). Em ambos os casos
 * apenas o **caminho** do ficheiro no SO passa para o frontend — os bytes do
 * modelo nunca atravessam o heap do webview nem o IPC.
 *
 * Não valida o caminho — o comando lê qualquer caminho que lhe seja dado, com
 * os privilégios do utilizador; a nota de segurança em `src-tauri/src/lib.rs`
 * explica quando é que isso deixa de ser aceitável.
 */
import { invoke, isTauri } from '@tauri-apps/api/core';
import { listen } from '@tauri-apps/api/event';

import { PT_BR } from '../i18n/pt-BR';
import type { MessageCatalog } from '../i18n/types';
import { loadVerify, type VerifyApi } from './verify-adapter';
import {
  type AttestationReport,
  type GgufAttestationReport,
  type GgufBindingMode,
  type GgufHeaderReport,
  type GgufInspectionScope,
  type GgufMetadataEntry,
  type GgufSha256Report,
  type GgufStreamProgress,
  type GgufTensorInfo,
  VerifyWorkerError,
} from './verify-protocol';

export type {
  GgufAttestationReport,
  GgufHeaderReport,
  GgufInspectionScope,
  GgufMetadataEntry,
  GgufSha256Report,
  GgufStreamProgress,
  GgufTensorInfo,
};

/** Alias de compatibilidade para `GgufSha256Report`. */
export type Sha256Report = GgufSha256Report;

/** Código estável retornado pelo backend quando o identificador do modelo não foi aprovado. */
export const ARKHE_GGUF_PATH_NOT_APPROVED = 'ARKHE_GGUF_PATH_NOT_APPROVED';

/** Evento nativo emitido pelo backend Rust durante drag-and-drop de arquivos GGUF. */
export const GGUF_DRAG_DROP_EVENT = 'arkhe://gguf-file-drop';

/** Identificador opaco emitido pelo backend Rust para um arquivo GGUF aprovado nesta sessão. */
export type ApprovedModelHandle = string;

/** Seleção aprovada pelo backend nativo: apenas identificador opaco e nome de exibição. */
export interface ModelSelection {
  handle: ApprovedModelHandle;
  display_name: string;
}

/** Os nomes dos comandos registados em `src-tauri/src/lib.rs`. */
const PICK_MODEL_COMMAND = 'pick_gguf_model';
const INSPECT_COMMAND = 'inspect_gguf_model';
const VERIFY_MODEL_COMMAND = 'verify_model_attestation';

export interface InspectGgufOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  catalog?: MessageCatalog;
}

export interface InspectGgufFileOptions {
  signal?: AbortSignal;
  onProgress?: (progress: GgufStreamProgress) => void;
  chunkSizeBytes?: number;
  displayName?: string;
  verifyApi?: VerifyApi;
}

export interface PickGgufOptions {
  catalog?: MessageCatalog;
}

export interface VerifyModelAttestationContext {
  header: GgufHeaderReport;
  digestHex: string;
  bytes: number;
  verifyApi?: VerifyApi;
  signal?: AbortSignal;
}

/** Espelho de `ModelInspection` em `src-tauri/src/lib.rs`. */
export interface ModelInspection {
  /** Identificador opaco do arquivo aprovado no backend nativo (ausente no modo navegador). */
  handle?: ApprovedModelHandle;
  /** O nome de exibição do arquivo lido (desktop) ou nome do arquivo (navegador). */
  path: string;
  bytes: number;
  /** `SHA-256(model)`, em hex minúsculo. */
  digest_hex: string;
  header: GgufHeaderReport;
  /** Pares chave-valor extraídos em streaming limitado (opcional para compatibilidade). */
  metadata_entries?: GgufMetadataEntry[];
  /** `true` se os metadados atingiram teto de entradas ou orçamento de bytes. */
  metadata_truncated?: boolean;
  /** Erro de leitura do bloco de metadados, quando houver. */
  metadata_error?: string | null;
  /** Escopo de leitura quando originado de inspeção de prefixo. */
  inspection_scope?: GgufInspectionScope;
  /** Descritores de tensores extraídos quando disponíveis. */
  tensors?: GgufTensorInfo[];
}

/**
 * O que pode acontecer ao pedir uma inspecção — quatro casos.
 */
export type InspectionResult =
  | { kind: 'inspected'; inspection: ModelInspection }
  | { kind: 'unavailable' }
  | { kind: 'cancelled' }
  | { kind: 'failed'; message: string };

/**
 * Há um runtime Tauri a atender o IPC?
 *
 * Delega no `isTauri()` do `@tauri-apps/api`, que lê `globalThis.isTauri` — a
 * flag que o Tauri v2 injecta no webview. É deliberadamente uma leitura em tempo
 * de chamada e não uma constante de módulo: um valor capturado no import seria
 * uma resposta a uma pergunta feita antes de a página estar montada.
 */
export function nativeInspectionAvailable(): boolean {
  return isTauri();
}

/** `null` para ausente, número finito para presente, e nada mais. */
function numberOrNull(value: unknown): number | null {
  return typeof value === 'number' && Number.isFinite(value) ? value : null;
}

/** `Option<String>` estrito: `null`/`undefined` são legítimos, qualquer não-string recusa. */
function parseOptionalString(value: unknown): { ok: true; value: string | null } | { ok: false } {
  if (value === null || value === undefined) return { ok: true, value: null };
  if (typeof value === 'string') return { ok: true, value };
  return { ok: false };
}

function parseMetadataEntry(value: unknown): GgufMetadataEntry | null {
  if (typeof value !== 'object' || value === null) return null;
  const raw = value as Record<string, unknown>;
  if (
    typeof raw.key !== 'string' ||
    typeof raw.value_type !== 'string' ||
    typeof raw.value !== 'string' ||
    typeof raw.truncated !== 'boolean'
  ) {
    return null;
  }
  return {
    key: raw.key,
    value_type: raw.value_type,
    value: raw.value,
    truncated: raw.truncated,
  };
}

function parseOptionalMetadataEntries(
  value: unknown,
): { ok: true; value: GgufMetadataEntry[] | undefined } | { ok: false } {
  if (value === undefined) return { ok: true, value: undefined };
  if (!Array.isArray(value)) return { ok: false };
  const entries: GgufMetadataEntry[] = [];
  for (const item of value) {
    const parsed = parseMetadataEntry(item);
    if (parsed === null) return { ok: false };
    entries.push(parsed);
  }
  return { ok: true, value: entries };
}

function parseOptionalBindingMode(
  value: unknown,
): { ok: true; value: GgufBindingMode | undefined } | { ok: false } {
  if (value === undefined) return { ok: true, value: undefined };
  if (value === 'full_payload' || value === 'streaming_digest') {
    return { ok: true, value };
  }
  return { ok: false };
}

function parseHeader(value: unknown): GgufHeaderReport | null {
  if (typeof value !== 'object' || value === null) return null;
  const rawHeader = value as Record<string, unknown>;

  const ok = typeof rawHeader.ok === 'boolean' ? rawHeader.ok : null;
  const magicOk = typeof rawHeader.magic_ok === 'boolean' ? rawHeader.magic_ok : null;
  const availableBytes = numberOrNull(rawHeader.available_bytes);
  if (ok === null || magicOk === null || availableBytes === null) return null;

  const parsedError = parseOptionalString(rawHeader.error);
  if (!parsedError.ok) return null;

  return {
    ok,
    magic_ok: magicOk,
    available_bytes: availableBytes,
    version: numberOrNull(rawHeader.version),
    tensor_count: numberOrNull(rawHeader.tensor_count),
    metadata_kv_count: numberOrNull(rawHeader.metadata_kv_count),
    error: parsedError.value,
  };
}

function parseSha256Report(value: unknown): Sha256Report | null {
  if (typeof value !== 'object' || value === null) return null;
  const raw = value as Record<string, unknown>;

  if (
    typeof raw.ok !== 'boolean' ||
    typeof raw.expected_hex !== 'string' ||
    typeof raw.computed_hex !== 'string'
  ) {
    return null;
  }

  const parsedError = parseOptionalString(raw.error);
  if (!parsedError.ok) return null;

  return {
    ok: raw.ok,
    expected_hex: raw.expected_hex,
    computed_hex: raw.computed_hex,
    error: parsedError.value,
  };
}

function parseAttestationReportStrict(value: unknown): AttestationReport | null {
  if (typeof value !== 'object' || value === null) return null;
  const raw = value as Record<string, unknown>;

  if (
    typeof raw.ok !== 'boolean' ||
    typeof raw.sha256 !== 'boolean' ||
    typeof raw.signature !== 'boolean' ||
    typeof raw.inclusion !== 'boolean' ||
    typeof raw.quorum !== 'boolean'
  ) {
    return null;
  }

  const parsedError = parseOptionalString(raw.error);
  if (!parsedError.ok) return null;

  return {
    ok: raw.ok,
    sha256: raw.sha256,
    signature: raw.signature,
    inclusion: raw.inclusion,
    quorum: raw.quorum,
    error: parsedError.value,
  };
}

/**
 * Estreita a resposta do IPC para a forma declarada — ou recusa-a.
 *
 * Aqui divergimos do [`parseReport`](./verify-adapter.ts) de propósito, e a
 * razão é o que está em jogo. Um relatório de atestação tem um valor
 * **conservador** para onde cair: um campo que não se interpreta vira `false`,
 * que significa "não verificado" — o lado seguro.
 *
 * Uma inspecção de modelo não tem lado seguro. Não há um valor para `bytes` ou
 * para `digest_hex` que signifique "não sei": inventar `0` ou uma string vazia
 * seria apresentar um facto falso como se fosse medido. Por isso esta função
 * devolve `null` em vez de inventar — e quem chama reporta "forma inesperada".
 */
export function parseInspection(value: unknown): ModelInspection | null {
  if (typeof value !== 'object' || value === null) return null;

  const raw = value as Record<string, unknown>;
  if (raw.handle !== undefined && typeof raw.handle !== 'string') {
    return null;
  }
  const handle = typeof raw.handle === 'string' ? raw.handle : undefined;
  const path = typeof raw.path === 'string' ? raw.path : null;
  const bytes = numberOrNull(raw.bytes);
  const digestHex = typeof raw.digest_hex === 'string' ? raw.digest_hex : null;
  const header = parseHeader(raw.header);

  if (path === null || bytes === null || digestHex === null || header === null) {
    return null;
  }

  const parsedEntries = parseOptionalMetadataEntries(raw.metadata_entries);
  if (!parsedEntries.ok) return null;

  if (raw.metadata_truncated !== undefined && typeof raw.metadata_truncated !== 'boolean') {
    return null;
  }

  const parsedMetadataError = parseOptionalString(raw.metadata_error);
  if (!parsedMetadataError.ok) return null;

  const result: ModelInspection = {
    path,
    bytes,
    digest_hex: digestHex,
    header,
  };
  if (handle !== undefined) {
    result.handle = handle;
  }
  if (parsedEntries.value !== undefined) {
    result.metadata_entries = parsedEntries.value;
  }
  if (raw.metadata_truncated !== undefined) {
    result.metadata_truncated = raw.metadata_truncated;
  }
  if (raw.metadata_error !== undefined) {
    result.metadata_error = parsedMetadataError.value;
  }

  return result;
}

function formatTimeoutDuration(timeoutMs: number): string {
  if (timeoutMs >= 1000 && timeoutMs % 1000 === 0) {
    return `${timeoutMs / 1000}s`;
  }
  return `${timeoutMs}ms`;
}

export function parseModelSelection(value: unknown): ModelSelection | null {
  if (typeof value !== 'object' || value === null) return null;
  const raw = value as Record<string, unknown>;
  if (
    typeof raw.handle !== 'string' ||
    raw.handle.trim().length === 0 ||
    typeof raw.display_name !== 'string' ||
    raw.display_name.trim().length === 0
  ) {
    return null;
  }
  return {
    handle: raw.handle,
    display_name: raw.display_name,
  };
}

/**
 * Pede ao processo Rust que leia um modelo previamente aprovado do disco e o inspecione.
 *
 * **Nunca lança.** As saídas estão em [`InspectionResult`], para que o
 * chamador tenha de olhar para todas em vez de apanhar uma exceção genérica.
 *
 * Fora do Tauri devolve `unavailable` **sem chamar o `invoke`** — o `invoke`
 * desreferencia `window.__TAURI_INTERNALS__` e lançaria. A guarda não é
 * defensiva a mais: é o caso normal de um `dist-app` servido no navegador.
 *
 * Suporta `signal` e `timeoutMs` opcionais: o IPC do Tauri não cancela a thread
 * Rust em curso, mas resoluções ou rejeições tardias são ignoradas com segurança.
 */
export async function inspectGgufModel(
  handle: ApprovedModelHandle,
  options?: InspectGgufOptions,
): Promise<InspectionResult> {
  if (!isTauri()) return { kind: 'unavailable' };

  const signal = options?.signal;
  if (signal?.aborted) return { kind: 'cancelled' };

  const timeoutMs = options?.timeoutMs;
  const effectiveTimeoutMs =
    typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
      ? timeoutMs
      : undefined;

  type RaceOutcome =
    | { status: 'resolved'; raw: unknown }
    | { status: 'rejected'; error: unknown }
    | { status: 'aborted' }
    | { status: 'timed-out'; timeoutMs: number };

  const invokePromise = invoke<unknown>(INSPECT_COMMAND, { handle });

  const outcome = await new Promise<RaceOutcome>((resolve) => {
    let settled = false;
    let timerId: ReturnType<typeof setTimeout> | null = null;

    const cleanup = () => {
      if (timerId !== null) {
        clearTimeout(timerId);
        timerId = null;
      }
      if (signal) {
        signal.removeEventListener('abort', onAbort);
      }
    };

    const finish = (result: RaceOutcome) => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(result);
    };

    const onAbort = () => {
      finish({ status: 'aborted' });
    };

    if (signal) {
      signal.addEventListener('abort', onAbort, { once: true });
    }

    if (effectiveTimeoutMs !== undefined) {
      timerId = setTimeout(() => {
        finish({ status: 'timed-out', timeoutMs: effectiveTimeoutMs });
      }, effectiveTimeoutMs);
    }

    invokePromise.then(
      (raw) => finish({ status: 'resolved', raw }),
      (error: unknown) => finish({ status: 'rejected', error }),
    );
  });

  if (outcome.status === 'aborted') {
    return { kind: 'cancelled' };
  }

  if (outcome.status === 'timed-out') {
    const catalog = options?.catalog ?? PT_BR;
    return {
      kind: 'failed',
      message: catalog.errors.adapter.ggufTimeout(formatTimeoutDuration(outcome.timeoutMs)),
    };
  }

  if (outcome.status === 'rejected') {
    // O `Err(String)` do Rust chega aqui como rejeição com a string dentro.
    return {
      kind: 'failed',
      message: outcome.error instanceof Error ? outcome.error.message : String(outcome.error),
    };
  }

  const inspection = parseInspection(outcome.raw);
  if (inspection === null) {
    const catalog = options?.catalog ?? PT_BR;
    return {
      kind: 'failed',
      message: catalog.errors.adapter.ggufUnexpectedShape,
    };
  }

  return { kind: 'inspected', inspection };
}

/**
 * Inspeciona um arquivo `.gguf` no navegador em streaming (blocos de 4 MiB
 * transferíveis no Web Worker dedicado via `GgufStreamInspector` WASM).
 *
 * Nunca lança: devolve `inspected`, `cancelled` ou `failed`.
 */
export async function inspectGgufFile(
  file: File | Blob,
  options?: InspectGgufFileOptions,
): Promise<InspectionResult> {
  if (options?.signal?.aborted) {
    return { kind: 'cancelled' };
  }

  const displayName =
    options?.displayName ??
    (typeof File !== 'undefined' && file instanceof File && file.name.trim().length > 0
      ? file.name
      : 'model.gguf');

  try {
    const verifyApi = options?.verifyApi ?? (await loadVerify());
    if (options?.signal?.aborted) {
      return { kind: 'cancelled' };
    }
    if (typeof verifyApi.inspectGgufStream !== 'function') {
      return {
        kind: 'failed',
        message: 'O verificador WASM ativo não oferece suporte a streaming GGUF.',
      };
    }
    const streamResult = await verifyApi.inspectGgufStream(file, {
      signal: options?.signal,
      onProgress: options?.onProgress,
      chunkSizeBytes: options?.chunkSizeBytes,
    });
    const inspection: ModelInspection = {
      path: displayName,
      bytes: streamResult.bytes,
      digest_hex: streamResult.digest_hex,
      header: streamResult.header,
      metadata_entries: streamResult.metadata_entries,
      metadata_truncated: streamResult.metadata_truncated,
      metadata_error: streamResult.metadata_error,
    };
    return { kind: 'inspected', inspection };
  } catch (error: unknown) {
    if (
      options?.signal?.aborted ||
      (error instanceof VerifyWorkerError && error.code === 'worker-aborted') ||
      (error instanceof Error && error.name === 'AbortError')
    ) {
      return { kind: 'cancelled' };
    }
    return {
      kind: 'failed',
      message: error instanceof Error ? error.message : String(error),
    };
  }
}

/** As três saídas de [`verifyModelAttestation`]. */
export type ModelAttestationResult =
  | { kind: 'verified'; report: GgufAttestationReport }
  | { kind: 'unavailable' }
  | { kind: 'failed'; message: string };

/** As quatro saídas de [`pickGgufModelFile`]. */
export type FilePickResult =
  | { kind: 'selected'; selection: ModelSelection }
  | { kind: 'cancelled' }
  | { kind: 'unavailable' }
  | { kind: 'failed'; message: string };

/** Alias mantido para compatibilidade com consumidores do diálogo nativo. */
export type PickModelResult = FilePickResult;

/**
 * Estreita a resposta de `verify_model_attestation` para [`GgufAttestationReport`]
 * ou devolve `null` se a forma divergir.
 */
export function parseModelAttestationReport(value: unknown): GgufAttestationReport | null {
  if (typeof value !== 'object' || value === null) return null;
  const raw = value as Record<string, unknown>;

  const header = parseHeader(raw.header);
  const attestation = parseAttestationReportStrict(raw.attestation);
  if (
    typeof raw.ok !== 'boolean' ||
    header === null ||
    typeof raw.model_digest_hex !== 'string' ||
    typeof raw.payload_is_model !== 'boolean' ||
    attestation === null
  ) {
    return null;
  }

  const rawDeclared = raw.declared_payload_digest_hex;
  if (rawDeclared !== null && rawDeclared !== undefined && typeof rawDeclared !== 'string') {
    return null;
  }

  let link: Sha256Report | null = null;
  if (raw.link !== null && raw.link !== undefined) {
    link = parseSha256Report(raw.link);
    if (link === null) return null;
  }

  const rawError = raw.error;
  if (rawError !== null && rawError !== undefined && typeof rawError !== 'string') {
    return null;
  }

  const parsedBindingMode = parseOptionalBindingMode(raw.binding_mode);
  if (!parsedBindingMode.ok) return null;

  const result: GgufAttestationReport = {
    ok: raw.ok,
    header,
    model_digest_hex: raw.model_digest_hex,
    declared_payload_digest_hex: typeof rawDeclared === 'string' ? rawDeclared : null,
    link,
    payload_is_model: raw.payload_is_model,
    attestation,
    error: typeof rawError === 'string' ? rawError : null,
  };
  if (parsedBindingMode.value !== undefined) {
    result.binding_mode = parsedBindingMode.value;
  }
  return result;
}

/**
 * Abre o diálogo nativo do sistema operacional no processo Rust para escolher
 * um arquivo `.gguf`, registrando o caminho canônico no backend e devolvendo
 * apenas o identificador opaco e o nome de exibição.
 *
 * Guardado atrás de `isTauri()`: fora do Tauri devolve `unavailable` sem tocar
 * no IPC nativo.
 */
export async function pickGgufModelFile(options?: PickGgufOptions): Promise<FilePickResult> {
  if (!isTauri()) return { kind: 'unavailable' };

  const catalog = options?.catalog ?? PT_BR;

  try {
    const raw = await invoke<unknown>(PICK_MODEL_COMMAND, {
      filterName: catalog.app.ggufWorkbench.dialogFilterName,
    });
    if (raw === null || raw === undefined) {
      return { kind: 'cancelled' };
    }
    const selection = parseModelSelection(raw);
    if (selection === null) {
      return {
        kind: 'failed',
        message: catalog.errors.adapter.ggufUnexpectedShape,
      };
    }
    return { kind: 'selected', selection };
  } catch (error: unknown) {
    return { kind: 'failed', message: error instanceof Error ? error.message : String(error) };
  }
}

/**
 * Callbacks para o ciclo de vida de arrasto nativo de arquivos sobre a janela
 * Tauri. Recebe apenas a seleção aprovada pelo backend (handle opaco + nome de
 * exibição) — nunca caminhos brutos do sistema de arquivos nem os bytes.
 */
export interface GgufFileDropHandlers {
  onEnter?: () => void;
  onLeave?: () => void;
  onDrop: (selection: ModelSelection) => void;
  onError?: (message: string) => void;
}

/**
 * Subscreve os eventos nativos de drag-and-drop emitidos pelo backend Rust
 * (`arkhe://gguf-file-drop`) e devolve uma função síncrona de limpeza (`unlisten`).
 *
 * Fora do Tauri devolve um no-op imediato sem tocar em `@tauri-apps/api/event`.
 */
export function subscribeGgufFileDrop(handlers: GgufFileDropHandlers): () => void {
  if (!isTauri()) return () => {};

  let active = true;
  let unlisten: (() => void) | null = null;

  try {
    void listen<unknown>(GGUF_DRAG_DROP_EVENT, (event) => {
      if (!active) return;

      const payload = event.payload;
      if (typeof payload !== 'object' || payload === null) return;
      const raw = payload as Record<string, unknown>;
      if (raw.type === 'enter' || raw.type === 'over') {
        handlers.onEnter?.();
        return;
      }
      if (raw.type === 'leave') {
        handlers.onLeave?.();
        return;
      }
      if (raw.type === 'error') {
        handlers.onLeave?.();
        if (typeof raw.message === 'string' && raw.message.trim() !== '') {
          handlers.onError?.(raw.message);
        }
        return;
      }
      if (raw.type === 'drop') {
        handlers.onLeave?.();
        const selection = parseModelSelection(raw.selection);
        if (selection !== null) {
          handlers.onDrop(selection);
        }
      }
    }).then(
      (fn) => {
        if (!active) {
          fn();
          return;
        }
        unlisten = fn;
      },
      (error: unknown) => {
        if (!active) return;
        handlers.onError?.(error instanceof Error ? error.message : String(error));
      },
    );
  } catch (error: unknown) {
    handlers.onError?.(error instanceof Error ? error.message : String(error));
  }

  return () => {
    active = false;
    if (unlisten !== null) {
      const fn = unlisten;
      unlisten = null;
      fn();
    }
  };
}

/**
 * Verifica a ligação entre o modelo GGUF e a atestação/trust root fornecidos.
 *
 * Invariante de roteamento:
 * - Quando `isTauri() && Boolean(handle)` (handle opaco aprovado presente em
 *   runtime Tauri desktop), pede ao processo Rust que verifique a ligação entre
 *   o modelo aprovado por `handle` e a atestação/trust root fornecidos,
 *   delegando em `arkhe_verify::gguf::verify_model_attestation`.
 * - Caso contrário (`!isTauri()` ou `handle` ausente/nulo, como modelos em
 *   memória e o modelo demo mesmo no desktop Tauri), quando `context`
 *   (cabeçalho, digest e tamanho calculados pelo streaming WASM) é fornecido,
 *   verifica offline via `verifyGgufAttestationDigest` no Web Worker WASM. Sem
 *   `context`, devolve `unavailable` para manter compatibilidade com chamadores
 *   somente-Tauri.
 *
 * Nunca lança: devolve `verified`, `unavailable` ou `failed`.
 */
export async function verifyModelAttestation(
  handle: ApprovedModelHandle | null,
  attestationJson: string,
  trustRootJson: string,
  catalog: MessageCatalog = PT_BR,
  context?: VerifyModelAttestationContext,
): Promise<ModelAttestationResult> {
  const hasApprovedHandle = typeof handle === 'string' && handle.trim() !== '';
  if (!isTauri() || !hasApprovedHandle) {
    if (!context) {
      return { kind: 'unavailable' };
    }
    try {
      const verifyApi = context.verifyApi ?? (await loadVerify());
      if (typeof verifyApi.verifyGgufAttestationDigest !== 'function') {
        return {
          kind: 'failed',
          message: 'O verificador WASM ativo não oferece suporte à verificação de atestação GGUF.',
        };
      }
      const report = await verifyApi.verifyGgufAttestationDigest(
        context.header,
        context.digestHex,
        context.bytes,
        attestationJson,
        trustRootJson,
        context.signal ? { signal: context.signal } : undefined,
      );
      return { kind: 'verified', report };
    } catch (error: unknown) {
      return {
        kind: 'failed',
        message: error instanceof Error ? error.message : String(error),
      };
    }
  }

  let raw: unknown;
  try {
    raw = await invoke<unknown>(VERIFY_MODEL_COMMAND, {
      handle,
      attestationJson,
      trustRootJson,
    });
  } catch (error: unknown) {
    return { kind: 'failed', message: error instanceof Error ? error.message : String(error) };
  }

  const report = parseModelAttestationReport(raw);
  if (report === null) {
    return {
      kind: 'failed',
      message: catalog.errors.adapter.modelAttestationUnexpectedShape,
    };
  }

  return { kind: 'verified', report };
}
