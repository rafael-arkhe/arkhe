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
import { getCurrentWebview } from '@tauri-apps/api/webview';
import { open } from '@tauri-apps/plugin-dialog';

import { PT_PT } from '../i18n/pt-PT';
import type { AttestationReport } from './verify-adapter';

/** O nome do comando, registado em `src-tauri/src/lib.rs`. */
const INSPECT_COMMAND = 'inspect_gguf_model';
const VERIFY_MODEL_COMMAND = 'verify_model_attestation';

/** Filtro de extensões usado pelo selector nativo de modelos GGUF. */
const GGUF_DIALOG_FILTERS = [{ name: 'Modelos GGUF', extensions: ['gguf'] }];

/**
 * O cabeçalho lido dos bytes do modelo — espelho de
 * `arkhe_verify::gguf::GgufHeaderReport`.
 *
 * Os três campos anuláveis são `Option<T>` do lado do Rust: `null` **não** é
 * "zero", é "estes bytes não estavam presentes no ficheiro". Uma versão 0 e uma
 * versão ausente são factos diferentes, e é essa a distinção que a inspecção
 * existe para mostrar.
 */
export interface GgufHeaderReport {
  /** Só é `true` se o cabeçalho inteiro é válido. */
  ok: boolean;
  /** `true` se os quatro primeiros bytes são `GGUF`. */
  magic_ok: boolean;
  /** Quantos bytes foram entregues ao parser — a aritmética do truncamento. */
  available_bytes: number;
  version: number | null;
  tensor_count: number | null;
  metadata_kv_count: number | null;
  /** A causa da recusa, ou `null` se passou. */
  error: string | null;
}

/** Espelho de `ModelInspection` em `src-tauri/src/lib.rs`. */
export interface ModelInspection {
  /** O caminho lido, ecoado de volta pelo comando. */
  path: string;
  bytes: number;
  /** `SHA-256(model)`, em hex minúsculo. */
  digest_hex: string;
  header: GgufHeaderReport;
}

/**
 * O que pode acontecer ao pedir uma inspecção — três casos, não dois.
 *
 * `unavailable` existe separado de `failed` de propósito. "Não há processo
 * nativo" não é "o nativo falhou": o primeiro é o comportamento correcto de um
 * `dist-app` servido no navegador, o segundo é um problema. Colapsá-los num
 * `failed` faria a app reportar um erro onde não há erro nenhum.
 */
export type InspectionResult =
  | { kind: 'inspected'; inspection: ModelInspection }
  | { kind: 'unavailable' }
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
  const header = raw.header;
  if (typeof header !== 'object' || header === null) return null;
  const rawHeader = header as Record<string, unknown>;

  const path = typeof raw.path === 'string' ? raw.path : null;
  const bytes = numberOrNull(raw.bytes);
  const digestHex = typeof raw.digest_hex === 'string' ? raw.digest_hex : null;

  const ok = typeof rawHeader.ok === 'boolean' ? rawHeader.ok : null;
  const magicOk = typeof rawHeader.magic_ok === 'boolean' ? rawHeader.magic_ok : null;
  const availableBytes = numberOrNull(rawHeader.available_bytes);

  if (
    path === null ||
    bytes === null ||
    digestHex === null ||
    ok === null ||
    magicOk === null ||
    availableBytes === null
  ) {
    return null;
  }

  // `error` é `Option<String>`: ausente é `null` legítimo, mas um `error` que
  // esteja presente e não seja string é uma forma que não se interpreta — e
  // engolir a causa de uma recusa seria pior do que admitir que não se sabe ler.
  const rawError = rawHeader.error;
  if (rawError !== null && rawError !== undefined && typeof rawError !== 'string') {
    return null;
  }

  return {
    path,
    bytes,
    digest_hex: digestHex,
    header: {
      ok,
      magic_ok: magicOk,
      available_bytes: availableBytes,
      version: numberOrNull(rawHeader.version),
      tensor_count: numberOrNull(rawHeader.tensor_count),
      metadata_kv_count: numberOrNull(rawHeader.metadata_kv_count),
      error: typeof rawError === 'string' ? rawError : null,
    },
  };
}

/**
 * Pede ao processo Rust que leia um modelo do disco e o inspeccione.
 *
 * **Nunca lança.** As três saídas estão em [`InspectionResult`], para que o
 * chamador tenha de olhar para as três em vez de apanhar uma excepção genérica.
 *
 * Fora do Tauri devolve `unavailable` **sem chamar o `invoke`** — o `invoke`
 * desreferencia `window.__TAURI_INTERNALS__` e lançaria. A guarda não é
 * defensiva a mais: é o caso normal de um `dist-app` servido no navegador.
 */
export async function inspectGgufModel(path: string): Promise<InspectionResult> {
  if (!isTauri()) return { kind: 'unavailable' };

  let raw: unknown;
  try {
    raw = await invoke<unknown>(INSPECT_COMMAND, { path });
  } catch (error: unknown) {
    // O `Err(String)` do Rust chega aqui como rejeição com a string dentro.
    return { kind: 'failed', message: error instanceof Error ? error.message : String(error) };
  }

  const inspection = parseInspection(raw);
  if (inspection === null) {
    return {
      kind: 'failed',
      message: PT_PT.errors.adapter.ggufUnexpectedShape,
    };
  }

  return { kind: 'inspected', inspection };
}

/** Espelho de `arkhe_verify::report::Sha256Report`. */
export interface Sha256Report {
  ok: boolean;
  expected_hex: string;
  computed_hex: string;
  error: string | null;
}

/** Espelho de `arkhe_verify::gguf::GgufAttestationReport`. */
export interface GgufAttestationReport {
  ok: boolean;
  header: GgufHeaderReport;
  model_digest_hex: string;
  declared_payload_digest_hex: string | null;
  link: Sha256Report | null;
  payload_is_model: boolean;
  attestation: AttestationReport;
  error: string | null;
}

/** As três saídas de [`verifyModelAttestation`]. */
export type ModelAttestationResult =
  | { kind: 'verified'; report: GgufAttestationReport }
  | { kind: 'unavailable' }
  | { kind: 'failed'; message: string };

/**
 * O que pode acontecer ao abrir o diálogo nativo de selecção de modelo.
 *
 * Quatro saídas explícitas para que cancelar (`cancelled`) e correr no
 * navegador (`unavailable`) nunca sejam confundidos com uma falha (`failed`).
 */
export type FilePickResult =
  | { kind: 'selected'; path: string }
  | { kind: 'cancelled' }
  | { kind: 'unavailable' }
  | { kind: 'failed'; message: string };

/** Alias semântico de [`FilePickResult`]. */
export type PickModelResult = FilePickResult;

function parseHeaderReport(value: unknown): GgufHeaderReport | null {
  if (typeof value !== 'object' || value === null) return null;
  const raw = value as Record<string, unknown>;
  const ok = typeof raw.ok === 'boolean' ? raw.ok : null;
  const magicOk = typeof raw.magic_ok === 'boolean' ? raw.magic_ok : null;
  const availableBytes = numberOrNull(raw.available_bytes);
  if (ok === null || magicOk === null || availableBytes === null) return null;

  const rawError = raw.error;
  if (rawError !== null && rawError !== undefined && typeof rawError !== 'string') {
    return null;
  }

  return {
    ok,
    magic_ok: magicOk,
    available_bytes: availableBytes,
    version: numberOrNull(raw.version),
    tensor_count: numberOrNull(raw.tensor_count),
    metadata_kv_count: numberOrNull(raw.metadata_kv_count),
    error: typeof rawError === 'string' ? rawError : null,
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
  const rawError = raw.error;
  if (rawError !== null && rawError !== undefined && typeof rawError !== 'string') {
    return null;
  }
  return {
    ok: raw.ok,
    expected_hex: raw.expected_hex,
    computed_hex: raw.computed_hex,
    error: typeof rawError === 'string' ? rawError : null,
  };
}

function parseAttestationReportObject(value: unknown): AttestationReport | null {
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
  const rawError = raw.error;
  if (rawError !== null && rawError !== undefined && typeof rawError !== 'string') {
    return null;
  }
  return {
    ok: raw.ok,
    sha256: raw.sha256,
    signature: raw.signature,
    inclusion: raw.inclusion,
    quorum: raw.quorum,
    error: typeof rawError === 'string' ? rawError : null,
  };
}

/**
 * Estreita a resposta de `verify_model_attestation` para [`GgufAttestationReport`]
 * ou devolve `null` se a forma divergir.
 */
export function parseModelAttestationReport(value: unknown): GgufAttestationReport | null {
  if (typeof value !== 'object' || value === null) return null;
  const raw = value as Record<string, unknown>;

  const header = parseHeaderReport(raw.header);
  const attestation = parseAttestationReportObject(raw.attestation);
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

  return {
    ok: raw.ok,
    header,
    model_digest_hex: raw.model_digest_hex,
    declared_payload_digest_hex: typeof rawDeclared === 'string' ? rawDeclared : null,
    link,
    payload_is_model: raw.payload_is_model,
    attestation,
    error: typeof rawError === 'string' ? rawError : null,
  };
}

/**
 * Abre o diálogo nativo do sistema filtrado para ficheiros `.gguf` (selecção
 * única, sem directorias) e devolve o caminho escolhido.
 *
 * **Nunca lança.** Fora do Tauri devolve `unavailable` sem invocar o plugin.
 */
export async function pickGgufModelFile(): Promise<PickModelResult> {
  if (!isTauri()) return { kind: 'unavailable' };

  let selection: string | string[] | null;
  try {
    selection = await open({
      multiple: false,
      directory: false,
      filters: GGUF_DIALOG_FILTERS,
    });
  } catch (error: unknown) {
    return { kind: 'failed', message: error instanceof Error ? error.message : String(error) };
  }

  if (selection === null || selection === undefined) {
    return { kind: 'cancelled' };
  }

  const chosen = Array.isArray(selection) ? selection[0] : selection;
  if (typeof chosen !== 'string' || chosen.trim() === '') {
    return { kind: 'cancelled' };
  }

  return { kind: 'selected', path: chosen };
}

/**
 * Callbacks para o ciclo de vida de arrasto nativo de ficheiros sobre a janela
 * Tauri. Recebe apenas o caminho do primeiro ficheiro largado — nunca os bytes.
 */
export interface GgufFileDropHandlers {
  onEnter?: () => void;
  onLeave?: () => void;
  onDrop: (path: string) => void;
  onError?: (message: string) => void;
}

/**
 * Subscreve os eventos nativos de drag-and-drop da webview Tauri e devolve uma
 * função síncrona de limpeza (`unlisten`).
 *
 * Fora do Tauri devolve um no-op imediato sem tocar em `getCurrentWebview()`.
 * Quando vários ficheiros são largados ao mesmo tempo, apenas o primeiro
 * caminho é entregue e os restantes são ignorados.
 */
export function subscribeGgufFileDrop(handlers: GgufFileDropHandlers): () => void {
  if (!isTauri()) return () => {};

  let active = true;
  let unlisten: (() => void) | null = null;

  try {
    void getCurrentWebview()
      .onDragDropEvent((event) => {
        if (!active) return;

        const { payload } = event;
        if (payload.type === 'enter' || payload.type === 'over') {
          handlers.onEnter?.();
          return;
        }
        if (payload.type === 'leave') {
          handlers.onLeave?.();
          return;
        }
        if (payload.type === 'drop') {
          handlers.onLeave?.();
          const firstPath = payload.paths[0];
          if (typeof firstPath === 'string' && firstPath.trim() !== '') {
            handlers.onDrop(firstPath);
          }
        }
      })
      .then(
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
 * Pede ao processo Rust que verifique a ligação entre o modelo em `path` e a
 * atestação/trust root fornecidos, delegando em `arkhe_verify::gguf::verify_model_attestation`.
 *
 * Nunca lança: devolve `verified`, `unavailable` (fora do Tauri) ou `failed`.
 */
export async function verifyModelAttestation(
  path: string,
  attestationJson: string,
  trustRootJson: string,
): Promise<ModelAttestationResult> {
  if (!isTauri()) return { kind: 'unavailable' };

  let raw: unknown;
  try {
    raw = await invoke<unknown>(VERIFY_MODEL_COMMAND, {
      path,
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
      message:
        'a resposta de `verify_model_attestation` não tem a forma declarada — não é interpretada em vez de adivinhada',
    };
  }

  return { kind: 'verified', report };
}
