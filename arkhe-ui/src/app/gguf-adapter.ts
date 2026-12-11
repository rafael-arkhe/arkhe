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

/** Os nomes dos comandos registados em `src-tauri/src/lib.rs`. */
const INSPECT_COMMAND = 'inspect_gguf_model';
const VERIFY_ATTESTATION_COMMAND = 'verify_gguf_attestation';
const VERIFY_MODEL_COMMAND = 'verify_model_attestation';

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

/**
 * Espelho de `ModelAttestation` em `src-tauri/src/lib.rs` (que achata
 * `arkhe_verify::gguf::GgufAttestationReport` e ecoa `path` e `bytes`).
 */
export interface ModelAttestation extends GgufAttestationReport {
  path: string;
  bytes: number;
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

/** As três saídas de [`verifyModelAttestation`]. */
export type ModelAttestationResult =
  | { kind: 'verified'; report: GgufAttestationReport }
  | { kind: 'unavailable' }
  | { kind: 'failed'; message: string };

/**
 * O que pode acontecer ao pedir uma verificação unificada de modelo + atestação
 * (`verifyGgufAttestation`).
 */
export type GgufModelAttestationResult =
  | { kind: 'verified'; report: ModelAttestation }
  | { kind: 'unavailable' }
  | { kind: 'failed'; message: string };

/** As quatro saídas de [`pickGgufModelFile`]. */
export type FilePickResult =
  | { kind: 'selected'; path: string }
  | { kind: 'cancelled' }
  | { kind: 'unavailable' }
  | { kind: 'failed'; message: string };

/** Alias de compatibilidade para [`FilePickResult`]. */
export type PickModelResult = FilePickResult;

/** Callbacks para o arrasto nativo de ficheiros GGUF na janela Tauri. */
export interface GgufFileDropHandlers {
  onEnter?: () => void;
  onLeave?: () => void;
  onDrop: (path: string) => void;
  onError?: (message: string) => void;
}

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
  const path = typeof raw.path === 'string' ? raw.path : null;
  const bytes = numberOrNull(raw.bytes);
  const digestHex = typeof raw.digest_hex === 'string' ? raw.digest_hex : null;
  const header = parseHeader(raw.header);

  if (path === null || bytes === null || digestHex === null || header === null) {
    return null;
  }

  return {
    path,
    bytes,
    digest_hex: digestHex,
    header,
  };
}

/**
 * Estreita a resposta do IPC de `verify_gguf_attestation` para a forma
 * declarada — ou devolve `null` se qualquer campo obrigatório ou estruturado
 * divergir do contrato.
 */
export function parseModelAttestation(value: unknown): ModelAttestation | null {
  if (typeof value !== 'object' || value === null) return null;

  const raw = value as Record<string, unknown>;
  const path = typeof raw.path === 'string' ? raw.path : null;
  const bytes = numberOrNull(raw.bytes);
  const ok = typeof raw.ok === 'boolean' ? raw.ok : null;
  const header = parseHeader(raw.header);
  const modelDigestHex = typeof raw.model_digest_hex === 'string' ? raw.model_digest_hex : null;
  const payloadIsModel = typeof raw.payload_is_model === 'boolean' ? raw.payload_is_model : null;
  const attestation = parseAttestationReportStrict(raw.attestation);

  if (
    path === null ||
    bytes === null ||
    ok === null ||
    header === null ||
    modelDigestHex === null ||
    payloadIsModel === null ||
    attestation === null
  ) {
    return null;
  }

  const parsedDeclared = parseOptionalString(raw.declared_payload_digest_hex);
  const parsedError = parseOptionalString(raw.error);
  if (!parsedDeclared.ok || !parsedError.ok) return null;

  let link: Sha256Report | null = null;
  if (raw.link !== null && raw.link !== undefined) {
    link = parseSha256Report(raw.link);
    if (link === null) return null;
  }

  return {
    path,
    bytes,
    ok,
    header,
    model_digest_hex: modelDigestHex,
    declared_payload_digest_hex: parsedDeclared.value,
    link,
    payload_is_model: payloadIsModel,
    attestation,
    error: parsedError.value,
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

  const parsedDeclared = parseOptionalString(raw.declared_payload_digest_hex);
  const parsedError = parseOptionalString(raw.error);
  if (!parsedDeclared.ok || !parsedError.ok) return null;

  let link: Sha256Report | null = null;
  if (raw.link !== null && raw.link !== undefined) {
    link = parseSha256Report(raw.link);
    if (link === null) return null;
  }

  return {
    ok: raw.ok,
    header,
    model_digest_hex: raw.model_digest_hex,
    declared_payload_digest_hex: parsedDeclared.value,
    link,
    payload_is_model: raw.payload_is_model,
    attestation,
    error: parsedError.value,
  };
}

/**
 * Abre o diálogo nativo do sistema operativo para escolher um ficheiro `.gguf`.
 *
 * Guardado atrás de `isTauri()`: fora do Tauri devolve `unavailable` sem tocar
 * no plugin de diálogo.
 */
export async function pickGgufModelFile(): Promise<FilePickResult> {
  if (!isTauri()) return { kind: 'unavailable' };

  try {
    const selected = await open({
      multiple: false,
      directory: false,
      filters: [{ name: 'Modelo GGUF', extensions: ['gguf'] }],
    });
    if (typeof selected === 'string' && selected.length > 0) {
      return { kind: 'selected', path: selected };
    }
    return { kind: 'cancelled' };
  } catch (error: unknown) {
    return { kind: 'failed', message: error instanceof Error ? error.message : String(error) };
  }
}

/**
 * Subscreve eventos nativos de drag-and-drop na janela Tauri.
 * Fora do Tauri devolve um no-op sem tocar no webview.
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
    unlisten?.();
    unlisten = null;
  };
}

/**
 * Pede ao processo Rust que leia um modelo do disco e o verifique contra uma
 * atestação JSON e um trust root JSON num único passo (`verify_gguf_attestation`).
 *
 * **Nunca lança.** As três saídas estão em [`GgufModelAttestationResult`].
 */
export async function verifyGgufAttestation(
  path: string,
  attestationJson: string,
  trustRootJson: string,
): Promise<GgufModelAttestationResult> {
  if (!isTauri()) return { kind: 'unavailable' };

  let raw: unknown;
  try {
    raw = await invoke<unknown>(VERIFY_ATTESTATION_COMMAND, {
      path,
      attestationJson,
      trustRootJson,
    });
  } catch (error: unknown) {
    return { kind: 'failed', message: error instanceof Error ? error.message : String(error) };
  }

  const report = parseModelAttestation(raw);
  if (report === null) {
    return {
      kind: 'failed',
      message:
        'a resposta de `verify_gguf_attestation` não tem a forma declarada — não é interpretada em vez de adivinhada',
    };
  }

  return { kind: 'verified', report };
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
