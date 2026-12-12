/**
 * A fronteira com o **plugin de actualização** (`tauri-plugin-hashtree-updater`
 * 0.2.52) — o único módulo da app que sabe que existe um resolvedor de releases
 * do outro lado, e o único que sabe o que a resposta significa. O resto da app
 * fala só com `checkForUpdate`.
 *
 * # Porque é um adaptador próprio, ao lado do `gguf-adapter` e não dentro dele
 *
 * São as duas fronteiras com o **processo Rust**, e partilham o idioma — união
 * discriminada em vez de `null`s que se confundem — mas não partilham nada
 * mais:
 *
 * 1. **Outro dono.** O `gguf-adapter` fala com um comando *desta app*
 *    (`inspect_gguf_model`, registado em `src-tauri/src/lib.rs`). Aqui fala-se
 *    com um comando de um **plugin de terceiros**, cuja superfície é fixada
 *    fora deste repositório. Misturá-los faria com que subir a versão do plugin
 *    implicasse mexer no módulo que descreve o comando local.
 * 2. **O que está em jogo é outro.** Ali lê-se um ficheiro do disco, com os
 *    privilégios do utilizador, e o pior caso é uma leitura falhada. Aqui
 *    resolve-se um manifesto publicado por terceiros e, na continuação desta
 *    API, substitui-se o binário em execução — a interpretação da resposta tem
 *    de ser estrita pelo mesmo motivo, mas o estrago de a aceitar mal é maior.
 * 3. **Não há eco nem entrada.** O `inspect_gguf_model` recebe um caminho e
 *    ecoa-o; este não recebe nada e responde com factos sobre o release.
 *
 * # Os cinco estados, e porque nenhum deles se colapsa
 *
 * O `check()` do plugin tem três desfechos distintos (`src/updater.rs` do
 * crate), e esta app recusa-se a fundi-los:
 *
 * | resposta do plugin | causa no Rust | estado aqui |
 * |---|---|---|
 * | `Ok(Some(..))`, `updateAvailable: true` | há versão mais recente para este alvo | `available` |
 * | `Ok(Some(..))`, `updateAvailable: false` | houve comparação, e a publicada não é mais recente | `current` |
 * | `Ok(None)` | `ReleaseNotFound`/`ManifestNotFound` (`updater.rs:105-106`) — nada publicado, ou sem manifesto no caminho | `no-release` |
 * | `Err(..)` | rede/relays (`Resolve`), nenhum asset para o alvo (`AssetNotFound`), manifesto inválido, configuração | `failed` |
 * | (não se chama) | não há runtime Tauri | `unavailable` |
 *
 * O caso que interessa separar é o terceiro: o `Ok(None)` é a única resposta em
 * que **não houve comparação de versões nenhuma**, e por isso não pode ser
 * apresentado como "já está actualizado" — que é uma afirmação sobre uma
 * comparação. O README do plugin recomenda tratá-lo como "sem novidade" e ficar
 * calado; é bom conselho para um banner automático e insuficiente para uma
 * consulta que o utilizador pediu.
 *
 * # Uma correcção que veio do código, e não do README
 *
 * A primeira versão deste ficheiro dava três causas ao `Ok(None)`, incluindo
 * "nenhum asset casou com o alvo" — lido do ramo `let Some(asset) = ..else {
 * return Ok(None) }` do plugin (`updater.rs:109-111`). **Esse ramo é
 * inalcançável.** No core 0.2.85, `check()` obtém o asset por
 * `select_asset(..).ok_or_else(AssetNotFound)?` e devolve sempre
 * `asset: Some(..)` no caminho `Ok` (core `updater.rs:118-127`); o plugin só
 * converte `ReleaseNotFound` e `ManifestNotFound` em `Ok(None)`. Logo um alvo
 * sem asset chega como **`Err(AssetNotFound)`** — o mesmo erro que o controlo
 * negativo do CLI produz ("no update asset matched target linux-x86_64", core
 * `error.rs:26`) — e cai em `failed`, não em `no-release`.
 *
 * É por isso que `failed` **não** se chama "erro de rede" na interface: o mesmo
 * caminho de rejeição transporta causas que não são de rede, e rotulá-las todas
 * como rede seria a mesma fusão que este ficheiro recusa, ao contrário. A causa
 * vem do plugin, em texto, e é mostrada como veio.
 *
 * E `failed` nunca é `current`: com os relays em baixo o `check()` rejeita, e
 * uma rejeição apresentada como "não há novidade" é a única resposta que este
 * ecrã não pode dar — é a diferença entre "confirmei que está tudo em ordem" e
 * "não consegui perguntar".
 *
 * # Instalação na aplicação
 *
 * `checkForUpdate` guarda cada instância `Update` devolvida pelo plugin num
 * `WeakMap` privado indexado pelo `UpdateInfo` entregue ao chamador. Assim o
 * formato de `UpdateCheck` mantém-se plano para a interface e para os testes,
 * enquanto `installUpdate` consegue invocar `Update.downloadAndInstall` com
 * progresso em tempo real e validação estrita da resposta.
 */
import { invoke, isTauri } from '@tauri-apps/api/core';

import { PT_BR } from '../i18n/pt-BR';
import type { MessageCatalog } from '../i18n/types';
import { check, type DownloadEvent, type Update } from './hashtree-updater-guest';

/** Versão declarada em `src-tauri/tauri.conf.json` usada antes da primeira consulta. */
export const DEFAULT_APP_VERSION = '0.2.3';

/**
 * Os factos que a interface mostra, já estreitados — a forma declarada.
 *
 * `notes` e `publishedAt` são `Option<String>` do lado do Rust e opcionais no
 * `UpdateMetadata` do glue: aqui ficam `null` quando ausentes, e `null` é
 * "ausente", não `''`. Uma nota vazia e uma nota que não veio são factos
 * diferentes para quem lê.
 */
export interface UpdateInfo {
  /** A versão de `package_info()` — lida de `tauri.conf.json`, não do binário. */
  currentVersion: string;
  /** A versão publicada que o manifesto declara. */
  version: string;
  assetName: string;
  /** `binary`, `app-bundle`, `appimage`, … — o que o alvo escolheu. */
  assetKind: string;
  notes: string | null;
  publishedAt: string | null;
  updateAvailable: boolean;
}

/**
 * O que pode acontecer ao consultar — cinco casos, não dois.
 *
 * Os três primeiros (`available`, `current`, `no-release`) e o quarto
 * (`failed`) são **estados distintos**, com textos distintos: colapsar "não
 * consegui perguntar" em "não há novidade" é a única coisa que este ecrã não
 * pode fazer (ver o cabeçalho). `unavailable` é o quinto, e é o caso normal de
 * um `dist-app` servido no navegador — não um erro.
 */
export interface CheckForUpdateOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
  catalog?: MessageCatalog;
}

export type UpdateCheck =
  | { kind: 'available'; update: UpdateInfo }
  | { kind: 'current'; update: UpdateInfo }
  | { kind: 'no-release' }
  | { kind: 'unavailable' }
  | { kind: 'cancelled' }
  | { kind: 'failed'; message: string };

/**
 * Estado normalizado do progresso de transferência reportado pelo canal do
 * plugin (`DownloadEvent`). `total` é `null` quando o servidor não declara
 * `contentLength`, permitindo à interface apresentar uma barra indeterminada
 * com a contagem de bytes transferidos.
 */
export interface UpdateDownloadProgress {
  phase: 'started' | 'downloading' | 'finished';
  downloaded: number;
  total: number | null;
}

/**
 * Desfecho de uma tentativa de transferência e instalação via
 * `Update.downloadAndInstall`.
 */
export type UpdateInstallResult =
  | { kind: 'installed'; update: UpdateInfo }
  | { kind: 'unavailable' }
  | { kind: 'failed'; message: string };

/**
 * Desfecho de uma tentativa de reinício do processo desktop via
 * `tauri-plugin-process` (`plugin:process|restart`).
 */
export type UpdateRelaunchResult =
  | { kind: 'relaunching' }
  | { kind: 'unavailable' }
  | { kind: 'failed'; message: string };

/**
 * Liga cada `UpdateInfo` plano devolvido por `checkForUpdate` à instância
 * `Update` do plugin, sem alterar a forma pública de `UpdateCheck`.
 */
const updateHandles = new WeakMap<UpdateInfo, Update>();

/**
 * Há um runtime Tauri a atender o IPC?
 *
 * Delega no `isTauri()` do `@tauri-apps/api`, que lê `globalThis.isTauri` —
 * a flag que o Tauri v2 injecta no webview. Leitura em tempo de chamada e não
 * constante de módulo, pela mesma razão que no `gguf-adapter`: um valor
 * capturado no import seria uma resposta a uma pergunta feita antes de a página
 * estar montada.
 */
export function updaterRuntimeAvailable(): boolean {
  return isTauri();
}

/**
 * `undefined` para ausente, string para presente, `null` para **presente e
 * ilegível**.
 *
 * O terceiro caso é o que obriga a recusar a resposta inteira em vez de a
 * engolir: um `notes` que veio com o tipo errado é uma resposta que não se
 * interpreta, e apresentar `null` como se fosse "sem notas" seria inventar um
 * facto a partir de um campo que não se soube ler. É o mesmo critério do
 * `parseInspection` do [`gguf-adapter`](./gguf-adapter.ts).
 */
function optionalString(value: unknown): string | null | undefined {
  if (value === undefined || value === null) return undefined;
  return typeof value === 'string' ? value : null;
}

/**
 * Estreita a resposta do plugin para a forma declarada — ou recusa-a.
 *
 * Aqui não há valor conservador para onde cair, ao contrário do relatório de
 * atestação (onde um campo ilegível vira `false`, que é o lado seguro de
 * "não verificado"). Não existe `version` que signifique "não sei": aceitar
 * uma resposta malformada e mostrar campos `undefined` na interface seria
 * apresentar lixo como se fosse medido. Por isso devolve `null` — e quem chama
 * reporta que a forma não é a declarada.
 */
export function parseUpdateInfo(value: unknown): UpdateInfo | null {
  if (typeof value !== 'object' || value === null) return null;

  const raw = value as Record<string, unknown>;

  const currentVersion = typeof raw.currentVersion === 'string' ? raw.currentVersion : null;
  const version = typeof raw.version === 'string' ? raw.version : null;
  const assetName = typeof raw.assetName === 'string' ? raw.assetName : null;
  const assetKind = typeof raw.assetKind === 'string' ? raw.assetKind : null;
  const updateAvailable = typeof raw.updateAvailable === 'boolean' ? raw.updateAvailable : null;

  const notes = optionalString(raw.notes);
  const publishedAt = optionalString(raw.publishedAt);

  if (
    currentVersion === null ||
    version === null ||
    assetName === null ||
    assetKind === null ||
    updateAvailable === null ||
    notes === null ||
    publishedAt === null
  ) {
    return null;
  }

  return {
    currentVersion,
    version,
    assetName,
    assetKind,
    notes: notes ?? null,
    publishedAt: publishedAt ?? null,
    updateAvailable,
  };
}

function formatTimeoutDuration(timeoutMs: number): string {
  if (timeoutMs >= 1000 && timeoutMs % 1000 === 0) {
    return `${timeoutMs / 1000}s`;
  }
  return `${timeoutMs}ms`;
}

/**
 * Pergunta ao plugin se há versão mais recente para esta plataforma.
 *
 * **Nunca lança.** As saídas estão em [`UpdateCheck`], para que o
 * chamador tenha de olhar para todas em vez de apanhar uma excepção genérica.
 *
 * Fora do Tauri devolve `unavailable` **sem chamar o `invoke`** — o `invoke`
 * desreferencia `window.__TAURI_INTERNALS__` e lançaria. A guarda não é
 * defensiva a mais: um `dist-app` servido no navegador é um alvo suportado
 * desta app, não um erro.
 *
 * Suporta `signal` e `timeoutMs` opcionais: um timeout devolve sempre `failed`
 * (nunca `current` nem `no-release`), e um aborto devolve `cancelled` ignorando
 * resoluções tardias.
 */
export async function checkForUpdate(options?: CheckForUpdateOptions): Promise<UpdateCheck> {
  if (!isTauri()) return { kind: 'unavailable' };

  const signal = options?.signal;
  if (signal?.aborted) return { kind: 'cancelled' };

  const timeoutMs = options?.timeoutMs;
  const effectiveTimeoutMs =
    typeof timeoutMs === 'number' && Number.isFinite(timeoutMs) && timeoutMs > 0
      ? timeoutMs
      : undefined;

  type RaceOutcome =
    | { status: 'resolved'; resposta: Update | null }
    | { status: 'rejected'; error: unknown }
    | { status: 'aborted' }
    | { status: 'timed-out'; timeoutMs: number };

  const checkPromise = check();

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

    checkPromise.then(
      (resposta) => finish({ status: 'resolved', resposta }),
      (error: unknown) => finish({ status: 'rejected', error }),
    );
  });

  if (outcome.status === 'aborted') {
    return { kind: 'cancelled' };
  }

  const catalog = options?.catalog ?? PT_BR;

  if (outcome.status === 'timed-out') {
    return {
      kind: 'failed',
      message: catalog.errors.adapter.updaterTimeout(formatTimeoutDuration(outcome.timeoutMs)),
    };
  }

  if (outcome.status === 'rejected') {
    // O `Err(..)` do plugin serializa como **string** (`Serialize for Error`
    // em `error.rs` do crate), e é isso que a promessa rejeitada carrega — não
    // um `Error`. É por aqui que passa, hoje, o caso dos relays que não
    // respondem à query de resolução da árvore.
    return {
      kind: 'failed',
      message: outcome.error instanceof Error ? outcome.error.message : String(outcome.error),
    };
  }

  // `Ok(None)`: nada publicado, ou sem manifesto no caminho declarado. É a
  // única resposta sem comparação de versões — ver a tabela do cabeçalho.
  if (outcome.resposta === null) return { kind: 'no-release' };

  const update = parseUpdateInfo(outcome.resposta);
  if (update === null) {
    return {
      kind: 'failed',
      message: catalog.errors.adapter.updaterUnexpectedShape,
    };
  }

  updateHandles.set(update, outcome.resposta);

  // A comparação existiu e foi o plugin que a fez: `updateAvailable` só é
  // `false` quando houve manifesto e asset selecionado, e a versão publicada
  // não é mais recente do que a corrente.
  return update.updateAvailable ? { kind: 'available', update } : { kind: 'current', update };
}

/**
 * Descarrega e instala uma actualização previamente devolvida por
 * [`checkForUpdate`].
 *
 * **Nunca lança.** Fora do Tauri devolve `unavailable` sem chamar `invoke`;
 * se o `UpdateInfo` não tiver handle associado (ou não vier de uma consulta
 * recente), devolve `failed` sem invocar o plugin.
 */
export async function installUpdate(
  info: UpdateInfo,
  onProgress?: (progress: UpdateDownloadProgress) => void,
  catalog: MessageCatalog = PT_BR,
): Promise<UpdateInstallResult> {
  if (!isTauri()) return { kind: 'unavailable' };

  const handle = updateHandles.get(info);
  if (!handle) {
    return {
      kind: 'failed',
      message: catalog.errors.adapter.updaterUnknownHandle,
    };
  }

  let totalBytes: number | null = null;
  const handleEvent = (event: DownloadEvent): void => {
    if (event.event === 'started') {
      const len = event.data.contentLength;
      totalBytes = typeof len === 'number' && Number.isFinite(len) && len > 0 ? len : null;
      onProgress?.({ phase: 'started', downloaded: 0, total: totalBytes });
      return;
    }

    if (event.event === 'progress') {
      const downloaded =
        typeof event.data.downloaded === 'number' &&
        Number.isFinite(event.data.downloaded) &&
        event.data.downloaded >= 0
          ? event.data.downloaded
          : 0;
      onProgress?.({ phase: 'downloading', downloaded, total: totalBytes });
      return;
    }

    if (event.event === 'finished') {
      const finishedTotal =
        typeof event.data.total === 'number' &&
        Number.isFinite(event.data.total) &&
        event.data.total >= 0
          ? event.data.total
          : null;
      const resolvedTotal = finishedTotal ?? totalBytes;
      onProgress?.({
        phase: 'finished',
        downloaded: resolvedTotal ?? 0,
        total: resolvedTotal,
      });
    }
  };

  let resposta: unknown;
  try {
    resposta = await handle.downloadAndInstall(handleEvent);
  } catch (error: unknown) {
    return {
      kind: 'failed',
      message: error instanceof Error ? error.message : String(error),
    };
  }

  const installed = parseUpdateInfo(resposta);
  if (installed === null) {
    return {
      kind: 'failed',
      message: catalog.errors.adapter.updaterUnexpectedShape,
    };
  }

  return { kind: 'installed', update: installed };
}

/**
 * Solicita ao `tauri-plugin-process` o reinício do aplicativo desktop após a
 * instalação de uma atualização.
 *
 * **Nunca lança.** Fora do Tauri devolve `unavailable` sem chamar `invoke`,
 * mantendo as instruções de reinício manual como fallback.
 */
export async function relaunchApp(): Promise<UpdateRelaunchResult> {
  if (!isTauri()) return { kind: 'unavailable' };

  try {
    await invoke<void>('plugin:process|restart');
    return { kind: 'relaunching' };
  } catch (error: unknown) {
    return {
      kind: 'failed',
      message: error instanceof Error ? error.message : String(error),
    };
  }
}
