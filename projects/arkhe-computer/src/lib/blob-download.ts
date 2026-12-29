/**
 * Utilitário fail-closed para disparo seguro de download de Blobs no navegador,
 * espelhando o contrato de `@arkhe/offline-web-policy`:
 * - guarda SSR / ausência de APIs DOM ou `URL.createObjectURL`;
 * - limpeza determinística do nó `<a>` em `finally`;
 * - revogação assíncrona de Object URL com fallback imediato em erro;
 * - testável isoladamente em Node via injeção de `urlApi` e `doc`.
 */

export const DEFAULT_BLOB_REVOKE_DELAY_MS = 1000;
export const JSON_BLOB_MIME_TYPE = "application/json;charset=utf-8";

export type BlobDownloadContent = BlobPart;

export type BlobDownloadResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly error: string };

export interface BlobConstructorLike {
  new (blobParts?: BlobPart[], options?: BlobPropertyBag): Blob;
}

export interface BlobDownloadUrlApi {
  createObjectURL?(obj: Blob): string;
  revokeObjectURL?(url: string): void;
}

export interface BlobDownloadAnchor {
  href: string;
  download: string;
  style?: { display?: string };
  setAttribute?(name: string, value: string): void;
  click(): void;
  remove?(): void;
  parentNode?: { removeChild(node: unknown): unknown } | null;
}

export interface BlobDownloadDocument {
  readonly body?: {
    appendChild(node: unknown): unknown;
    removeChild?(node: unknown): unknown;
  } | null;
  createElement?(tagName: string): BlobDownloadAnchor;
}

export interface TriggerBlobDownloadOptions {
  readonly urlApi?: BlobDownloadUrlApi | null;
  readonly doc?: BlobDownloadDocument | null;
  readonly blobCtor?: BlobConstructorLike | null;
  readonly scheduleTimeout?: ((callback: () => void, delayMs?: number) => unknown) | null;
  readonly revokeDelayMs?: number;
}

function formatErrorDetail(err: unknown, fallback: string): string {
  if (err instanceof Error && err.message.trim().length > 0) {
    return err.message.trim();
  }
  return fallback;
}

function detachAnchor(link: BlobDownloadAnchor, doc: BlobDownloadDocument): void {
  if (typeof link.remove === "function") {
    link.remove();
    return;
  }
  if (link.parentNode && typeof link.parentNode.removeChild === "function") {
    link.parentNode.removeChild(link);
    return;
  }
  if (doc.body && typeof doc.body.removeChild === "function") {
    doc.body.removeChild(link);
  }
}

export function triggerBlobDownload(
  content: BlobDownloadContent,
  filename: string,
  mimeType = "application/octet-stream",
  options?: TriggerBlobDownloadOptions,
): BlobDownloadResult {
  if (typeof filename !== "string" || filename.trim().length === 0) {
    return {
      ok: false,
      error: "Não foi possível exportar: nome de arquivo inválido.",
    };
  }

  const urlApi: BlobDownloadUrlApi | null | undefined =
    options && "urlApi" in options
      ? options.urlApi
      : typeof URL !== "undefined"
        ? URL
        : null;

  const doc: BlobDownloadDocument | null | undefined =
    options && "doc" in options
      ? options.doc
      : typeof document !== "undefined"
        ? (document as unknown as BlobDownloadDocument)
        : null;

  const blobCtor: BlobConstructorLike | null | undefined =
    options && "blobCtor" in options
      ? options.blobCtor
      : typeof Blob !== "undefined"
        ? Blob
        : null;

  if (
    !urlApi ||
    typeof urlApi.createObjectURL !== "function" ||
    typeof urlApi.revokeObjectURL !== "function"
  ) {
    return {
      ok: false,
      error:
        "Não foi possível exportar o arquivo: API URL.createObjectURL indisponível neste ambiente.",
    };
  }

  if (!doc || typeof doc.createElement !== "function") {
    return {
      ok: false,
      error: "Não foi possível exportar o arquivo: documento DOM indisponível neste ambiente.",
    };
  }

  let blob: Blob;
  if (typeof blobCtor === "function" && content instanceof blobCtor) {
    blob = content;
  } else if (typeof Blob !== "undefined" && content instanceof Blob) {
    blob = content;
  } else {
    if (typeof blobCtor !== "function") {
      return {
        ok: false,
        error: "Não foi possível exportar o arquivo: construtor Blob indisponível neste ambiente.",
      };
    }
    try {
      blob = new blobCtor([content], mimeType ? { type: mimeType } : undefined);
    } catch (err) {
      return {
        ok: false,
        error: `Falha ao preparar o conteúdo para exportação: ${formatErrorDetail(err, "erro ao criar Blob")}.`,
      };
    }
  }

  const delayMs =
    typeof options?.revokeDelayMs === "number" &&
    Number.isFinite(options.revokeDelayMs) &&
    options.revokeDelayMs >= 0
      ? options.revokeDelayMs
      : DEFAULT_BLOB_REVOKE_DELAY_MS;

  let objectUrl: string;
  try {
    objectUrl = urlApi.createObjectURL(blob);
  } catch (err) {
    return {
      ok: false,
      error: `Falha ao gerar URL de download local: ${formatErrorDetail(err, "URL.createObjectURL lançou erro")}.`,
    };
  }

  if (typeof objectUrl !== "string" || objectUrl.length === 0) {
    return {
      ok: false,
      error: "Falha ao gerar URL de download local: URL vazia retornada pelo navegador.",
    };
  }

  const revokeObjectUrl = urlApi.revokeObjectURL.bind(urlApi);
  const revokeSafely = (): void => {
    try {
      revokeObjectUrl(objectUrl);
    } catch {
      // Falha em revokeObjectURL não deve propagar erro não tratado no timer.
    }
  };

  const scheduleRevoke = (): void => {
    const scheduleTimeout =
      options && "scheduleTimeout" in options
        ? options.scheduleTimeout
        : typeof globalThis.setTimeout === "function"
          ? globalThis.setTimeout.bind(globalThis)
          : null;

    if (typeof scheduleTimeout === "function") {
      const timer = scheduleTimeout(revokeSafely, delayMs);
      if (timer && typeof (timer as { unref?: () => void }).unref === "function") {
        (timer as { unref: () => void }).unref();
      }
      return;
    }
    if (typeof queueMicrotask === "function") {
      queueMicrotask(revokeSafely);
      return;
    }
    revokeSafely();
  };

  let link: BlobDownloadAnchor | null = null;
  let triggered = false;
  try {
    link = doc.createElement("a");
    if (!link || typeof link.click !== "function") {
      return {
        ok: false,
        error: "Falha ao acionar o download local: elemento de link inválido.",
      };
    }
    if (typeof link.setAttribute === "function") {
      link.setAttribute("href", objectUrl);
      link.setAttribute("download", filename);
    }
    link.href = objectUrl;
    link.download = filename;
    if (link.style) {
      link.style.display = "none";
    }
    doc.body?.appendChild(link);
    link.click();
    triggered = true;
    return { ok: true };
  } catch (err) {
    return {
      ok: false,
      error: `Falha ao acionar o download local: ${formatErrorDetail(err, "erro ao disparar clique no link")}.`,
    };
  } finally {
    if (link) {
      try {
        detachAnchor(link, doc);
      } catch {
        // Limpeza defensiva de <a> não deve mascarar o resultado fail-closed.
      }
    }
    if (triggered) {
      scheduleRevoke();
    } else {
      revokeSafely();
    }
  }
}

export function triggerJsonBlobDownload(
  jsonContent: string,
  filename: string,
  options?: TriggerBlobDownloadOptions,
): BlobDownloadResult {
  return triggerBlobDownload(jsonContent, filename, JSON_BLOB_MIME_TYPE, options);
}
