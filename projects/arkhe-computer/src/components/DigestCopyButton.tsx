import { useEffect, useRef, useState } from "react";

export interface DigestCopyButtonProps {
  /** Valor completo do digest/hash criptográfico a ser copiado, ou null quando não há evidência ao vivo. */
  value: string | null;
  /** Rótulo legível usado em aria-label e anúncios acessíveis em pt-BR. */
  label: string;
  /** Comprimento máximo do preview truncado antes de reticências (padrão: 23). */
  previewLength?: number;
}

const COPY_RESET_MS = 1800;

export function DigestCopyButton({
  value,
  label,
  previewLength = 23,
}: DigestCopyButtonProps) {
  const [copyStatus, setCopyStatus] = useState<"idle" | "copied" | "error">("idle");
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const resetTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (resetTimerRef.current !== null) {
        clearTimeout(resetTimerRef.current);
      }
    };
  }, []);

  if (!value) {
    return (
      <span className="digest-copy">
        <code
          className="digest-copy-value"
          title={`Sem ${label} criptográfico ao vivo (null)`}
        >
          Sem evidência ao vivo (null)
        </code>
      </span>
    );
  }

  const digestValue = value;
  const preview =
    digestValue.length > previewLength
      ? `${digestValue.slice(0, previewLength)}…`
      : digestValue;

  async function handleCopy() {
    if (resetTimerRef.current !== null) {
      clearTimeout(resetTimerRef.current);
      resetTimerRef.current = null;
    }

    try {
      if (
        typeof navigator === "undefined" ||
        !navigator.clipboard ||
        typeof navigator.clipboard.writeText !== "function"
      ) {
        throw new Error("API de área de transferência indisponível.");
      }

      await navigator.clipboard.writeText(digestValue);
      setCopyStatus("copied");
      setErrorMessage(null);
      resetTimerRef.current = setTimeout(() => {
        setCopyStatus("idle");
        resetTimerRef.current = null;
      }, COPY_RESET_MS);
    } catch {
      setCopyStatus("error");
      setErrorMessage(`Falha ao copiar ${label}.`);
    }
  }

  return (
    <span className="digest-copy">
      <code className="digest-copy-value" title={digestValue}>
        {preview}
      </code>
      <button
        type="button"
        className="btn btn-compact"
        aria-label={`Copiar ${label}`}
        onClick={() => void handleCopy()}
      >
        Copiar
      </button>
      <span role="status" aria-live="polite" className="digest-feedback-ok">
        {copyStatus === "copied" ? "Copiado" : ""}
      </span>
      {copyStatus === "error" && errorMessage && (
        <span role="alert" className="digest-feedback-error">
          {errorMessage}
        </span>
      )}
    </span>
  );
}
