export interface DigestCopyButtonProps {
  /** Valor completo do digest/hash criptográfico a ser copiado. */
  value: string;
  /** Rótulo legível usado em aria-label e anúncios acessíveis em pt-BR. */
  label: string;
  /** Comprimento máximo do preview truncado antes de reticências (padrão: 23). */
  previewLength?: number;
}

export function DigestCopyButton({
  value,
  label,
  previewLength = 23,
}: DigestCopyButtonProps) {
  const preview = value.length > previewLength ? `${value.slice(0, previewLength)}…` : value;
  return (
    <span className="digest-copy" data-label={label} title={value}>
      <code>{preview}</code>
    </span>
  );
}
