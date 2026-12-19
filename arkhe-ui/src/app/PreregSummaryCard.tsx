/**
 * Contrato de propriedades do cartão de pré-registro e critérios de refutação
 * exibido no resumo do cabeçalho do `DesktopApp`.
 */
export interface PreregSummaryCardProps {
  /** Digest SHA-256 do manifesto pré-registrado; ausente ou vazio aciona modo fail-closed. */
  readonly preregDigest?: string | null;
  /** Versão do protocolo pré-registrado (ex.: `"acal-v1.0"`). */
  readonly protocolVersion?: string | null;
  /** Lista legível em pt-BR das condições objetivas de refutação da hipótese. */
  readonly refutationCriteria: readonly string[];
  /** Identidade ou autoridade responsável pela assinatura do pré-registro. */
  readonly signedBy?: string | null;
}
