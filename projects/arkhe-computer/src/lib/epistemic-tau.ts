import type { EpistemicTauLabelPtBr } from "../../lib/contracts";

/**
 * Biblioteca pura (browser/Node, sem `node:crypto`) de disciplina epistêmica tau
 * em pt-BR e validação anti-placeholder de digests SHA-256 hexadecimais.
 *
 * Mantém paridade estrita com `isPlaceholderSha256Hex()` e
 * `mapUsfStatusToCanonicalTauPtBr()` definidos em `lib/ecosystem.js`.
 */

const SHA256_HEX_64_RE = /^[0-9a-f]{64}$/i;
const PLACEHOLDER_SHA256_RE = /^([0-9a-f])\1{63}$/i;

export const CANONICAL_TAU_LABELS_PT_BR: ReadonlySet<EpistemicTauLabelPtBr> =
  new Set<EpistemicTauLabelPtBr>([
    "CONFIRMADO",
    "REPORTADO",
    "DERIVADO",
    "HIPÓTESE",
    "NÃO ENCONTRADO",
  ]);

export interface CanonicalSha256Options {
  readonly allowPrefix?: boolean;
}

export function isCanonicalTauLabelPtBr(
  value: unknown,
): value is EpistemicTauLabelPtBr {
  return (
    typeof value === "string" &&
    CANONICAL_TAU_LABELS_PT_BR.has(value as EpistemicTauLabelPtBr)
  );
}

/**
 * Detecta digests SHA-256 triviais (64 dígitos hexadecimais idênticos, ex.:
 * `0000...`, `aaaa...`, `ffff...`), com ou sem prefixo opcional `sha256:`.
 */
export function isPlaceholderSha256Hex(raw: unknown): boolean {
  if (typeof raw !== "string") {
    return false;
  }
  const trimmed = raw.trim();
  const hex = trimmed.toLowerCase().startsWith("sha256:")
    ? trimmed.slice(7)
    : trimmed;
  return PLACEHOLDER_SHA256_RE.test(hex);
}

/**
 * Valida se `raw` é um digest SHA-256 hexadecimal canônico (64 caracteres) e
 * não-placeholder. Por padrão exige 64 dígitos hexadecimais puros; passe
 * `{ allowPrefix: true }` para aceitar o prefixo opcional `sha256:`.
 */
export function isCanonicalNonPlaceholderSha256Hex(
  raw: unknown,
  options?: CanonicalSha256Options,
): boolean {
  if (typeof raw !== "string") {
    return false;
  }
  const trimmed = raw.trim();
  const allowPrefix = options?.allowPrefix === true;
  const hex =
    allowPrefix && trimmed.toLowerCase().startsWith("sha256:")
      ? trimmed.slice(7)
      : trimmed;
  return SHA256_HEX_64_RE.test(hex) && !PLACEHOLDER_SHA256_RE.test(hex);
}

/**
 * Projeta um estado epistêmico (USF, Creator ou governança) para a taxonomia
 * canônica tau em pt-BR, degradando em modo fail-closed para `"HIPÓTESE"` em
 * estados não confirmados ou desconhecidos.
 */
export function mapEpistemicStatusToCanonicalTauPtBr(
  status: unknown,
): EpistemicTauLabelPtBr {
  const normalized =
    typeof status === "string" ? status.trim().toUpperCase() : "";
  switch (normalized) {
    case "FRESH":
    case "VERIFIED":
    case "CONFIRMADO":
      return "CONFIRMADO";
    case "IMPLEMENTED":
    case "DERIVADO":
      return "DERIVADO";
    case "DECLARED":
    case "REPORTADO":
      return "REPORTADO";
    case "FAIL_CLOSED_MISSING":
    case "UNAVAILABLE":
    case "MISSING":
    case "NÃO ENCONTRADO":
    case "":
      return "NÃO ENCONTRADO";
    case "STALE_UNVERIFIED":
    case "FAIL_CLOSED_EXPIRED":
    case "FAIL_CLOSED_INVALID":
    case "EXPIRED":
    case "HYPOTHESIS":
    case "HIPÓTESE":
    case "HOLD":
    case "UNCONFIRMED_HOLD":
    case "SIGNED_OFFCHAIN_UNVERIFIED":
    case "FAILED_CLOSED":
    default:
      return "HIPÓTESE";
  }
}
