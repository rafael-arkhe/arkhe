import type { MessageCatalog } from '../i18n/types';
import type { OvbVerificationReport } from './verify-protocol';

export type OvbVerdictTone = 'verified' | 'warning' | 'error';

export interface FormattedOvbVerdict {
  label: string;
  tone: OvbVerdictTone;
  pillClass: 'ovb-pill--verified' | 'ovb-pill--warning' | 'ovb-pill--error';
}

export type OvbVerdictSummaryInput = Pick<
  OvbVerificationReport,
  'ok' | 'verdictKind' | 'passedPhases' | 'totalPhases' | 'passedChecks' | 'totalChecks'
>;

/**
 * Formats an OVB verification report verdict into its localized summary label,
 * semantic tone, and pill CSS class across all five verdict states.
 */
export function formatOvbVerdict(
  report: OvbVerdictSummaryInput,
  catalog: MessageCatalog,
): FormattedOvbVerdict {
  const { passedPhases, totalPhases, passedChecks, totalChecks } = report;
  const ovb = catalog.app.ovb;

  if (report.ok || report.verdictKind === 'verified') {
    return {
      label: ovb.verdictPassed(passedPhases, totalPhases, passedChecks, totalChecks),
      tone: 'verified',
      pillClass: 'ovb-pill--verified',
    };
  }

  if (report.verdictKind === 'untrusted_signer') {
    return {
      label: ovb.verdictUntrustedSigner(passedPhases, totalPhases, passedChecks, totalChecks),
      tone: 'warning',
      pillClass: 'ovb-pill--warning',
    };
  }

  if (report.verdictKind === 'invalid_format') {
    return {
      label: ovb.verdictInvalidFormat(passedPhases, totalPhases, passedChecks, totalChecks),
      tone: 'error',
      pillClass: 'ovb-pill--error',
    };
  }

  if (report.verdictKind === 'policy_violation') {
    return {
      label: ovb.verdictPolicyViolation(passedPhases, totalPhases, passedChecks, totalChecks),
      tone: 'error',
      pillClass: 'ovb-pill--error',
    };
  }

  return {
    label: ovb.verdictFailed(passedPhases, totalPhases, passedChecks, totalChecks),
    tone: 'error',
    pillClass: 'ovb-pill--error',
  };
}
