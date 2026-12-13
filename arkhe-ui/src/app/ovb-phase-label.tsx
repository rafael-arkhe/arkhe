import { LangText } from '@arkhe/ui';
import type { ReactNode } from 'react';

import type { MessageCatalog } from '../i18n/types';
import type { OvbPhaseReport } from './verify-protocol';

type OvbPhaseKey = keyof MessageCatalog['app']['ovb']['phases'];

export interface ResolvedOvbPhaseLabel {
  /** Texto plano do rótulo (para `aria-label` e atributos textuais). */
  text: string;
  /** Indica se recorreu ao rótulo bruto canónico em inglês emitido pelo WASM. */
  isFallback: boolean;
  /** Nó React pronto para renderização (envolve fallback em `<LangText lang="en">`). */
  node: ReactNode;
}

/**
 * Resolve o título localizado de uma fase OVB a partir do catálogo ativo
 * (`catalog.app.ovb.phases` e `phaseAfirReceipts`).
 *
 * Quando `phase.key` não está mapeado no catálogo e recorre ao rótulo bruto
 * canónico em inglês emitido pelo WASM (`safe-core-monorepo/crates/arkhe-verify-wasm/src/ovb.rs`),
 * envolve o texto em `<LangText lang="en">` conforme WCAG 2.2 SC 3.1.2 (H58).
 */
export function resolveOvbPhaseLabel(
  phase: Pick<OvbPhaseReport, 'key' | 'label'>,
  receiptCount: number,
  catalog: MessageCatalog,
): ResolvedOvbPhaseLabel {
  if (phase.key === 'afir_receipts' && receiptCount > 0) {
    const text = catalog.app.ovb.phaseAfirReceipts(receiptCount);
    return { text, isFallback: false, node: text };
  }
  if (Object.hasOwn(catalog.app.ovb.phases, phase.key)) {
    const text = catalog.app.ovb.phases[phase.key as OvbPhaseKey];
    return { text, isFallback: false, node: text };
  }
  return {
    text: phase.label,
    isFallback: true,
    node: <LangText lang="en">{phase.label}</LangText>,
  };
}
