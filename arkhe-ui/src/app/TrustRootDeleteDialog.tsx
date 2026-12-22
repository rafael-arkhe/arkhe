import type { RefObject } from 'react';

import type { TrustRootProfile } from './trust-root-store';

export interface TrustRootDeleteDialogProps {
  /** Perfil de raiz de confiança pendente de confirmação de exclusão (`null` mantém o diálogo fechado). */
  profile: TrustRootProfile | null;
  /** Confirma a exclusão do perfil informado. */
  onConfirm: (profileId: string) => void;
  /** Cancela a exclusão e fecha o diálogo, restaurando o foco ao acionador. */
  onCancel: () => void;
  /** Elemento alternativo para foco quando o acionador original é desmontado após a exclusão. */
  fallbackFocusRef?: RefObject<HTMLElement | null>;
}

/**
 * Diálogo modal acessível de confirmação de exclusão de perfil de raiz de confiança.
 * Contrato inicial; implementação na próxima etapa.
 */
export function TrustRootDeleteDialog(_props: TrustRootDeleteDialogProps) {
  return null;
}
