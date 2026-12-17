import { useCallback, useState } from 'react';

export interface VerdictInputSnapshot {
  attestationJson: string;
  trustRootJson: string;
}

interface UseVerdictStalenessOptions {
  /** Whether a verification verdict/report currently exists to compare against. */
  hasVerdict: boolean;
  /** Current attestation JSON input. */
  attestationJson: string;
  /** Current active trust root JSON input. */
  trustRootJson: string;
  /**
   * Optional externally stored snapshot (e.g., per-model snapshot in `GgufSessionModel`).
   * When omitted, the hook manages snapshot state internally via `recordVerifiedInputs` and `clearSnapshot`.
   */
  verifiedSnapshot?: VerdictInputSnapshot | null;
}

interface UseVerdictStalenessResult {
  isStale: boolean;
  snapshot: VerdictInputSnapshot | null;
  recordVerifiedInputs: (snapshot: VerdictInputSnapshot) => void;
  clearSnapshot: () => void;
}

/**
 * Pure snapshot comparison shared between `useVerdictStaleness` and multi-row
 * model lists so sidebar badges and detail cards always agree on staleness.
 */
export function isVerdictSnapshotStale(
  hasVerdict: boolean,
  snapshot: VerdictInputSnapshot | null | undefined,
  current: VerdictInputSnapshot,
): boolean {
  return (
    hasVerdict &&
    snapshot !== null &&
    snapshot !== undefined &&
    (snapshot.attestationJson !== current.attestationJson ||
      snapshot.trustRootJson !== current.trustRootJson)
  );
}

/**
 * Tracks whether a previously computed attestation verdict has drifted from the
 * currently active attestation JSON or trust root JSON.
 */
export function useVerdictStaleness({
  hasVerdict,
  attestationJson,
  trustRootJson,
  verifiedSnapshot,
}: UseVerdictStalenessOptions): UseVerdictStalenessResult {
  const [internalSnapshot, setInternalSnapshot] = useState<VerdictInputSnapshot | null>(null);

  const recordVerifiedInputs = useCallback((nextSnapshot: VerdictInputSnapshot) => {
    setInternalSnapshot(nextSnapshot);
  }, []);

  const clearSnapshot = useCallback(() => {
    setInternalSnapshot(null);
  }, []);

  const snapshot = verifiedSnapshot !== undefined ? verifiedSnapshot : internalSnapshot;
  const isStale = isVerdictSnapshotStale(hasVerdict, snapshot, {
    attestationJson,
    trustRootJson,
  });

  return {
    isStale,
    snapshot,
    recordVerifiedInputs,
    clearSnapshot,
  };
}
