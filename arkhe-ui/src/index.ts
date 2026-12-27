import './styles/globals.css';

export {
  CANONICAL_TAU_LABELS,
  type CanonicalTauLabel,
  createEpistemicTauRecord,
  EPISTEMIC_STATE_TO_CANONICAL_TAU,
  EPISTEMIC_TAU_DESCRIPTORS_PT_BR,
  EPISTEMIC_TAU_LABELS_PT_BR,
  EPISTEMIC_TAU_STATES,
  EpistemicTauBadge,
  type EpistemicTauBadgeProps,
  type EpistemicTauBadgeTone,
  type EpistemicTauDescriptor,
  type EpistemicTauLiveRegionProps,
  type EpistemicTauPillClass,
  type EpistemicTauProvenance,
  type EpistemicTauRecord,
  type EpistemicTauState,
  isCanonicalTauLabel,
  isEpistemicTauState,
  isTau,
  mapEpistemicStateToCanonicalTau,
  resolveEpistemicTauDescriptor,
  TAU,
  type Tau,
  TauBadge,
} from './cockpit';
export * from './components/primitives';
export * from './components/shell';
export * from './i18n';
export { cn } from './lib/cn';
export * from './surfaces';
export * from './tokens/craft';
