import './styles/globals.css';

export {
  createEpistemicTauRecord,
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
  isEpistemicTauState,
  isTau,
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
