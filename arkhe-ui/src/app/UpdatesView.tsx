import { UpdatesPanel } from './UpdatesPanel';

/**
 * Dedicated Updates workflow view for the Desktop application.
 */
export function UpdatesView() {
  return (
    <div className="ovb-stack" data-testid="updates-view">
      <UpdatesPanel />
    </div>
  );
}
