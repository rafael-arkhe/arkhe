import { UpdatesPanel } from './UpdatesPanel';
import { useOptionalUpdatesSession } from './UpdatesSessionProvider';

/**
 * Dedicated Updates workflow view for the Desktop application.
 */
export function UpdatesView() {
  const session = useOptionalUpdatesSession();
  return (
    <div className="ovb-stack" data-testid="updates-view">
      <UpdatesPanel session={session ?? undefined} />
    </div>
  );
}
