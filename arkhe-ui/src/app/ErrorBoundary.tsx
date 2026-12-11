import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '@arkhe/ui';
import { Component, type ErrorInfo, type ReactNode } from 'react';
import { PT_BR } from '../i18n/pt-BR';

export interface ErrorBoundaryProps {
  children: ReactNode;
  onReset?: () => void;
  onReload?: () => void;
}

interface ErrorBoundaryState {
  error: Error | null;
}

/**
 * Fronteira de erro raiz para a aplicação.
 *
 * Em vez de deixar o utilizador num ecrã escuro vazio quando ocorre uma
 * excepção não apanhada durante a renderização, apresenta um cartão acessível
 * construído com os primitivos e tokens de `@arkhe/ui`, oferecendo acções de
 * recuperação (`Tentar novamente` e `Recarregar aplicação`).
 */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  override state: ErrorBoundaryState = { error: null };

  static getDerivedStateFromError(error: Error): ErrorBoundaryState {
    return { error };
  }

  override componentDidCatch(_error: Error, _info: ErrorInfo): void {
    // O estado de erro já foi capturado em getDerivedStateFromError.
  }

  private handleReset = (): void => {
    this.setState({ error: null });
    this.props.onReset?.();
  };

  private handleReload = (): void => {
    if (this.props.onReload) {
      this.props.onReload();
      return;
    }
    window.location.reload();
  };

  override render(): ReactNode {
    const { error } = this.state;
    if (error === null) {
      return this.props.children;
    }

    const detail =
      typeof error.message === 'string' && error.message.trim() !== ''
        ? error.message.trim()
        : PT_BR.app.errorBoundary.unknownDetail;

    return (
      <div className="app">
        <main className="app__main">
          <Card variant="surface" role="alert" className="app-failure-card">
            <CardHeader>
              <CardTitle as="h2">{PT_BR.app.errorBoundary.title}</CardTitle>
              <CardDescription>{PT_BR.app.errorBoundary.description}</CardDescription>
            </CardHeader>
            <CardContent className="app-failure__body">
              {/* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */}
              <pre
                className="app-failure__detail"
                // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable <pre> must be keyboard-focusable
                tabIndex={0}
                role="region"
                aria-label={PT_BR.app.errorBoundary.detailsAriaLabel}
              >
                {detail}
              </pre>
            </CardContent>
            <CardFooter className="app-failure__actions">
              <Button type="button" variant="secondary" onClick={this.handleReset}>
                {PT_BR.app.errorBoundary.retryButton}
              </Button>
              <Button type="button" onClick={this.handleReload}>
                {PT_BR.app.errorBoundary.reloadButton}
              </Button>
            </CardFooter>
          </Card>
        </main>
      </div>
    );
  }
}
