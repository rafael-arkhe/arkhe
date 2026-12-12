import {
  Button,
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
  useDocumentTitle,
} from '@arkhe/ui';
import { Component, type ContextType, type ErrorInfo, type ReactNode } from 'react';
import { LocaleContext } from '../i18n/LocaleProvider';
import { PT_BR } from '../i18n/pt-BR';

export interface ErrorBoundaryProps {
  children: ReactNode;
  onReset?: () => void;
  onReload?: () => void;
}

interface ErrorBoundaryState {
  error: Error | null;
}

function ErrorBoundaryDocumentTitle() {
  useDocumentTitle('error');
  return null;
}

/**
 * Fronteira de erro raiz para a aplicação.
 *
 * Em vez de deixar o usuário em uma tela vazia quando ocorre uma exceção não
 * tratada durante a renderização, apresenta um cartão acessível construído com
 * os primitivos e tokens de `@arkhe/ui`, usando o catálogo do idioma ativo
 * (com fallback seguro para `pt-BR`).
 */
export class ErrorBoundary extends Component<ErrorBoundaryProps, ErrorBoundaryState> {
  static override contextType = LocaleContext;
  declare context: ContextType<typeof LocaleContext>;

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

    const copy = (this.context?.catalog ?? PT_BR).app.errorBoundary;
    const detail =
      typeof error.message === 'string' && error.message.trim() !== ''
        ? error.message.trim()
        : copy.unknownRenderError;

    return (
      <div className="app">
        <ErrorBoundaryDocumentTitle />
        <main className="app__main">
          <Card variant="surface" role="alert" className="app-failure-card">
            <CardHeader>
              <CardTitle as="h1">{copy.title}</CardTitle>
              <CardDescription>{copy.description}</CardDescription>
            </CardHeader>
            <CardContent className="app-failure__body">
              {/* biome-ignore lint/a11y/useSemanticElements: scrollable <pre> keeps region role for axe scrollable-region-focusable */}
              <pre
                className="app-failure__detail"
                // biome-ignore lint/a11y/noNoninteractiveTabindex: scrollable <pre> must be keyboard-focusable
                tabIndex={0}
                role="region"
                aria-label={copy.detailsAriaLabel}
              >
                {detail}
              </pre>
            </CardContent>
            <CardFooter className="app-failure__actions">
              <Button type="button" variant="secondary" onClick={this.handleReset}>
                {copy.retryButton}
              </Button>
              <Button type="button" onClick={this.handleReload}>
                {copy.reloadButton}
              </Button>
            </CardFooter>
          </Card>
        </main>
      </div>
    );
  }
}
