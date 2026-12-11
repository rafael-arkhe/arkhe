import type { Meta, StoryObj } from '@storybook/react';
import * as React from 'react';

import { Badge } from '../primitives/Badge';
import { Button } from '../primitives/Button';
import {
  Card,
  CardContent,
  CardDescription,
  CardFooter,
  CardHeader,
  CardTitle,
} from '../primitives/Card';
import { IconButton } from '../primitives/IconButton';
import { Input } from '../primitives/Input';
import { Chamber } from './Chamber';
import { type NavTabId, SideNav } from './SideNav';
import { TopNav } from './TopNav';

function ShellWorkspace() {
  const [activeTab, setActiveTab] = React.useState<NavTabId>('overview');

  return (
    <div className="flex min-h-screen flex-col bg-surface text-fg">
      <TopNav rootStatus="verified" hitlStatus="pending" />
      <div className="flex min-w-0 flex-1 flex-col lg:flex-row">
        <SideNav
          active={activeTab}
          onSelect={setActiveTab}
          nodeSeal={<span className="font-mono text-xs">{'NODE // ARKHE-01'}</span>}
        />
        <main className="flex min-w-0 flex-1 flex-col gap-4 p-4 lg:p-6">
          <Card>
            <CardHeader>
              <CardTitle>Verificação de Integridade</CardTitle>
              <CardDescription>
                Controlo de foco por teclado e compensação de deslocação sob o cabeçalho fixo.
              </CardDescription>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              <div className="flex flex-col gap-1">
                <label htmlFor="leaf-hash" className="text-sm font-medium text-fg">
                  LEAF_HASH_SHA256
                </label>
                <Input
                  id="leaf-hash"
                  data-testid="shell-input-valid"
                  defaultValue="9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
                />
              </div>
              <div className="flex flex-col gap-1">
                <label htmlFor="merkle-root-invalid" className="text-sm font-medium text-fg">
                  MERKLE_ROOT_ANCHOR (inválido)
                </label>
                <Input
                  id="merkle-root-invalid"
                  data-testid="shell-input-invalid"
                  aria-invalid="true"
                  defaultValue="hash-invalido"
                />
              </div>
            </CardContent>
            <CardFooter className="flex flex-wrap items-center gap-3">
              <Button variant="secondary" data-testid="shell-btn-secondary">
                Limpar
              </Button>
              <Button variant="primary" data-testid="shell-btn-primary">
                Executar Verificação
              </Button>
              <IconButton aria-label="Inspecionar prova" data-testid="shell-icon-btn">
                ◈
              </IconButton>
            </CardFooter>
          </Card>

          {/* Espaçador para validar Shift+Tab com scroll vertical sob o TopNav fixo */}
          <div aria-hidden="true" style={{ height: '900px' }} />

          <Card>
            <CardHeader>
              <CardTitle>Rodapé de Verificação</CardTitle>
              <CardDescription>
                Controlo no fundo da página para testar navegação inversa por teclado.
              </CardDescription>
            </CardHeader>
            <CardFooter>
              <Button variant="secondary" data-testid="shell-btn-bottom">
                Voltar ao topo
              </Button>
            </CardFooter>
          </Card>

          <Card variant="interactive" data-testid="shell-interactive-card">
            <CardHeader>
              <CardTitle>Cartão Interactivo</CardTitle>
              <CardDescription>
                Cartão clicável com contorno nativo focus-within em forced-colors.
              </CardDescription>
            </CardHeader>
            <CardFooter>
              <Button variant="secondary" data-testid="shell-interactive-card-btn">
                Abrir detalhes
              </Button>
            </CardFooter>
          </Card>

          <Chamber
            testId="shell-reflow-chamber"
            heading="TELEMETRIA DE VERIFICAÇÃO CRIPTOGRÁFICA E AUDITORIA CONTÍNUA"
            actions={<Badge status="pending">Aplicação de ambiente de trabalho necessária</Badge>}
          >
            <p className="text-sm text-fg-muted">
              Cabeçalho multilinha e etiqueta de estado com quebra automática em ecrãs estreitos.
            </p>
          </Chamber>
        </main>
      </div>
    </div>
  );
}

const meta = {
  title: 'Shell/Workspace',
  component: ShellWorkspace,
  parameters: { layout: 'fullscreen' },
} satisfies Meta<typeof ShellWorkspace>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};
