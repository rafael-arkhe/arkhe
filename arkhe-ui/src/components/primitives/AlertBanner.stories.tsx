import type { Meta, StoryObj } from '@storybook/react';
import { AlertCircle, AlertTriangle, CheckCircle2, Info } from 'lucide-react';

import { AlertBanner } from './AlertBanner';
import { Button } from './Button';

const meta = {
  title: 'Primitivos/AlertBanner',
  component: AlertBanner,
  parameters: { layout: 'padded' },
  argTypes: {
    tone: { control: 'select', options: ['warning', 'error', 'info', 'success'] },
  },
  args: {
    tone: 'warning',
    title: 'Assinante fora do Trust Root ativo',
    children: (
      <p className="m-0">
        A assinatura criptográfica é válida, mas a chave pública não está autorizada no perfil
        atual.
      </p>
    ),
  },
} satisfies Meta<typeof AlertBanner>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Warning: Story = {
  args: {
    icon: <AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />,
    action: (
      <Button variant="secondary" size="sm">
        Gerir Trust Roots
      </Button>
    ),
  },
};

export const ErrorTone: Story = {
  args: {
    tone: 'error',
    role: 'alert',
    title: 'Falha na verificação criptográfica',
    icon: <AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" />,
    children: <p className="m-0">O digest BLAKE3 do recibo não corresponde ao manifesto.</p>,
  },
};

export const InfoTone: Story = {
  args: {
    tone: 'info',
    title: 'Trust Root alterado',
    icon: <Info size={16} strokeWidth={1.75} aria-hidden="true" />,
    children: <p className="m-0">Reverifique os pacotes anteriores com o novo perfil.</p>,
  },
};

export const SuccessTone: Story = {
  args: {
    tone: 'success',
    title: 'Pacote íntegro',
    icon: <CheckCircle2 size={16} strokeWidth={1.75} aria-hidden="true" />,
    children: <p className="m-0">Todas as 10 fases criptográficas foram aprovadas.</p>,
  },
};

export const TodosOsTons: Story = {
  render: () => (
    <div className="flex max-w-2xl flex-col gap-3">
      <AlertBanner
        tone="warning"
        icon={<AlertTriangle size={16} strokeWidth={1.75} aria-hidden="true" />}
        title="Aviso"
      >
        <p className="m-0">Assinante não consta no Trust Root ativo.</p>
      </AlertBanner>
      <AlertBanner
        tone="error"
        role="alert"
        icon={<AlertCircle size={16} strokeWidth={1.75} aria-hidden="true" />}
        title="Erro"
      >
        <p className="m-0">Falha na verificação de assinatura ML-DSA-65.</p>
      </AlertBanner>
      <AlertBanner
        tone="info"
        icon={<Info size={16} strokeWidth={1.75} aria-hidden="true" />}
        title="Informação"
      >
        <p className="m-0">Os resultados refletem o perfil anterior.</p>
      </AlertBanner>
      <AlertBanner
        tone="success"
        icon={<CheckCircle2 size={16} strokeWidth={1.75} aria-hidden="true" />}
        title="Verificado"
      >
        <p className="m-0">Todas as provas passaram com sucesso.</p>
      </AlertBanner>
    </div>
  ),
};
