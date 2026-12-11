import type { Meta, StoryObj } from '@storybook/react';

import { Textarea } from './Textarea';

const meta = {
  title: 'Primitivos/Textarea',
  component: Textarea,
  parameters: { layout: 'centered' },
  argTypes: {
    variant: { control: 'select', options: ['default', 'strong'] },
    size: { control: 'select', options: ['sm', 'md', 'lg'] },
  },
  // `aria-label` garante nome acessível nas stories (o Textarea não o inventa).
  args: { 'aria-label': 'Payload JSON', placeholder: '{\n  "payload_b64": "…"\n}' },
} satisfies Meta<typeof Textarea>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Strong: Story = { args: { variant: 'strong' } };

export const Invalid: Story = {
  args: { 'aria-invalid': 'true', defaultValue: '{ json inválido' },
};

export const Disabled: Story = {
  args: { disabled: true, defaultValue: 'conteúdo só de leitura' },
};

export const ComRotuloVisivel: Story = {
  render: () => (
    <div className="flex w-80 flex-col gap-1.5">
      <label htmlFor="arkhe-json" className="text-sm font-medium text-fg">
        Atestação (JSON)
      </label>
      <Textarea id="arkhe-json" placeholder='{"payload_b64":"…"}' defaultValue="" />
    </div>
  ),
};

export const TodosOsTamanhos: Story = {
  render: () => (
    <div className="flex w-80 flex-col gap-3">
      <Textarea size="sm" rows={2} aria-label="Pequeno" placeholder="pequeno" />
      <Textarea size="md" rows={3} aria-label="Médio" placeholder="médio" />
      <Textarea size="lg" rows={4} aria-label="Grande" placeholder="grande" />
    </div>
  ),
};
