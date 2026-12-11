import type { Meta, StoryObj } from '@storybook/react';

import { Textarea } from './Textarea';

const meta = {
  title: 'Primitivos/Textarea',
  component: Textarea,
  parameters: { layout: 'centered' },
  argTypes: {
    variant: { control: 'select', options: ['default', 'strong'] },
    size: { control: 'select', options: ['sm', 'md', 'lg'] },
    monospace: { control: 'boolean' },
  },
  args: {
    'aria-label': 'Conteúdo JSON',
    placeholder: '{"payload_b64":"…"}',
  },
} satisfies Meta<typeof Textarea>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Strong: Story = { args: { variant: 'strong' } };

export const Monospace: Story = {
  args: {
    monospace: true,
    rows: 5,
    defaultValue: '{\n  "payload_b64": "YXJ0aWZhY3QtMg==",\n  "quorum_threshold": 2\n}',
  },
};

export const Invalid: Story = {
  args: { 'aria-invalid': 'true', defaultValue: '{ json malformado' },
};

export const Disabled: Story = {
  args: { disabled: true, defaultValue: 'conteúdo bloqueado' },
};

export const ComRotuloVisivel: Story = {
  render: () => (
    <div className="flex w-96 flex-col gap-1.5">
      <label htmlFor="arkhe-json" className="text-sm font-medium text-fg">
        Atestação (JSON)
      </label>
      <Textarea
        id="arkhe-json"
        monospace
        rows={4}
        placeholder='{"payload_b64":"…","merkle_root_hex":"…"}'
        defaultValue=""
      />
    </div>
  ),
};

export const TodosOsTamanhos: Story = {
  render: () => (
    <div className="flex w-96 flex-col gap-3">
      <Textarea size="sm" aria-label="Pequeno" placeholder="pequeno" />
      <Textarea size="md" aria-label="Médio" placeholder="médio" />
      <Textarea size="lg" aria-label="Grande" placeholder="grande" />
    </div>
  ),
};
