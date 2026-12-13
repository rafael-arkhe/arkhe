import type { Meta, StoryObj } from '@storybook/react';

import { Select } from './Select';

const meta = {
  title: 'Primitivos/Select',
  component: Select,
  parameters: { layout: 'centered' },
  argTypes: {
    variant: { control: 'select', options: ['default', 'strong'] },
    size: { control: 'select', options: ['sm', 'md', 'lg'] },
  },
  args: {
    'aria-label': 'Perfil de Trust Root',
    defaultValue: 'prod',
  },
  render: (args) => (
    <Select {...args}>
      <option value="prod">Arkhe Production</option>
      <option value="staging">Arkhe Staging</option>
      <option value="custom">Custom Organization</option>
    </Select>
  ),
} satisfies Meta<typeof Select>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const Strong: Story = { args: { variant: 'strong' } };

export const Invalid: Story = { args: { 'aria-invalid': 'true' } };

export const Disabled: Story = { args: { disabled: true } };

export const TodosOsTamanhos: Story = {
  render: () => (
    <div className="flex w-72 flex-col gap-3">
      <Select size="sm" aria-label="Pequeno" defaultValue="prod">
        <option value="prod">Pequeno — Production</option>
      </Select>
      <Select size="md" aria-label="Médio" defaultValue="prod">
        <option value="prod">Médio — Production</option>
      </Select>
      <Select size="lg" aria-label="Grande" defaultValue="prod">
        <option value="prod">Grande — Production</option>
      </Select>
    </div>
  ),
};
