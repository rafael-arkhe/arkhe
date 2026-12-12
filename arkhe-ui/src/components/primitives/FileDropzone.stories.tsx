import type { Meta, StoryObj } from '@storybook/react';

import { FileDropzone } from './FileDropzone';

const meta = {
  title: 'Primitivos/FileDropzone',
  component: FileDropzone,
  parameters: { layout: 'centered' },
  argTypes: {
    size: { control: 'select', options: ['compact', 'sm', 'md', 'lg'] },
    disabled: { control: 'boolean' },
    invalid: { control: 'boolean' },
    multiple: { control: 'boolean' },
  },
  args: {
    label: 'Arraste os ficheiros de atestação e trust root (.json) ou selecione do computador',
    description: 'Classificação automática de atestação e trust root · Máx. 5 MB por ficheiro',
    buttonLabel: 'Selecionar ficheiros',
    accept: '.json,application/json',
    onFilesSelected: () => {},
  },
  decorators: [
    (Story) => (
      <div className="w-[580px] max-w-full">
        <Story />
      </div>
    ),
  ],
} satisfies Meta<typeof FileDropzone>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Default: Story = {};

export const ComAnuncioDeEstado: Story = {
  args: {
    statusAnnouncement: 'attestation.json carregado como Atestação.',
  },
};

export const Invalido: Story = {
  args: {
    invalid: true,
    errorAnnouncement:
      'Os pacotes .ovb ainda não são suportados no verificador do navegador. Carregue os ficheiros .json.',
  },
};

export const Disabled: Story = {
  args: {
    disabled: true,
  },
};

export const Compacto: Story = {
  args: {
    size: 'compact',
  },
};
