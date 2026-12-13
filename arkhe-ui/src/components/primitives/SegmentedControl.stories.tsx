import type { Meta, StoryObj } from '@storybook/react';
import { useState } from 'react';

import { SegmentedControl, SegmentedControlItem } from './SegmentedControl';

const meta = {
  title: 'Primitivos/SegmentedControl',
  component: SegmentedControl,
  parameters: { layout: 'centered' },
} satisfies Meta<typeof SegmentedControl>;

export default meta;
type Story = StoryObj<typeof meta>;

export const Interactive: Story = {
  render: () => {
    const [filter, setFilter] = useState<'all' | 'passed' | 'failed'>('all');
    return (
      <SegmentedControl aria-label="Filtrar recibos">
        <SegmentedControlItem pressed={filter === 'all'} onClick={() => setFilter('all')}>
          Todos (12)
        </SegmentedControlItem>
        <SegmentedControlItem pressed={filter === 'passed'} onClick={() => setFilter('passed')}>
          Aprovados (10)
        </SegmentedControlItem>
        <SegmentedControlItem pressed={filter === 'failed'} onClick={() => setFilter('failed')}>
          Falhos (2)
        </SegmentedControlItem>
      </SegmentedControl>
    );
  },
};

export const WithDisabledItem: Story = {
  render: () => (
    <SegmentedControl aria-label="Filtrar fases">
      <SegmentedControlItem pressed>Todas (10)</SegmentedControlItem>
      <SegmentedControlItem pressed={false} disabled>
        Com falha (0)
      </SegmentedControlItem>
    </SegmentedControl>
  ),
};
