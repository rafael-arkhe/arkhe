import axe from 'axe-core';
import { act, useState } from 'react';
import { afterEach, describe, expect, it } from 'vitest';

import { cleanupAll, click, render } from '../../../test/render';
import { Tab, TabList, TabPanel, Tabs } from './Tabs';

function pressKey(el: Element, key: string): void {
  act(() => {
    el.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true }));
  });
}

function TabsHarness({ disableMiddle = false, keepMounted = false }) {
  const [value, setValue] = useState<'one' | 'two' | 'three'>('one');
  return (
    <Tabs value={value} onValueChange={setValue} idPrefix="demo">
      <TabList aria-label="Abas de demonstração">
        <Tab value="one" data-testid="tab-one">
          Primeira
        </Tab>
        <Tab value="two" disabled={disableMiddle} data-testid="tab-two">
          Segunda
        </Tab>
        <Tab value="three" data-testid="tab-three">
          Terceira
        </Tab>
      </TabList>
      <TabPanel value="one" keepMounted={keepMounted} data-testid="panel-one">
        Conteúdo 1
      </TabPanel>
      <TabPanel value="two" keepMounted={keepMounted} data-testid="panel-two">
        Conteúdo 2
      </TabPanel>
      <TabPanel value="three" keepMounted={keepMounted} data-testid="panel-three">
        Conteúdo 3
      </TabPanel>
    </Tabs>
  );
}

afterEach(() => {
  cleanupAll();
});

describe('Tabs primitive', () => {
  it('links id, aria-controls, aria-labelledby, aria-selected, and roving tabIndex', async () => {
    const { container } = render(<TabsHarness keepMounted />);

    const tabOne = container.querySelector<HTMLButtonElement>('[data-testid="tab-one"]');
    const tabTwo = container.querySelector<HTMLButtonElement>('[data-testid="tab-two"]');
    const tabThree = container.querySelector<HTMLButtonElement>('[data-testid="tab-three"]');
    const panelOne = container.querySelector<HTMLDivElement>('[data-testid="panel-one"]');
    const panelTwo = container.querySelector<HTMLDivElement>('[data-testid="panel-two"]');

    if (!tabOne || !tabTwo || !tabThree || !panelOne || !panelTwo) {
      throw new Error('Expected tabs and panels to render');
    }

    expect(tabOne.id).toBe('demo-tab-one');
    expect(tabOne.getAttribute('aria-controls')).toBe('demo-panel-one');
    expect(tabOne.getAttribute('aria-selected')).toBe('true');
    expect(tabOne.tabIndex).toBe(0);

    expect(tabTwo.id).toBe('demo-tab-two');
    expect(tabTwo.getAttribute('aria-controls')).toBe('demo-panel-two');
    expect(tabTwo.getAttribute('aria-selected')).toBe('false');
    expect(tabTwo.tabIndex).toBe(-1);

    expect(tabThree.tabIndex).toBe(-1);

    expect(panelOne.id).toBe('demo-panel-one');
    expect(panelOne.getAttribute('aria-labelledby')).toBe('demo-tab-one');
    expect(panelOne.hidden).toBe(false);

    expect(panelTwo.id).toBe('demo-panel-two');
    expect(panelTwo.getAttribute('aria-labelledby')).toBe('demo-tab-two');
    expect(panelTwo.hidden).toBe(true);

    click(tabTwo);
    expect(tabOne.getAttribute('aria-selected')).toBe('false');
    expect(tabOne.tabIndex).toBe(-1);
    expect(tabTwo.getAttribute('aria-selected')).toBe('true');
    expect(tabTwo.tabIndex).toBe(0);
    expect(panelOne.hidden).toBe(true);
    expect(panelTwo.hidden).toBe(false);

    const results = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['aria-valid-attr', 'aria-valid-attr-value', 'aria-required-children'],
      },
    });
    expect(results.violations).toEqual([]);
  });

  it('navigates with ArrowRight, ArrowLeft, Home, and End while skipping disabled tabs', () => {
    const { container } = render(<TabsHarness disableMiddle />);

    const tabOne = container.querySelector<HTMLButtonElement>('[data-testid="tab-one"]');
    const tabTwo = container.querySelector<HTMLButtonElement>('[data-testid="tab-two"]');
    const tabThree = container.querySelector<HTMLButtonElement>('[data-testid="tab-three"]');

    if (!tabOne || !tabTwo || !tabThree) {
      throw new Error('Expected tabs to render');
    }

    expect(tabTwo.disabled).toBe(true);
    tabOne.focus();
    expect(document.activeElement).toBe(tabOne);

    // ArrowRight skips disabled tab-two and lands on tab-three
    pressKey(tabOne, 'ArrowRight');
    expect(document.activeElement).toBe(tabThree);
    expect(tabThree.getAttribute('aria-selected')).toBe('true');
    expect(tabThree.tabIndex).toBe(0);
    expect(container.querySelector('[data-testid="panel-three"]')).not.toBeNull();
    expect(container.querySelector('[data-testid="panel-one"]')).toBeNull();

    // ArrowRight wraps back to tab-one
    pressKey(tabThree, 'ArrowRight');
    expect(document.activeElement).toBe(tabOne);
    expect(tabOne.getAttribute('aria-selected')).toBe('true');

    // ArrowLeft wraps to tab-three, skipping disabled tab-two
    pressKey(tabOne, 'ArrowLeft');
    expect(document.activeElement).toBe(tabThree);

    // Home jumps to first enabled tab
    pressKey(tabThree, 'Home');
    expect(document.activeElement).toBe(tabOne);

    // End jumps to last enabled tab
    pressKey(tabOne, 'End');
    expect(document.activeElement).toBe(tabThree);
  });
});
