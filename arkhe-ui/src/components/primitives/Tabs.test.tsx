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

function StatefulSecondPanel({ onMount }: { onMount: () => void }) {
  const [draft, setDraft] = useState('inicial');
  const [mountedOnce] = useState(() => {
    onMount();
    return true;
  });
  return (
    <div data-testid="second-panel-content" data-mounted={String(mountedOnce)}>
      <input
        aria-label="Campo da segunda aba"
        value={draft}
        onChange={(event) => setDraft(event.target.value)}
      />
    </div>
  );
}

function LazyTabsHarness({ onSecondMount }: { onSecondMount: () => void }) {
  const [value, setValue] = useState<'one' | 'two'>('one');
  return (
    <Tabs value={value} onValueChange={setValue} idPrefix="lazy">
      <TabList aria-label="Abas sob demanda">
        <Tab value="one" data-testid="lazy-tab-one">
          Primeira
        </Tab>
        <Tab value="two" data-testid="lazy-tab-two">
          Segunda
        </Tab>
      </TabList>
      <TabPanel value="one" mountOnFirstVisit data-testid="lazy-panel-one">
        <div data-testid="first-panel-content">Conteúdo 1</div>
      </TabPanel>
      <TabPanel value="two" mountOnFirstVisit data-testid="lazy-panel-two">
        <StatefulSecondPanel onMount={onSecondMount} />
      </TabPanel>
    </Tabs>
  );
}

function DefaultTabsHarness() {
  const [value, setValue] = useState<'one' | 'two'>('one');
  return (
    <Tabs value={value} onValueChange={setValue} idPrefix="default-mounted">
      <TabList aria-label="Abas padrão">
        <Tab value="one" data-testid="default-tab-one">
          Primeira
        </Tab>
        <Tab value="two" data-testid="default-tab-two">
          Segunda
        </Tab>
      </TabList>
      <TabPanel value="one" data-testid="default-panel-one">
        Conteúdo 1
      </TabPanel>
      <TabPanel value="two" data-testid="default-panel-two">
        Conteúdo 2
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

  it('defers child mounting until first visit and keeps children mounted afterward when mountOnFirstVisit is true', async () => {
    let secondPanelMounts = 0;

    const { container } = render(
      <LazyTabsHarness
        onSecondMount={() => {
          secondPanelMounts += 1;
        }}
      />,
    );

    const panelOne = container.querySelector<HTMLDivElement>('[data-testid="lazy-panel-one"]');
    const panelTwo = container.querySelector<HTMLDivElement>('[data-testid="lazy-panel-two"]');
    const tabOne = container.querySelector<HTMLButtonElement>('[data-testid="lazy-tab-one"]');
    const tabTwo = container.querySelector<HTMLButtonElement>('[data-testid="lazy-tab-two"]');

    expect(panelOne).not.toBeNull();
    expect(panelTwo).not.toBeNull();
    expect(panelOne?.hidden).toBe(false);
    expect(panelTwo?.hidden).toBe(true);
    expect(tabTwo?.getAttribute('aria-controls')).toBe('lazy-panel-two');
    expect(panelTwo?.id).toBe('lazy-panel-two');

    // Before first visit, panelTwo exists in DOM for aria-controls but its children have not mounted.
    expect(secondPanelMounts).toBe(0);
    expect(container.querySelector('[data-testid="second-panel-content"]')).toBeNull();

    // First visit mounts children once.
    click(tabTwo as HTMLElement);
    expect(panelTwo?.hidden).toBe(false);
    expect(secondPanelMounts).toBe(1);
    const input = panelTwo?.querySelector<HTMLInputElement>('input');
    expect(input).not.toBeNull();

    const valueSetter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
    act(() => {
      valueSetter?.call(input, 'editado');
      input?.dispatchEvent(new Event('input', { bubbles: true }));
    });
    expect(input?.value).toBe('editado');

    // Switching away keeps children mounted and preserves state; returning does not remount.
    click(tabOne as HTMLElement);
    expect(panelTwo?.hidden).toBe(true);
    expect(container.querySelector('[data-testid="second-panel-content"]')).not.toBeNull();

    click(tabTwo as HTMLElement);
    expect(secondPanelMounts).toBe(1);
    expect(panelTwo?.querySelector<HTMLInputElement>('input')?.value).toBe('editado');

    const results = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['aria-valid-attr', 'aria-valid-attr-value', 'aria-required-children'],
      },
    });
    expect(results.violations).toEqual([]);
  });

  it('defaults keepMounted to true so inactive panels stay hidden in the DOM for valid aria-controls', async () => {
    const { container } = render(<DefaultTabsHarness />);
    const tabTwo = container.querySelector<HTMLButtonElement>('[data-testid="default-tab-two"]');
    const panelOne = container.querySelector<HTMLDivElement>('[data-testid="default-panel-one"]');
    const panelTwo = container.querySelector<HTMLDivElement>('[data-testid="default-panel-two"]');

    expect(panelOne).not.toBeNull();
    expect(panelTwo).not.toBeNull();
    expect(panelOne?.hidden).toBe(false);
    expect(panelTwo?.hidden).toBe(true);
    expect(tabTwo?.getAttribute('aria-controls')).toBe('default-mounted-panel-two');
    expect(panelTwo?.id).toBe('default-mounted-panel-two');

    const results = await axe.run(container, {
      runOnly: {
        type: 'rule',
        values: ['aria-valid-attr', 'aria-valid-attr-value', 'aria-required-children'],
      },
    });
    expect(results.violations).toEqual([]);
  });
});
