import { LiveAnnouncerProvider, LocaleProvider } from '@arkhe/ui';
import { act } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { cleanupAll, click, render } from '../../../test/render';
import { PT_BR } from '../../i18n/pt-BR';
import type { VerifyApi } from '../verify-adapter';
import type { OvbVerificationReport } from '../verify-protocol';
import { MAX_TRAVERSAL_DEPTH } from './ovb-directory-intake';

vi.mock('../verify-adapter', () => ({
  loadVerify: vi.fn(),
}));

import { OvbVerifierPanel } from './OvbVerifierPanel';

function makeOkReport(bundleId: string): OvbVerificationReport {
  return {
    ok: true,
    verdictKind: 'verified',
    passedPhases: 10,
    totalPhases: 10,
    passedChecks: 44,
    totalChecks: 44,
    phases: [],
    metadata: {
      formatVersion: 2,
      bundleId,
      algorithm: 'ML-DSA-65 / BLAKE3',
      mmrRoot: 'a'.repeat(64),
      computedMmrRoot: 'a'.repeat(64),
      wasmDigest: 'b'.repeat(64),
      policyDigest: 'c'.repeat(64),
      receiptCount: 1,
      archiveBytes: 128,
    },
    receipts: [],
    error: null,
  };
}

function makeMockApi(): VerifyApi {
  let seq = 0;
  return {
    verifyAttestation: vi.fn(),
    validateTrustRoot: vi.fn(),
    verifyOvbBundle: vi.fn(async () => {
      seq += 1;
      return makeOkReport(String(seq).padStart(64, 'a'));
    }),
    tamperOvbReceiptByte: vi.fn(async (bytes: Uint8Array) => bytes),
    dispose: vi.fn(),
  };
}

function makeFile(name: string, relativePath?: string, sizeBytes = 64): File {
  const bytes = new Uint8Array(sizeBytes).fill(0x50);
  const file = new File([bytes], name, { type: 'application/octet-stream' });
  if (relativePath !== undefined) {
    Object.defineProperty(file, 'webkitRelativePath', {
      value: relativePath,
      configurable: true,
    });
  }
  return file;
}

interface FakeFileEntry {
  isFile: true;
  isDirectory: false;
  name: string;
  fullPath: string;
  file: (cb: (f: File) => void, err?: (e: unknown) => void) => void;
}

interface FakeDirectoryEntry {
  isFile: false;
  isDirectory: true;
  name: string;
  fullPath: string;
  createReader: () => {
    readEntries: (cb: (entries: FakeEntry[]) => void, err?: (e: unknown) => void) => void;
  };
}

type FakeEntry = FakeFileEntry | FakeDirectoryEntry;

function fileEntry(name: string, fullPath: string, sizeBytes = 64): FakeFileEntry {
  const f = makeFile(name, undefined, sizeBytes);
  return {
    isFile: true,
    isDirectory: false,
    name,
    fullPath,
    file: (cb) => cb(f),
  };
}

function dirEntry(name: string, fullPath: string, children: FakeEntry[]): FakeDirectoryEntry {
  return {
    isFile: false,
    isDirectory: true,
    name,
    fullPath,
    createReader: () => {
      let sent = false;
      return {
        readEntries: (cb) => {
          if (sent) {
            cb([]);
          } else {
            sent = true;
            cb(children);
          }
        },
      };
    },
  };
}

async function flushMicrotasks(): Promise<void> {
  for (let i = 0; i < 6; i += 1) {
    await act(async () => {
      await Promise.resolve();
    });
  }
}

async function renderPanel(api: VerifyApi, directorySelectionSupported?: boolean) {
  const rendered = render(
    <LocaleProvider>
      <LiveAnnouncerProvider>
        <OvbVerifierPanel
          wasm={{ kind: 'ready', api }}
          directorySelectionSupported={directorySelectionSupported}
        />
      </LiveAnnouncerProvider>
    </LocaleProvider>,
  );
  await flushMicrotasks();
  vi.mocked(api.verifyOvbBundle).mockClear();
  return rendered;
}

describe('OvbVerifierPanel folder intake and directory selection', () => {
  afterEach(() => {
    cleanupAll();
  });

  it('renders Select folder trigger when directorySelectionSupported is true and hides it when false', async () => {
    const api = makeMockApi();

    const supported = await renderPanel(api, true);
    expect(supported.container.querySelector('[data-testid="btn-select-folder"]')).not.toBeNull();
    const folderInput = supported.container.querySelector<HTMLInputElement>(
      '[data-testid="ovb-folder-input"]',
    );
    expect(folderInput).not.toBeNull();
    expect(folderInput?.hasAttribute('webkitdirectory')).toBe(true);
    cleanupAll();

    const unsupported = await renderPanel(api, false);
    expect(unsupported.container.querySelector('[data-testid="btn-select-folder"]')).toBeNull();
    expect(unsupported.container.querySelector('[data-testid="ovb-folder-input"]')).toBeNull();
  });

  it('enqueues .ovb bundles with normalized relative paths via Select folder and shows ignored non-.ovb notice', async () => {
    const api = makeMockApi();
    const { container } = await renderPanel(api, true);

    const folderInput = container.querySelector<HTMLInputElement>(
      '[data-testid="ovb-folder-input"]',
    );
    expect(folderInput).not.toBeNull();

    const files = [
      makeFile('alpha.ovb', 'audits/q1/alpha.ovb'),
      makeFile('notes.txt', 'audits/q1/notes.txt'),
      makeFile('beta.ovb', 'audits/q2/beta.ovb'),
    ];
    Object.defineProperty(folderInput, 'files', {
      value: files,
      configurable: true,
    });

    await act(async () => {
      folderInput?.dispatchEvent(new Event('change', { bubbles: true }));
    });
    await flushMicrotasks();

    expect(api.verifyOvbBundle).toHaveBeenCalledTimes(2);

    const historyText =
      container.querySelector('[data-testid="ovb-session-history"]')?.textContent ?? '';
    expect(historyText).toContain('audits/q1/alpha.ovb');
    expect(historyText).toContain('audits/q2/beta.ovb');

    const notice = container.querySelector('[data-testid="ovb-folder-intake-notice"]');
    expect(notice).not.toBeNull();
    expect(notice?.textContent).toContain(PT_BR.app.ovb.batch.folderIntakeLoaded(2, 'audits'));
    expect(notice?.textContent).toContain(PT_BR.app.ovb.batch.folderIntakeIgnored(1));

    const dismissBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-dismiss-folder-intake-notice"]',
    );
    expect(dismissBtn).not.toBeNull();
    if (dismissBtn) click(dismissBtn);
    expect(container.querySelector('[data-testid="ovb-folder-intake-notice"]')).toBeNull();
  });

  it('traverses dropped folder trees via webkitGetAsEntry and preserves relative paths', async () => {
    const api = makeMockApi();
    const { container } = await renderPanel(api, true);

    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');
    expect(dropzone).not.toBeNull();

    const rootDir = dirEntry('audits', '/audits', [
      dirEntry('q1', '/audits/q1', [
        fileEntry('one.ovb', '/audits/q1/one.ovb'),
        fileEntry('README.md', '/audits/q1/README.md'),
      ]),
      fileEntry('two.ovb', '/audits/two.ovb'),
    ]);

    const dropEvent = new Event('drop', { bubbles: true, cancelable: true });
    Object.defineProperty(dropEvent, 'dataTransfer', {
      value: {
        items: [{ webkitGetAsEntry: () => rootDir }],
        files: [],
      },
    });

    await act(async () => {
      dropzone?.dispatchEvent(dropEvent);
    });
    await flushMicrotasks();

    expect(api.verifyOvbBundle).toHaveBeenCalledTimes(2);
    const historyText =
      container.querySelector('[data-testid="ovb-session-history"]')?.textContent ?? '';
    expect(historyText).toContain('audits/q1/one.ovb');
    expect(historyText).toContain('audits/two.ovb');

    const notice = container.querySelector('[data-testid="ovb-folder-intake-notice"]');
    expect(notice).not.toBeNull();
    expect(notice?.textContent).toContain(PT_BR.app.ovb.batch.folderIntakeLoaded(2, 'audits'));
    expect(notice?.textContent).toContain(PT_BR.app.ovb.batch.folderIntakeIgnored(1));
  });

  it('reports depth truncation when a dropped folder exceeds MAX_TRAVERSAL_DEPTH', async () => {
    const api = makeMockApi();
    const { container } = await renderPanel(api, true);
    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');

    // Build nested folders exceeding MAX_TRAVERSAL_DEPTH (8)
    let current: FakeEntry = fileEntry('too-deep.ovb', '/root/deep/too-deep.ovb');
    for (let depth = MAX_TRAVERSAL_DEPTH + 1; depth >= 1; depth -= 1) {
      current = dirEntry(`d${depth}`, `/d${depth}`, [current]);
    }
    const rootDir = dirEntry('root', '/root', [fileEntry('top.ovb', '/root/top.ovb'), current]);

    const dropEvent = new Event('drop', { bubbles: true, cancelable: true });
    Object.defineProperty(dropEvent, 'dataTransfer', {
      value: {
        items: [{ webkitGetAsEntry: () => rootDir }],
        files: [],
      },
    });

    await act(async () => {
      dropzone?.dispatchEvent(dropEvent);
    });
    await flushMicrotasks();

    expect(api.verifyOvbBundle).toHaveBeenCalledTimes(1);
    const notice = container.querySelector('[data-testid="ovb-folder-intake-notice"]');
    expect(notice).not.toBeNull();
    expect(notice?.textContent).toContain(
      PT_BR.app.ovb.batch.folderIntakeTruncatedDepth(MAX_TRAVERSAL_DEPTH),
    );
  });

  it('shows empty folder notice when dropped directory contains no .ovb files', async () => {
    const api = makeMockApi();
    const { container } = await renderPanel(api, true);
    const dropzone = container.querySelector<HTMLElement>('[data-testid="ovb-dropzone"]');

    const emptyDir = dirEntry('docs', '/docs', [fileEntry('notes.txt', '/docs/notes.txt')]);

    const dropEvent = new Event('drop', { bubbles: true, cancelable: true });
    Object.defineProperty(dropEvent, 'dataTransfer', {
      value: {
        items: [{ webkitGetAsEntry: () => emptyDir }],
        files: [],
      },
    });

    await act(async () => {
      dropzone?.dispatchEvent(dropEvent);
    });
    await flushMicrotasks();

    expect(api.verifyOvbBundle).not.toHaveBeenCalled();
    const notice = container.querySelector('[data-testid="ovb-folder-intake-notice"]');
    expect(notice).not.toBeNull();
    expect(notice?.textContent).toContain(PT_BR.app.ovb.batch.folderIntakeEmpty('docs'));
  });
});
