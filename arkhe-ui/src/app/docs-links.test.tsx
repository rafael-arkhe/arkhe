import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import axe from 'axe-core';
import { act } from 'react';
import { describe, expect, it, vi } from 'vitest';

import { click, render } from '../../test/render';
import { EN } from '../i18n/en';
import { PT_BR } from '../i18n/pt-BR';
import { PT_PT } from '../i18n/pt-PT';
import {
  ARKHE_REPO_URL,
  DOCS_URLS,
  ERROR_CATEGORY_DOCS_URLS,
  getErrorDocsUrl,
  getOvbDiagnosticDocsUrl,
  OVB_DIAGNOSTIC_DOCS_URLS,
} from './docs-links';
import { mapUpdateError, mapVerificationError, mapWasmLoadError } from './error-mapper';
import { OvbAuditConsole } from './OvbAuditConsole';
import { UpdatesPanel } from './UpdatesPanel';
import { VerifierShell } from './VerifierShell';
import { LegacyAttestationPanel } from './verification/LegacyAttestationPanel';
import type { VerifyApi } from './verify-adapter';
import type { OvbVerificationReport } from './verify-protocol';

vi.mock('./verify-adapter', () => ({
  loadVerify: vi.fn(),
}));

vi.mock('./updater-adapter', () => ({
  updaterRuntimeAvailable: () => true,
  checkForUpdate: vi.fn(async () => ({
    kind: 'failed',
    message: 'wss://relay.primal.net: recv message response timeout',
  })),
  installUpdate: vi.fn(async () => ({
    kind: 'failed',
    message: 'invalid manifest signature',
  })),
}));

async function waitForCondition(predicate: () => boolean, timeoutMs = 3000): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (predicate()) return;
    await act(async () => {
      await new Promise((r) => setTimeout(r, 15));
    });
  }
  throw new Error('Timed out waiting for condition');
}

describe('Centralized docs links across shell, errors, and diagnostics', () => {
  it('renders TopNav Docs link and WASM failure troubleshooting link in VerifierShell', async () => {
    const wasmError = mapWasmLoadError(new Error('Failed to fetch wasm (HTTP 404)'), PT_BR);
    const { container } = render(
      <VerifierShell
        tabs={[{ id: 'ovb', label: 'Verificador Offline' }]}
        activeTab="ovb"
        onTabChange={vi.fn()}
        navAriaLabel="Modos"
        wasm={{ kind: 'failed', error: wasmError }}
        onRetryWasm={vi.fn()}
      >
        <div>Conteúdo</div>
      </VerifierShell>,
    );

    const topNavDocs = container.querySelector<HTMLAnchorElement>(
      '[data-testid="topnav-docs-link"]',
    );
    expect(topNavDocs).not.toBeNull();
    expect(topNavDocs?.getAttribute('href')).toBe(DOCS_URLS.index);
    expect(topNavDocs?.getAttribute('target')).toBe('_blank');
    expect(topNavDocs?.getAttribute('rel')).toBe('noopener noreferrer');
    expect(topNavDocs?.textContent).toContain(PT_BR.shell.topNav.docsLinkLabel);

    const wasmDocsLink = container.querySelector<HTMLAnchorElement>(
      '[data-testid="wasm-error-docs-link"]',
    );
    expect(wasmDocsLink).not.toBeNull();
    expect(wasmDocsLink?.getAttribute('href')).toBe(ERROR_CATEGORY_DOCS_URLS['wasm-fetch-failed']);
    expect(wasmDocsLink?.getAttribute('target')).toBe('_blank');
    expect(wasmDocsLink?.getAttribute('rel')).toBe('noopener noreferrer');
    expect(wasmDocsLink?.textContent).toContain(
      PT_BR.app.technicalDetails.troubleshootingLinkLabel,
    );

    const results = await axe.run(container, {
      runOnly: { type: 'rule', values: ['link-name', 'aria-valid-attr'] },
    });
    expect(results.violations).toEqual([]);
  });

  it('renders troubleshooting link on LegacyAttestationPanel failure card', async () => {
    const verifyAttestation = vi.fn(async () => {
      throw new Error('EOF while parsing JSON at line 1');
    });
    const fakeApi: VerifyApi = {
      verifyAttestation,
      verifyOvbBundle: vi.fn(),
      tamperOvbReceiptByte: vi.fn(),
      validateTrustRoot: vi.fn(),
      dispose: vi.fn(),
    };

    const { container } = render(
      <LegacyAttestationPanel
        wasm={{ kind: 'ready', api: fakeApi }}
        initialAttestationJson="{bad"
        trustRootJson="{}"
        defaultManualEditorOpen
      />,
    );

    const submit = container.querySelector<HTMLButtonElement>('button[type="submit"]');
    expect(submit).not.toBeNull();
    click(submit as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="legacy-error-docs-link"]') !== null,
    );

    const docsLink = container.querySelector<HTMLAnchorElement>(
      '[data-testid="legacy-error-docs-link"]',
    );
    expect(docsLink?.getAttribute('href')).toBe(ERROR_CATEGORY_DOCS_URLS['verify-malformed-json']);
    expect(docsLink?.getAttribute('target')).toBe('_blank');
    expect(docsLink?.getAttribute('rel')).toBe('noopener noreferrer');
  });

  it('renders troubleshooting link on UpdatesPanel check failure card', async () => {
    const { container } = render(<UpdatesPanel />);

    const checkBtn = container.querySelector<HTMLButtonElement>(
      '[data-testid="btn-check-updates"]',
    );
    expect(checkBtn).not.toBeNull();
    click(checkBtn as HTMLElement);

    await waitForCondition(
      () => container.querySelector('[data-testid="check-error-docs-link"]') !== null,
    );

    const docsLink = container.querySelector<HTMLAnchorElement>(
      '[data-testid="check-error-docs-link"]',
    );
    expect(docsLink?.getAttribute('href')).toBe(
      ERROR_CATEGORY_DOCS_URLS['updater-network-timeout'],
    );
    expect(docsLink?.getAttribute('target')).toBe('_blank');
    expect(docsLink?.getAttribute('rel')).toBe('noopener noreferrer');
  });

  it('links failed phase, check, and receipt ovb-diag-code badges in OvbAuditConsole', async () => {
    const report: OvbVerificationReport = {
      ok: false,
      verdictKind: 'integrity_violation',
      passedPhases: 4,
      totalPhases: 5,
      passedChecks: 4,
      totalChecks: 5,
      code: 'OVB_DIGEST_MISMATCH',
      error: 'BLAKE3 digest mismatch on receipts/01.cbor',
      phases: [
        {
          number: 5,
          key: 'file_integrity',
          label: '5. File integrity',
          ok: false,
          passedChecks: 0,
          totalChecks: 1,
          code: 'OVB_DIGEST_MISMATCH',
          params: { path: 'receipts/01.cbor' },
          error: 'BLAKE3 digest mismatch on receipts/01.cbor',
          checks: [
            {
              id: '5.4',
              label: 'BLAKE3 digests of all receipts match',
              ok: false,
              code: 'OVB_DIGEST_MISMATCH',
              params: { path: 'receipts/01.cbor' },
              detail: 'BLAKE3 digest mismatch on receipts/01.cbor',
            },
          ],
        },
      ],
      metadata: {
        formatVersion: 2,
        bundleId: 'abcd1234',
        algorithm: 'ML-DSA-65 / BLAKE3',
        mmrRoot: '1111',
        computedMmrRoot: '2222',
        wasmDigest: null,
        policyDigest: null,
        receiptCount: 1,
        archiveBytes: 1024,
      },
      receipts: [
        {
          index: 0,
          path: 'receipts/01.cbor',
          receiptId: 'AFIR-01',
          blake3Hex: 'bbbb',
          expectedBlake3Hex: 'aaaa',
          ok: false,
          code: 'OVB_FUTURE_UNKNOWN_CODE',
          error: 'Future canonical English diagnostic',
        },
      ],
    };

    const { container } = render(
      <OvbAuditConsole
        report={report}
        bundleName="tampered.ovb"
        verifying={false}
        tamperedReceiptIndex={0}
        disabled={false}
        catalog={EN}
        onSimulateTamper={vi.fn()}
        onRestoreOriginal={vi.fn()}
      />,
    );

    const phaseLink = container.querySelector<HTMLAnchorElement>(
      '[data-testid="ovb-phase-5-code"]',
    );
    expect(phaseLink?.tagName).toBe('A');
    expect(phaseLink?.getAttribute('href')).toBe(OVB_DIAGNOSTIC_DOCS_URLS.OVB_DIGEST_MISMATCH);
    expect(phaseLink?.getAttribute('target')).toBe('_blank');
    expect(phaseLink?.getAttribute('rel')).toBe('noopener noreferrer');

    // Expand Phase 5 to verify check-level diagnostic code link.
    const phaseToggle = container.querySelector<HTMLButtonElement>(
      '[data-testid="ovb-phase-toggle-5"]',
    );
    if (phaseToggle && phaseToggle.getAttribute('aria-expanded') === 'false') {
      click(phaseToggle);
    }
    const checkLink = container.querySelector<HTMLAnchorElement>(
      '[data-testid="ovb-check-5.4"] a.ovb-diag-code--link',
    );
    expect(checkLink?.getAttribute('href')).toBe(OVB_DIAGNOSTIC_DOCS_URLS.OVB_DIGEST_MISMATCH);
    expect(checkLink?.getAttribute('rel')).toBe('noopener noreferrer');

    // Switch to Receipts tab and verify future OVB_* code falls back to top-level OVB spec URL.
    click(container.querySelector('[data-testid="tab-receipts"]') as HTMLElement);
    const receiptLink = container.querySelector<HTMLAnchorElement>(
      '[data-testid="ovb-receipt-row-0"] a.ovb-diag-code--link',
    );
    expect(receiptLink?.getAttribute('href')).toBe(DOCS_URLS.ovbSpec);
    expect(receiptLink?.getAttribute('target')).toBe('_blank');
    expect(receiptLink?.getAttribute('rel')).toBe('noopener noreferrer');

    const results = await axe.run(container, {
      runOnly: { type: 'rule', values: ['link-name', 'aria-valid-attr'] },
    });
    expect(results.violations).toEqual([]);
  });

  it('maintains localized labels across pt-BR, pt-PT, and en and safe fallbacks', () => {
    expect(PT_BR.shell.topNav.docsLinkLabel).toBe('Documentação');
    expect(PT_PT.shell.topNav.docsLinkLabel).toBe('Documentação');
    expect(EN.shell.topNav.docsLinkLabel).toBe('Docs');
    expect(EN.app.technicalDetails.troubleshootingLinkLabel).toBe('Troubleshooting guide');

    expect(mapVerificationError('signature invalid').docsUrl).toBe(
      ERROR_CATEGORY_DOCS_URLS['verify-invalid-signature'],
    );
    expect(mapUpdateError('manifest invalid').docsUrl).toBe(
      ERROR_CATEGORY_DOCS_URLS['updater-invalid-manifest'],
    );
    expect(getErrorDocsUrl('unknown')).toBe(DOCS_URLS.index);
    expect(getOvbDiagnosticDocsUrl('OVB_UNKNOWN_FUTURE')).toBe(DOCS_URLS.ovbSpec);
    expect(getOvbDiagnosticDocsUrl('')).toBe(DOCS_URLS.index);
  });
});

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..', '..');
const BLOB_MAIN_PREFIX = `${ARKHE_REPO_URL}/blob/main/`;

function githubSlug(headingText: string): string {
  return headingText
    .trim()
    .toLowerCase()
    .replace(/`([^`]*)`/g, '$1')
    .replace(/[^\p{L}\p{N}\s_-]/gu, '')
    .replace(/\s+/g, '-');
}

function extractMarkdownAnchors(markdown: string): Set<string> {
  const anchors = new Set<string>();
  const counts = new Map<string, number>();
  let inFence = false;

  for (const line of markdown.split(/\r?\n/)) {
    if (/^\s*(`{3,}|~{3,})/.test(line)) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;

    const match = /^#{1,6}\s+(.+?)\s*#*\s*$/.exec(line);
    if (!match) continue;

    const base = githubSlug(match[1]);
    const seen = counts.get(base) ?? 0;
    counts.set(base, seen + 1);
    anchors.add(seen === 0 ? base : `${base}-${seen}`);
  }

  return anchors;
}

describe('Documentation Markdown anchor integrity', () => {
  const anchorCache = new Map<string, Set<string>>();

  function getDocAnchors(relativePath: string): Set<string> {
    const cached = anchorCache.get(relativePath);
    if (cached) return cached;
    const content = readFileSync(resolve(REPO_ROOT, relativePath), 'utf-8');
    const anchors = extractMarkdownAnchors(content);
    anchorCache.set(relativePath, anchors);
    return anchors;
  }

  function assertValidAnchoredDocUrl(key: string, url: string): void {
    expect(url.startsWith(BLOB_MAIN_PREFIX), `${key} must target ${BLOB_MAIN_PREFIX}`).toBe(true);
    const [relativePath, fragment] = url.slice(BLOB_MAIN_PREFIX.length).split('#');
    expect(relativePath.startsWith('docs/'), `${key} must target a file under docs/`).toBe(true);
    expect(fragment, `${key} must include a non-empty anchor fragment`).toBeTruthy();

    const anchors = getDocAnchors(relativePath);
    expect(
      anchors.has(fragment),
      `Missing anchor #${fragment} in ${relativePath} (referenced by ${key})`,
    ).toBe(true);
  }

  it('resolves every ERROR_CATEGORY_DOCS_URLS anchor to a real heading in docs/', () => {
    const entries = Object.entries(ERROR_CATEGORY_DOCS_URLS);
    expect(entries.length).toBeGreaterThan(0);

    for (const [category, url] of entries) {
      assertValidAnchoredDocUrl(category, url);
      if (category.startsWith('ovb-')) {
        expect(url.startsWith(`${DOCS_URLS.ovbSpec}#`)).toBe(true);
      } else {
        expect(url.startsWith(`${DOCS_URLS.troubleshooting}#`)).toBe(true);
      }
    }
  });

  it('resolves every OVB_DIAGNOSTIC_DOCS_URLS anchor to a real heading in docs/specs/ovb-spec.md', () => {
    const entries = Object.entries(OVB_DIAGNOSTIC_DOCS_URLS);
    expect(entries.length).toBeGreaterThan(0);

    for (const [code, url] of entries) {
      expect(url.startsWith(`${DOCS_URLS.ovbSpec}#`)).toBe(true);
      assertValidAnchoredDocUrl(code, url);
    }
  });
});
