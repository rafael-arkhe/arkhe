import { DigestField } from '@arkhe/ui';
import { Check, Copy } from 'lucide-react';

import type { MessageCatalog } from '../i18n/types';
import type { OvbMetadata } from './verify-protocol';

export interface OvbMetadataCardProps {
  metadata: OvbMetadata | null;
  copiedKey: string | null;
  catalog: MessageCatalog;
  formatBundleSize: (bytes: number) => string;
  onCopy: (key: string, value: string, label: string) => void;
  onOpenTamperLab?: () => void;
  /** Whether digest fields start expanded. Defaults to false. */
  defaultRevealed?: boolean;
  /** Optional prefix for digest copy button test IDs. Defaults to 'btn-copy-'. */
  copyButtonTestIdPrefix?: string;
}

type DigestFieldKey =
  | 'bundleId'
  | 'mmrRoot'
  | 'computedMmrRoot'
  | 'wasmDigest'
  | 'policyDigest'
  | 'signerKeyFingerprint'
  | 'signerPublicKey';

export function OvbMetadataCard({
  metadata,
  copiedKey,
  catalog,
  formatBundleSize,
  onCopy,
  onOpenTamperLab,
  defaultRevealed = false,
  copyButtonTestIdPrefix = 'btn-copy-',
}: OvbMetadataCardProps) {
  const mmrMismatch = Boolean(
    metadata?.mmrRoot && metadata?.computedMmrRoot && metadata.mmrRoot !== metadata.computedMmrRoot,
  );

  const renderDigestRow = (opts: {
    fieldKey: DigestFieldKey;
    label: string;
    value: string | null;
    prefix: string;
    testId: string;
    mismatch?: boolean;
  }) => {
    const { fieldKey, label, value, prefix, testId, mismatch = false } = opts;
    const copyId = `meta-${fieldKey}`;

    return (
      <div
        className={`ovb-meta-list__row ovb-meta-list__row--stacked ${
          mismatch ? 'ovb-meta-list__row--mismatch' : ''
        }`}
        data-mismatch={mismatch ? 'true' : undefined}
      >
        <dt className={`ovb-meta-list__label ${mismatch ? 'ovb-mono-code--danger' : ''}`}>
          {label}
          {mismatch ? ` (${catalog.app.ovb.metadataComputedMmrMismatch})` : ''}
        </dt>
        <dd>
          <DigestField
            value={value}
            label={label}
            layout="stacked"
            prefix={prefix}
            defaultRevealed={defaultRevealed}
            mismatch={mismatch}
            catalog={catalog}
            valueTestId={testId}
            revealButtonTestId={`btn-reveal-${fieldKey}`}
            copyButtonTestId={`${copyButtonTestIdPrefix}${fieldKey}`}
            onCopied={(copiedValue) => onCopy(copyId, copiedValue, label)}
          />
        </dd>
      </div>
    );
  };

  const algorithmValue = metadata?.algorithm ?? 'ML-DSA-65 / BLAKE3';
  const formatVersionValue =
    metadata?.formatVersion !== null && metadata?.formatVersion !== undefined
      ? `v${metadata.formatVersion}`
      : '—';
  const receiptCountValue =
    metadata?.receiptCount !== null && metadata?.receiptCount !== undefined
      ? String(metadata.receiptCount)
      : '—';
  const archiveBytesValue =
    metadata?.archiveBytes !== null && metadata?.archiveBytes !== undefined
      ? `${formatBundleSize(metadata.archiveBytes)} (${metadata.archiveBytes} B)`
      : '—';

  return (
    <div className="ovb-card" data-testid="ovb-metadata-card">
      <h2 className="ovb-card__eyebrow">{catalog.app.ovb.metadataTitle}</h2>
      <dl className="ovb-meta-list">
        {renderDigestRow({
          fieldKey: 'bundleId',
          label: catalog.app.ovb.metadataBundleId,
          value: metadata?.bundleId ?? null,
          prefix: 'blake3',
          testId: 'ovb-meta-bundle-id',
        })}

        <div className="ovb-meta-list__row ovb-meta-list__row--stacked">
          <dt className="ovb-meta-list__label">{catalog.app.ovb.metadataAlgorithm}</dt>
          <dd className="ovb-meta-list__value-row">
            <span className="ovb-mono-code" data-testid="ovb-meta-algorithm">
              {algorithmValue}
            </span>
            <div className="ovb-meta-list__actions">
              <button
                type="button"
                className="ovb-icon-btn"
                aria-label={catalog.app.ovb.copyDigestAriaLabel(catalog.app.ovb.metadataAlgorithm)}
                title={catalog.app.ovb.copyDigestAriaLabel(catalog.app.ovb.metadataAlgorithm)}
                data-testid="btn-copy-algorithm"
                onClick={() =>
                  onCopy('meta-algorithm', algorithmValue, catalog.app.ovb.metadataAlgorithm)
                }
              >
                {copiedKey === 'meta-algorithm' ? (
                  <Check size={15} strokeWidth={2} aria-hidden="true" />
                ) : (
                  <Copy size={15} strokeWidth={1.75} aria-hidden="true" />
                )}
              </button>
            </div>
          </dd>
        </div>

        {renderDigestRow({
          fieldKey: 'mmrRoot',
          label: catalog.app.ovb.metadataMmrRoot,
          value: metadata?.mmrRoot ?? null,
          prefix: 'mmr',
          testId: 'ovb-meta-mmr-root',
        })}

        {renderDigestRow({
          fieldKey: 'computedMmrRoot',
          label: catalog.app.ovb.metadataComputedMmrRoot,
          value: metadata?.computedMmrRoot ?? null,
          prefix: 'mmr',
          testId: 'ovb-meta-computed-mmr-root',
          mismatch: mmrMismatch,
        })}

        {renderDigestRow({
          fieldKey: 'wasmDigest',
          label: catalog.app.ovb.metadataWasmDigest,
          value: metadata?.wasmDigest ?? null,
          prefix: 'blake3',
          testId: 'ovb-meta-wasm-digest',
        })}

        {renderDigestRow({
          fieldKey: 'policyDigest',
          label: catalog.app.ovb.metadataPolicyDigest,
          value: metadata?.policyDigest ?? null,
          prefix: 'blake3',
          testId: 'ovb-meta-policy-digest',
        })}

        {metadata?.signerKeyFingerprint &&
          renderDigestRow({
            fieldKey: 'signerKeyFingerprint',
            label: catalog.app.ovb.metadataSignerKeyFingerprint,
            value: metadata.signerKeyFingerprint,
            prefix: 'blake3',
            testId: 'ovb-meta-signer-fingerprint',
          })}

        {metadata?.signerPublicKey &&
          renderDigestRow({
            fieldKey: 'signerPublicKey',
            label: catalog.app.ovb.metadataSignerPublicKey,
            value: metadata.signerPublicKey,
            prefix: 'mldsa65',
            testId: 'ovb-meta-signer-public-key',
          })}

        <div className="ovb-meta-list__row">
          <dt className="ovb-meta-list__label">{catalog.app.ovb.metadataFormatVersion}</dt>
          <dd className="ovb-mono-code" data-testid="ovb-meta-format-version">
            {formatVersionValue}
          </dd>
        </div>

        <div className="ovb-meta-list__row">
          <dt className="ovb-meta-list__label">{catalog.app.ovb.metadataReceiptCount}</dt>
          <dd className="ovb-mono-code" data-testid="ovb-meta-receipt-count">
            {receiptCountValue}
          </dd>
        </div>

        <div className="ovb-meta-list__row">
          <dt className="ovb-meta-list__label">{catalog.app.ovb.metadataArchiveBytes}</dt>
          <dd className="ovb-mono-code" data-testid="ovb-meta-archive-bytes">
            {archiveBytesValue}
          </dd>
        </div>
      </dl>
      {onOpenTamperLab && (
        <div className="ovb-meta-footer">
          <button
            type="button"
            className="ovb-meta-link"
            data-testid="link-open-tamper-lab"
            onClick={onOpenTamperLab}
          >
            {catalog.app.ovb.openTamperLabLink}
          </button>
        </div>
      )}
    </div>
  );
}
