import {
  Button,
  DiagnosticText,
  DigestField,
  Input,
  ScrollableRegion,
  SegmentedControl,
  SegmentedControlItem,
  Tab,
  TabList,
  TabPanel,
  Tabs,
  useLiveAnnouncer,
} from '@arkhe/ui';
import {
  AlertCircle,
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Copy,
  Download,
  ExternalLink,
  FileCode2,
  FileSpreadsheet,
  Printer,
  RotateCcw,
  Search,
  X,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import type { MessageCatalog } from '../i18n/types';
import { getOvbDiagnosticDocsUrl } from './docs-links';
import tabStyles from './OvbAuditConsoleTabs.module.css';
import { resolveOvbCheckLabel, resolveOvbDiagnostic } from './ovb-diagnostics';
import {
  buildExportFilename,
  downloadTextFile,
  formatCliOvbJson,
  formatOvbSarif,
  formatReceiptsCsv,
  shortenReceiptDigest,
} from './ovb-export';
import { resolveOvbPhaseLabel } from './ovb-phase-label';
import { formatOvbVerdict } from './ovb-verdict';
import type { OvbVerdictKind, OvbVerificationReport } from './verify-protocol';

export type AuditTab = 'phases' | 'receipts' | 'metadata' | 'raw-json';
type PhaseFilter = 'all' | 'failed';
type ReceiptStatusFilter = 'all' | 'passed' | 'failed';
type MmrMatchStatus = 'matched' | 'mismatch' | 'unavailable';
type VerdictTone = 'verified' | 'warning' | 'invalid' | 'policy' | 'error';

interface VerdictPresentation {
  kind: OvbVerdictKind;
  tone: VerdictTone;
  pillText: string;
  title: string;
  description: string;
}

function resolveVerdictPresentation(
  report: OvbVerificationReport,
  catalog: MessageCatalog,
): VerdictPresentation {
  const { passedPhases, totalPhases, passedChecks, totalChecks } = report;
  if (report.ok || report.verdictKind === 'verified') {
    return {
      kind: 'verified',
      tone: 'verified',
      pillText: catalog.app.ovb.verdictPassed(passedPhases, totalPhases, passedChecks, totalChecks),
      title: catalog.app.ovb.verdicts.verified.title,
      description: catalog.app.ovb.verdicts.verified.description,
    };
  }
  if (report.verdictKind === 'untrusted_signer') {
    return {
      kind: 'untrusted_signer',
      tone: 'warning',
      pillText: catalog.app.ovb.verdictUntrustedSigner(
        passedPhases,
        totalPhases,
        passedChecks,
        totalChecks,
      ),
      title: catalog.app.ovb.verdicts.untrusted_signer.title,
      description: catalog.app.ovb.verdicts.untrusted_signer.description,
    };
  }
  if (report.verdictKind === 'invalid_format') {
    return {
      kind: 'invalid_format',
      tone: 'invalid',
      pillText: catalog.app.ovb.verdictInvalidFormat(
        passedPhases,
        totalPhases,
        passedChecks,
        totalChecks,
      ),
      title: catalog.app.ovb.verdicts.invalid_format.title,
      description: catalog.app.ovb.verdicts.invalid_format.description,
    };
  }
  if (report.verdictKind === 'policy_violation') {
    return {
      kind: 'policy_violation',
      tone: 'policy',
      pillText: catalog.app.ovb.verdictPolicyViolation(
        passedPhases,
        totalPhases,
        passedChecks,
        totalChecks,
      ),
      title: catalog.app.ovb.verdicts.policy_violation.title,
      description: catalog.app.ovb.verdicts.policy_violation.description,
    };
  }
  return {
    kind: 'integrity_violation',
    tone: 'error',
    pillText: catalog.app.ovb.verdictFailed(passedPhases, totalPhases, passedChecks, totalChecks),
    title: catalog.app.ovb.verdicts.integrity_violation.title,
    description: catalog.app.ovb.verdicts.integrity_violation.description,
  };
}

export interface OvbAuditConsoleProps {
  bundleName: string;
  report: OvbVerificationReport | null;
  verifying: boolean;
  disabled: boolean;
  tamperedReceiptIndex: number | null;
  catalog: MessageCatalog;
  /** Suppresses inline role="status" on the verdict pill when an external live announcer handles announcements. */
  suppressVerdictLiveRegion?: boolean;
  onSimulateTamper: (receiptIndex: number) => void;
  onRestoreOriginal: () => void;
}

function formatBundleSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  const kb = Math.round(bytes / 1024);
  if (kb < 1024) return `${kb} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

function computeMmrMatchStatus(report: OvbVerificationReport | null): MmrMatchStatus {
  const declared = report?.metadata?.mmrRoot ?? null;
  const computed = report?.metadata?.computedMmrRoot ?? null;
  if (!declared || !computed) return 'unavailable';
  return declared === computed ? 'matched' : 'mismatch';
}

export function OvbAuditConsole({
  bundleName,
  report,
  verifying,
  disabled,
  tamperedReceiptIndex,
  catalog,
  suppressVerdictLiveRegion = false,
  onSimulateTamper,
  onRestoreOriginal,
}: OvbAuditConsoleProps) {
  const { announce } = useLiveAnnouncer();
  const [activeTab, setActiveTab] = useState<AuditTab>('phases');
  const [phaseFilter, setPhaseFilter] = useState<PhaseFilter>('all');
  const [expandedPhases, setExpandedPhases] = useState<ReadonlySet<string>>(() => new Set());
  const [receiptSearch, setReceiptSearch] = useState('');
  const [receiptStatusFilter, setReceiptStatusFilter] = useState<ReceiptStatusFilter>('all');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  // Auto-expand failed phases whenever a new report arrives so failure checks are immediately visible.
  useEffect(() => {
    if (!report) {
      setExpandedPhases(new Set());
      return;
    }
    const failedKeys = report.phases.filter((phase) => !phase.ok).map((phase) => phase.key);
    if (failedKeys.length > 0) {
      setExpandedPhases((prev) => {
        const next = new Set(prev);
        for (const key of failedKeys) {
          next.add(key);
        }
        return next;
      });
    }
  }, [report]);

  const copyToClipboard = useCallback(
    (key: string, value: string, announcementLabel?: string) => {
      if (typeof navigator !== 'undefined' && navigator.clipboard?.writeText) {
        void navigator.clipboard.writeText(value).catch(() => undefined);
      }
      setCopiedKey(key);
      if (announcementLabel) {
        announce(catalog.app.ovb.copiedAnnouncement(announcementLabel), 'polite');
      }
      if (copyTimerRef.current !== null) {
        clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = setTimeout(() => {
        setCopiedKey((current) => (current === key ? null : current));
      }, 1500);
    },
    [announce, catalog],
  );

  const togglePhase = useCallback((phaseKey: string) => {
    setExpandedPhases((prev) => {
      const next = new Set(prev);
      if (next.has(phaseKey)) {
        next.delete(phaseKey);
      } else {
        next.add(phaseKey);
      }
      return next;
    });
  }, []);

  const isTampered = tamperedReceiptIndex !== null;
  const receipts = report?.receipts ?? [];
  const phases = report?.phases ?? [];
  const receiptCount = report?.metadata?.receiptCount ?? receipts.length;
  const mmrStatus = computeMmrMatchStatus(report);
  const verdict = useMemo(
    () => (report ? resolveVerdictPresentation(report, catalog) : null),
    [report, catalog],
  );

  const defaultTamperIndex = useMemo(() => {
    if (receipts.length > 3 && receipts[3]) return receipts[3].index;
    return receipts[0]?.index ?? 0;
  }, [receipts]);

  const tamperedReceipt = useMemo(() => {
    if (tamperedReceiptIndex === null) return null;
    return receipts.find((r) => r.index === tamperedReceiptIndex) ?? null;
  }, [receipts, tamperedReceiptIndex]);

  const failedPhasesCount = useMemo(() => phases.filter((phase) => !phase.ok).length, [phases]);

  const visiblePhases = useMemo(
    () => (phaseFilter === 'failed' ? phases.filter((phase) => !phase.ok) : phases),
    [phases, phaseFilter],
  );

  const passedReceiptsCount = useMemo(
    () => receipts.filter((receipt) => receipt.ok).length,
    [receipts],
  );
  const failedReceiptsCount = receipts.length - passedReceiptsCount;

  const filteredReceipts = useMemo(() => {
    const query = receiptSearch.trim().toLowerCase();
    return receipts.filter((receipt) => {
      if (receiptStatusFilter === 'passed' && !receipt.ok) return false;
      if (receiptStatusFilter === 'failed' && receipt.ok) return false;
      if (!query) return true;
      return (
        receipt.receiptId.toLowerCase().includes(query) ||
        receipt.path.toLowerCase().includes(query)
      );
    });
  }, [receipts, receiptSearch, receiptStatusFilter]);

  const rawJson = useMemo(
    () => (report ? formatCliOvbJson(report, catalog) : ''),
    [report, catalog],
  );

  const onExportJson = useCallback(() => {
    if (!report) return;
    downloadTextFile(
      buildExportFilename(bundleName, 'report', 'json'),
      rawJson,
      'application/json;charset=utf-8',
    );
    announce(catalog.app.ovb.exportJsonButton, 'polite');
  }, [report, bundleName, rawJson, announce, catalog]);

  const onExportCsv = useCallback(() => {
    if (!report) return;
    downloadTextFile(
      buildExportFilename(bundleName, 'receipts', 'csv'),
      formatReceiptsCsv(report.receipts),
      'text/csv;charset=utf-8',
    );
    announce(catalog.app.ovb.exportCsvButton, 'polite');
  }, [report, bundleName, announce, catalog]);

  const onExportSarif = useCallback(() => {
    if (!report) return;
    downloadTextFile(
      buildExportFilename(bundleName, 'report', 'sarif'),
      formatOvbSarif(report, bundleName, catalog),
      'application/sarif+json;charset=utf-8',
    );
    announce(catalog.app.ovb.exportSarifButton, 'polite');
  }, [report, bundleName, announce, catalog]);

  const onPrintSummary = useCallback(() => {
    if (!report || typeof window === 'undefined' || typeof window.print !== 'function') return;
    window.print();
  }, [report]);

  const metadataRows = useMemo(() => {
    if (!report?.metadata) return [];
    const meta = report.metadata;
    return [
      {
        key: 'formatVersion',
        testId: 'ovb-meta-format-version',
        label: catalog.app.ovb.metadataFormatVersion,
        value: meta.formatVersion !== null ? `v${meta.formatVersion}` : null,
        copyValue: meta.formatVersion !== null ? String(meta.formatVersion) : null,
        danger: false,
      },
      {
        key: 'bundleId',
        testId: 'ovb-meta-bundle-id',
        label: catalog.app.ovb.metadataBundleId,
        value: meta.bundleId,
        copyValue: meta.bundleId,
        danger: false,
      },
      {
        key: 'algorithm',
        testId: 'ovb-meta-algorithm',
        label: catalog.app.ovb.metadataAlgorithm,
        value: meta.algorithm,
        copyValue: meta.algorithm,
        danger: false,
      },
      {
        key: 'mmrRoot',
        testId: 'ovb-meta-mmr-root',
        label: catalog.app.ovb.metadataMmrRoot,
        value: meta.mmrRoot,
        copyValue: meta.mmrRoot,
        danger: mmrStatus === 'mismatch',
      },
      {
        key: 'computedMmrRoot',
        testId: 'ovb-meta-computed-mmr-root',
        label: catalog.app.ovb.metadataComputedMmrRoot,
        value: meta.computedMmrRoot,
        copyValue: meta.computedMmrRoot,
        danger: mmrStatus === 'mismatch',
      },
      {
        key: 'wasmDigest',
        testId: 'ovb-meta-wasm-digest',
        label: catalog.app.ovb.metadataWasmDigest,
        value: meta.wasmDigest,
        copyValue: meta.wasmDigest,
        danger: false,
      },
      {
        key: 'policyDigest',
        testId: 'ovb-meta-policy-digest',
        label: catalog.app.ovb.metadataPolicyDigest,
        value: meta.policyDigest,
        copyValue: meta.policyDigest,
        danger: false,
      },
      {
        key: 'receiptCount',
        testId: 'ovb-meta-receipt-count',
        label: catalog.app.ovb.metadataReceiptCount,
        value: String(meta.receiptCount),
        copyValue: String(meta.receiptCount),
        danger: false,
      },
      {
        key: 'archiveBytes',
        testId: 'ovb-meta-archive-bytes',
        label: catalog.app.ovb.metadataArchiveBytes,
        value: `${meta.archiveBytes} B (${formatBundleSize(meta.archiveBytes)})`,
        copyValue: String(meta.archiveBytes),
        danger: false,
      },
    ];
  }, [report, catalog, mmrStatus]);

  return (
    <section className="ovb-console" data-testid="ovb-audit-console">
      {/* Unified Top Verdict Bar + Local Export Actions */}
      <div className="ovb-verdict-bar">
        <div className="ovb-verdict-bar__status">
          {verifying ? (
            <span className="ovb-pill ovb-pill--pending" data-testid="ovb-verifying-badge">
              {catalog.app.ovb.verifyingLabel}
            </span>
          ) : report ? (
            (() => {
              const formattedVerdict = formatOvbVerdict(report, catalog);
              return (
                <span
                  className={`ovb-pill ${formattedVerdict.pillClass}`}
                  role={suppressVerdictLiveRegion ? undefined : 'status'}
                  aria-live={suppressVerdictLiveRegion ? undefined : 'polite'}
                  data-testid="ovb-overall-verdict"
                  data-verdict-kind={report.verdictKind}
                >
                  {formattedVerdict.tone === 'verified' ? (
                    <CheckCircle2 size={14} strokeWidth={2} aria-hidden="true" />
                  ) : formattedVerdict.tone === 'warning' ? (
                    <AlertTriangle size={14} strokeWidth={2} aria-hidden="true" />
                  ) : (
                    <AlertCircle size={14} strokeWidth={2} aria-hidden="true" />
                  )}
                  <span>{formattedVerdict.label}</span>
                </span>
              );
            })()
          ) : (
            <span className="ovb-pill ovb-pill--pending">
              {catalog.app.ovb.noReportPlaceholder}
            </span>
          )}

          {isTampered && tamperedReceipt && (
            <code
              className="ovb-tamper-chip ovb-mono-code ovb-mono-code--danger"
              data-testid="tamper-hash-preview"
            >
              {catalog.app.ovb.tamperReceiptLabel(
                String(tamperedReceipt.index + 1).padStart(2, '0'),
              )}{' '}
              · {shortenReceiptDigest(tamperedReceipt.blake3Hex)}
              {catalog.app.ovb.tamperByteAltered}
            </code>
          )}
        </div>

        <div className="ovb-verdict-bar__actions">
          {isTampered ? (
            <button
              type="button"
              className="ovb-btn ovb-btn--secondary ovb-btn--compact"
              data-testid="btn-restore-ovb"
              disabled={disabled || verifying}
              onClick={onRestoreOriginal}
            >
              <RotateCcw size={14} strokeWidth={1.75} aria-hidden="true" />
              <span>{catalog.app.ovb.restoreButton}</span>
            </button>
          ) : (
            <button
              type="button"
              className="ovb-btn ovb-btn--danger-outline ovb-btn--compact"
              data-testid="btn-tamper-ovb"
              disabled={disabled || verifying || receipts.length === 0}
              onClick={() => onSimulateTamper(defaultTamperIndex)}
            >
              <AlertTriangle size={14} strokeWidth={1.75} aria-hidden="true" />
              <span>{catalog.app.ovb.tamperButton}</span>
            </button>
          )}

          <button
            type="button"
            className="ovb-btn ovb-btn--secondary ovb-btn--compact"
            data-testid="btn-export-csv"
            disabled={!report}
            onClick={onExportCsv}
          >
            <FileSpreadsheet size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>{catalog.app.ovb.exportCsvButton}</span>
          </button>

          <button
            type="button"
            className="ovb-btn ovb-btn--secondary ovb-btn--compact"
            data-testid="btn-export-sarif"
            disabled={!report}
            onClick={onExportSarif}
          >
            <FileCode2 size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>{catalog.app.ovb.exportSarifButton}</span>
          </button>

          <button
            type="button"
            className="ovb-btn ovb-btn--secondary ovb-btn--compact"
            data-testid="btn-print-summary"
            disabled={!report}
            onClick={onPrintSummary}
          >
            <Printer size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>{catalog.app.ovb.printSummaryButton}</span>
          </button>

          <button
            type="button"
            className="ovb-btn ovb-btn--primary ovb-btn--compact"
            data-testid="btn-export-json"
            disabled={!report}
            onClick={onExportJson}
          >
            <Download size={14} strokeWidth={1.75} aria-hidden="true" />
            <span>{catalog.app.ovb.exportJsonButton}</span>
          </button>
        </div>
      </div>

      {/* Verdict Classification Callout Card */}
      {!verifying && verdict && (
        <div
          className={`ovb-verdict-callout ovb-verdict-callout--${verdict.tone}`}
          data-testid="ovb-verdict-callout"
          data-verdict-kind={verdict.kind}
          data-verdict-tone={verdict.tone}
        >
          <span
            className={`ovb-verdict-callout__icon ovb-verdict-callout__icon--${verdict.tone}`}
            aria-hidden="true"
          >
            {verdict.tone === 'verified' ? (
              <CheckCircle2 size={18} strokeWidth={2} />
            ) : verdict.tone === 'error' ? (
              <AlertCircle size={18} strokeWidth={2} />
            ) : (
              <AlertTriangle size={18} strokeWidth={2} />
            )}
          </span>
          <div className="ovb-verdict-callout__body">
            <h3 className="ovb-verdict-callout__title" data-testid="ovb-verdict-callout-title">
              {verdict.title}
            </h3>
            <p
              className="ovb-verdict-callout__description"
              data-testid="ovb-verdict-callout-description"
            >
              {verdict.description}
            </p>
          </div>
        </div>
      )}

      {/* WAI-ARIA 4-Tab Bar */}
      <Tabs value={activeTab} onValueChange={setActiveTab} idPrefix="ovb">
        <TabList
          variant="underline"
          className={tabStyles.tabList}
          aria-label={catalog.app.ovb.tabsAriaLabel}
        >
          <Tab
            variant="underline"
            value="phases"
            className={tabStyles.tab}
            data-testid="tab-phases"
          >
            {catalog.app.ovb.tabPhases(report?.passedPhases ?? 0, report?.totalPhases ?? 10)}
          </Tab>

          <Tab
            variant="underline"
            value="receipts"
            className={tabStyles.tab}
            data-testid="tab-receipts"
          >
            {catalog.app.ovb.tabReceipts(receiptCount)}
          </Tab>

          <Tab
            variant="underline"
            value="metadata"
            className={tabStyles.tab}
            data-testid="tab-metadata"
          >
            {catalog.app.ovb.tabMetadata}
          </Tab>

          <Tab
            variant="underline"
            value="raw-json"
            className={tabStyles.tab}
            data-testid="tab-raw-json"
          >
            {catalog.app.ovb.tabRawJson}
          </Tab>
        </TabList>

        {/* Panel 1: Phases */}
        <TabPanel
          value="phases"
          keepMounted
          className="ovb-console__panel ovb-console__panel--printable"
          data-testid="panel-phases"
        >
          <div className="ovb-toolbar">
            <SegmentedControl aria-label={catalog.app.ovb.phaseFilterAriaLabel}>
              <SegmentedControlItem
                data-testid="phase-filter-all"
                pressed={phaseFilter === 'all'}
                onClick={() => setPhaseFilter('all')}
              >
                {catalog.app.ovb.filterAll(phases.length)}
              </SegmentedControlItem>
              <SegmentedControlItem
                data-testid="phase-filter-failed"
                pressed={phaseFilter === 'failed'}
                onClick={() => setPhaseFilter('failed')}
              >
                {catalog.app.ovb.filterFailed(failedPhasesCount)}
              </SegmentedControlItem>
            </SegmentedControl>
          </div>

          <div className="ovb-panel-body">
            {!report ? (
              <p className="ovb-empty-state">{catalog.app.ovb.noReportPlaceholder}</p>
            ) : visiblePhases.length === 0 ? (
              <p className="ovb-empty-state" data-testid="phases-empty-state">
                {catalog.app.ovb.phaseEmptyFailed}
              </p>
            ) : (
              <ol className="ovb-phases" data-testid="ovb-phases-list">
                {visiblePhases.map((phase) => {
                  const failText =
                    phase.key === 'final_verdict'
                      ? catalog.app.ovb.phaseRejected
                      : catalog.app.ovb.phaseFailed;
                  const resolvedLabel = resolveOvbPhaseLabel(phase, receiptCount, catalog);
                  const isExpanded = expandedPhases.has(phase.key);
                  const checksPanelId = `ovb-phase-checks-${phase.number}`;
                  return (
                    <li
                      key={phase.key}
                      className={`ovb-phase ${!phase.ok ? 'ovb-phase--failed' : ''}`}
                      data-testid={`ovb-phase-${phase.number}`}
                      data-ok={String(phase.ok)}
                    >
                      <button
                        type="button"
                        className="ovb-phase__toggle"
                        data-testid={`ovb-phase-toggle-${phase.number}`}
                        aria-expanded={isExpanded}
                        aria-controls={checksPanelId}
                        onClick={() => togglePhase(phase.key)}
                      >
                        <span className="ovb-phase__title-group">
                          <span className="ovb-phase__chevron" aria-hidden="true">
                            {isExpanded ? (
                              <ChevronDown size={16} strokeWidth={1.75} />
                            ) : (
                              <ChevronRight size={16} strokeWidth={1.75} />
                            )}
                          </span>
                          <span
                            className={`ovb-phase__label ${
                              phase.key === 'final_verdict' ? 'ovb-phase__label--strong' : ''
                            }`}
                          >
                            {resolvedLabel.node}
                          </span>
                        </span>
                        <span className="ovb-phase__status">
                          <span className="ovb-mono-muted">
                            {phase.passedChecks}/{phase.totalChecks}
                          </span>
                          <span
                            className={`ovb-pill ovb-pill--compact ${
                              phase.ok ? 'ovb-pill--verified' : 'ovb-pill--error'
                            }`}
                          >
                            {phase.ok ? (
                              <Check size={12} strokeWidth={2.25} aria-hidden="true" />
                            ) : (
                              <X size={12} strokeWidth={2.25} aria-hidden="true" />
                            )}
                            <span>{phase.ok ? catalog.app.ovb.phasePassed : failText}</span>
                          </span>
                        </span>
                      </button>

                      {(() => {
                        if (phase.ok) return null;
                        const resolvedErr = resolveOvbDiagnostic(
                          { code: phase.code, params: phase.params, message: phase.error },
                          catalog,
                        );
                        if (!resolvedErr) return null;
                        const phaseCodeCopyId = `phase-code-${phase.number}`;
                        const isPhaseCodeCopied = copiedKey === phaseCodeCopyId;
                        return (
                          <div className="ovb-phase__error" role="status">
                            <span
                              className="ovb-phase__error-text"
                              data-testid={`ovb-phase-${phase.number}-error-text`}
                            >
                              {resolvedErr.isFallback ? (
                                <DiagnosticText message={resolvedErr.text} catalog={catalog} />
                              ) : (
                                resolvedErr.node
                              )}
                            </span>
                            {resolvedErr.code && (
                              <div
                                className="ovb-diag-ref"
                                data-testid={`ovb-phase-${phase.number}-ref`}
                              >
                                <a
                                  href={
                                    resolvedErr.docsUrl ?? getOvbDiagnosticDocsUrl(resolvedErr.code)
                                  }
                                  target="_blank"
                                  rel="noopener noreferrer"
                                  className="ovb-diag-code ovb-diag-code--link"
                                  data-testid={`ovb-phase-${phase.number}-code`}
                                  aria-label={catalog.app.ovb.diagnosticDocsAriaLabel(
                                    resolvedErr.code,
                                  )}
                                  title={catalog.app.ovb.diagnosticDocsAriaLabel(resolvedErr.code)}
                                >
                                  <code>{resolvedErr.code}</code>
                                  <ExternalLink size={11} strokeWidth={2} aria-hidden="true" />
                                </a>
                                <button
                                  type="button"
                                  className="ovb-icon-btn ovb-diag-ref__copy"
                                  aria-label={catalog.app.ovb.copyFieldAriaLabel(resolvedErr.code)}
                                  title={
                                    isPhaseCodeCopied
                                      ? catalog.app.ovb.copiedLabel
                                      : catalog.app.ovb.copyButton
                                  }
                                  onClick={() =>
                                    copyToClipboard(
                                      phaseCodeCopyId,
                                      resolvedErr.code ?? '',
                                      resolvedErr.code ?? '',
                                    )
                                  }
                                >
                                  {isPhaseCodeCopied ? (
                                    <Check size={13} strokeWidth={2} aria-hidden="true" />
                                  ) : (
                                    <Copy size={13} strokeWidth={1.75} aria-hidden="true" />
                                  )}
                                </button>
                              </div>
                            )}
                          </div>
                        );
                      })()}

                      {isExpanded && (
                        <ul
                          id={checksPanelId}
                          className="ovb-checks"
                          data-testid={`ovb-phase-checks-${phase.number}`}
                        >
                          {(phase.checks ?? []).length === 0 ? (
                            <li className="ovb-checks__empty">{catalog.app.ovb.phaseNoChecks}</li>
                          ) : (
                            (phase.checks ?? []).map((check) => {
                              const resolvedCheckLabel = resolveOvbCheckLabel(check, catalog);
                              const resolvedDetail = resolveOvbDiagnostic(
                                { code: check.code, params: check.params, message: check.detail },
                                catalog,
                              );
                              const diagCode = resolvedDetail?.code ?? check.code ?? null;
                              const checkCodeCopyId = `check-code-${check.id}`;
                              const isCheckCodeCopied = copiedKey === checkCodeCopyId;
                              return (
                                <li
                                  key={check.id}
                                  className={`ovb-check ${!check.ok ? 'ovb-check--failed' : ''}`}
                                  data-testid={`ovb-check-${check.id}`}
                                  data-ok={String(check.ok)}
                                >
                                  <div className="ovb-check__row">
                                    <div className="ovb-check__content">
                                      <div className="ovb-check__header">
                                        <span
                                          role="img"
                                          className={`ovb-check__icon ${
                                            check.ok
                                              ? 'ovb-check__icon--ok'
                                              : 'ovb-check__icon--fail'
                                          }`}
                                          aria-label={
                                            check.ok
                                              ? catalog.app.ovb.checkPassed
                                              : catalog.app.ovb.checkFailed
                                          }
                                        >
                                          {check.ok ? (
                                            <Check
                                              size={13}
                                              strokeWidth={2.25}
                                              aria-hidden="true"
                                            />
                                          ) : (
                                            <X size={13} strokeWidth={2.25} aria-hidden="true" />
                                          )}
                                        </span>
                                        <code className="ovb-check__id">{check.id}</code>
                                        <span className="ovb-check__label">
                                          {resolvedCheckLabel.node}
                                        </span>
                                      </div>
                                      {resolvedDetail && (
                                        <p
                                          className="ovb-check__detail"
                                          data-testid={`ovb-check-${check.id}-detail`}
                                        >
                                          {resolvedDetail.isFallback ? (
                                            <DiagnosticText
                                              message={resolvedDetail.text}
                                              catalog={catalog}
                                            />
                                          ) : (
                                            resolvedDetail.node
                                          )}
                                        </p>
                                      )}
                                    </div>
                                    {diagCode && (
                                      <div
                                        className="ovb-diag-ref"
                                        data-testid={`ovb-check-${check.id}-ref`}
                                      >
                                        <a
                                          href={
                                            resolvedDetail?.docsUrl ??
                                            getOvbDiagnosticDocsUrl(diagCode)
                                          }
                                          target="_blank"
                                          rel="noopener noreferrer"
                                          className="ovb-diag-code ovb-diag-code--link"
                                          data-testid={`ovb-check-${check.id}-code`}
                                          aria-label={catalog.app.ovb.diagnosticDocsAriaLabel(
                                            diagCode,
                                          )}
                                          title={catalog.app.ovb.diagnosticDocsAriaLabel(diagCode)}
                                        >
                                          <code>{diagCode}</code>
                                          <ExternalLink
                                            size={11}
                                            strokeWidth={2}
                                            aria-hidden="true"
                                          />
                                        </a>
                                        <button
                                          type="button"
                                          className="ovb-icon-btn ovb-diag-ref__copy"
                                          aria-label={catalog.app.ovb.copyFieldAriaLabel(diagCode)}
                                          title={
                                            isCheckCodeCopied
                                              ? catalog.app.ovb.copiedLabel
                                              : catalog.app.ovb.copyButton
                                          }
                                          onClick={() =>
                                            copyToClipboard(checkCodeCopyId, diagCode, diagCode)
                                          }
                                        >
                                          {isCheckCodeCopied ? (
                                            <Check size={13} strokeWidth={2} aria-hidden="true" />
                                          ) : (
                                            <Copy size={13} strokeWidth={1.75} aria-hidden="true" />
                                          )}
                                        </button>
                                      </div>
                                    )}
                                  </div>
                                </li>
                              );
                            })
                          )}
                        </ul>
                      )}
                    </li>
                  );
                })}
              </ol>
            )}
          </div>
        </TabPanel>

        {/* Panel 2: Receipts */}
        <TabPanel
          value="receipts"
          keepMounted
          className="ovb-console__panel ovb-console__panel--printable"
          data-testid="panel-receipts"
        >
          <div className="ovb-toolbar">
            <div className="ovb-toolbar__controls">
              <div className="ovb-search">
                <Search
                  size={15}
                  strokeWidth={1.75}
                  className="ovb-search__icon"
                  aria-hidden="true"
                />
                <Input
                  type="search"
                  size="sm"
                  data-testid="receipt-search-input"
                  value={receiptSearch}
                  onChange={(e) => setReceiptSearch(e.target.value)}
                  placeholder={catalog.app.ovb.receiptsSearchPlaceholder}
                  aria-label={catalog.app.ovb.receiptsSearchAriaLabel}
                />
              </div>

              <SegmentedControl aria-label={catalog.app.ovb.receiptsFilterAriaLabel}>
                <SegmentedControlItem
                  data-testid="receipt-filter-all"
                  pressed={receiptStatusFilter === 'all'}
                  onClick={() => setReceiptStatusFilter('all')}
                >
                  {catalog.app.ovb.filterAll(receipts.length)}
                </SegmentedControlItem>
                <SegmentedControlItem
                  data-testid="receipt-filter-passed"
                  pressed={receiptStatusFilter === 'passed'}
                  onClick={() => setReceiptStatusFilter('passed')}
                >
                  {catalog.app.ovb.filterPassed(passedReceiptsCount)}
                </SegmentedControlItem>
                <SegmentedControlItem
                  data-testid="receipt-filter-failed"
                  pressed={receiptStatusFilter === 'failed'}
                  onClick={() => setReceiptStatusFilter('failed')}
                >
                  {catalog.app.ovb.filterFailed(failedReceiptsCount)}
                </SegmentedControlItem>
              </SegmentedControl>
            </div>

            {mmrStatus === 'mismatch' && (
              <div className="ovb-mmr-warning" data-testid="receipts-mmr-mismatch" role="status">
                <AlertTriangle size={15} strokeWidth={1.75} aria-hidden="true" />
                <span>{catalog.app.ovb.receiptsMmrMismatchWarning}</span>
              </div>
            )}
          </div>

          <ScrollableRegion
            as="div"
            className="ovb-table-wrap"
            ariaLabel={catalog.app.ovb.receiptsTableAriaLabel}
          >
            {!report ? (
              <p className="ovb-empty-state">{catalog.app.ovb.noReportPlaceholder}</p>
            ) : filteredReceipts.length === 0 ? (
              <p className="ovb-empty-state" data-testid="receipts-empty-state">
                {catalog.app.ovb.receiptsEmpty}
              </p>
            ) : (
              <table className="ovb-table" aria-label={catalog.app.ovb.receiptsTableAriaLabel}>
                <thead>
                  <tr>
                    <th scope="col" className="ovb-table__col-index">
                      {catalog.app.ovb.receiptsColIndex}
                    </th>
                    <th scope="col">{catalog.app.ovb.receiptsColPath}</th>
                    <th scope="col">{catalog.app.ovb.receiptsColId}</th>
                    <th scope="col">{catalog.app.ovb.receiptsColActualDigest}</th>
                    <th scope="col">{catalog.app.ovb.receiptsColExpectedDigest}</th>
                    <th scope="col">{catalog.app.ovb.receiptsColStatus}</th>
                    <th scope="col" className="ovb-table__col-actions">
                      {catalog.app.ovb.receiptsColActions}
                    </th>
                  </tr>
                </thead>
                <tbody data-testid="ovb-receipts-tbody">
                  {filteredReceipts.map((receipt) => {
                    const rowNum = String(receipt.index + 1).padStart(2, '0');
                    const isRowTampered = tamperedReceiptIndex === receipt.index;
                    const digestMismatch =
                      receipt.expectedBlake3Hex !== null &&
                      receipt.blake3Hex !== receipt.expectedBlake3Hex;
                    const rowFailed = !receipt.ok || isRowTampered;
                    const copyId = `receipt-${receipt.index}`;
                    const isCopied = copiedKey === copyId;

                    return (
                      <tr
                        key={receipt.path || receipt.index}
                        className={`ovb-table__row ${rowFailed ? 'ovb-table__row--failed' : ''}`}
                        data-testid={`ovb-receipt-row-${receipt.index}`}
                        data-status={receipt.ok ? 'passed' : 'failed'}
                      >
                        <td
                          className={`ovb-table__num ${rowFailed ? 'ovb-mono-code--danger' : ''}`}
                        >
                          {rowNum}
                        </td>
                        <td className="ovb-table__path">
                          <span>{receipt.path}</span>
                          {(() => {
                            const resolvedReceiptErr = resolveOvbDiagnostic(
                              {
                                code: receipt.code,
                                params: receipt.params,
                                message: receipt.error,
                              },
                              catalog,
                            );
                            if (!resolvedReceiptErr) return null;
                            return (
                              <>
                                <span
                                  className="ovb-table__row-error"
                                  data-testid={`ovb-receipt-error-${receipt.index}`}
                                >
                                  {resolvedReceiptErr.isFallback ? (
                                    <DiagnosticText
                                      message={resolvedReceiptErr.text}
                                      catalog={catalog}
                                    />
                                  ) : (
                                    resolvedReceiptErr.node
                                  )}
                                </span>
                                {resolvedReceiptErr.code && (
                                  <div
                                    className="ovb-diag-ref ovb-table__row-ref"
                                    data-testid={`ovb-receipt-code-ref-${receipt.index}`}
                                  >
                                    <a
                                      href={
                                        resolvedReceiptErr.docsUrl ??
                                        getOvbDiagnosticDocsUrl(resolvedReceiptErr.code)
                                      }
                                      target="_blank"
                                      rel="noopener noreferrer"
                                      className="ovb-diag-code ovb-diag-code--link"
                                      data-testid={`ovb-receipt-code-${receipt.index}`}
                                      aria-label={catalog.app.ovb.diagnosticDocsAriaLabel(
                                        resolvedReceiptErr.code,
                                      )}
                                      title={catalog.app.ovb.diagnosticDocsAriaLabel(
                                        resolvedReceiptErr.code,
                                      )}
                                    >
                                      <code>{resolvedReceiptErr.code}</code>
                                      <ExternalLink size={11} strokeWidth={2} aria-hidden="true" />
                                    </a>
                                  </div>
                                )}
                              </>
                            );
                          })()}
                        </td>
                        <td className="ovb-table__muted">{receipt.receiptId}</td>
                        <td
                          className={digestMismatch ? 'ovb-mono-code--danger' : 'ovb-table__muted'}
                        >
                          <DigestField
                            value={receipt.blake3Hex}
                            label={`${receipt.receiptId || receipt.path} (${catalog.app.ovb.receiptActualLabel})`}
                            layout="compact"
                            formatCollapsed={shortenReceiptDigest}
                            mismatch={digestMismatch}
                            catalog={catalog}
                            valueTestId={`ovb-receipt-actual-${receipt.index}`}
                            revealButtonTestId={`btn-reveal-receipt-actual-${receipt.index}`}
                            copyButtonTestId={`btn-copy-receipt-actual-${receipt.index}`}
                          />
                        </td>
                        <td
                          className={digestMismatch ? 'ovb-mono-code--danger' : 'ovb-table__muted'}
                        >
                          <DigestField
                            value={receipt.expectedBlake3Hex}
                            label={`${receipt.receiptId || receipt.path} (${catalog.app.ovb.receiptExpectedLabel})`}
                            layout="compact"
                            formatCollapsed={shortenReceiptDigest}
                            mismatch={digestMismatch}
                            catalog={catalog}
                            valueTestId={`ovb-receipt-expected-${receipt.index}`}
                            revealButtonTestId={`btn-reveal-receipt-expected-${receipt.index}`}
                            copyButtonTestId={`btn-copy-receipt-expected-${receipt.index}`}
                          />
                        </td>
                        <td>
                          <span
                            className={`ovb-pill ovb-pill--compact ${
                              receipt.ok ? 'ovb-pill--verified' : 'ovb-pill--error'
                            }`}
                          >
                            {receipt.ok
                              ? catalog.app.ovb.receiptStatusPassed
                              : catalog.app.ovb.receiptStatusFailed}
                          </span>
                        </td>
                        <td className="ovb-table__col-actions">
                          <div className="ovb-table__actions">
                            <button
                              type="button"
                              className="ovb-icon-btn"
                              data-testid={`btn-copy-receipt-${receipt.index}`}
                              aria-label={catalog.app.ovb.copyDigestAriaLabel(
                                receipt.receiptId || receipt.path,
                              )}
                              title={
                                isCopied ? catalog.app.ovb.copiedLabel : catalog.app.ovb.copyButton
                              }
                              onClick={() =>
                                copyToClipboard(
                                  copyId,
                                  receipt.blake3Hex,
                                  receipt.receiptId || receipt.path,
                                )
                              }
                            >
                              {isCopied ? (
                                <Check size={14} strokeWidth={2} aria-hidden="true" />
                              ) : (
                                <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
                              )}
                            </button>

                            {isRowTampered ? (
                              <span
                                className="ovb-pill ovb-pill--compact ovb-pill--error"
                                data-testid={`badge-tampered-receipt-${receipt.index}`}
                              >
                                {catalog.app.ovb.receiptTamperedBadge}
                              </span>
                            ) : (
                              <Button
                                type="button"
                                variant="secondary"
                                size="sm"
                                data-testid={`btn-tamper-receipt-${receipt.index}`}
                                disabled={disabled || verifying}
                                aria-label={catalog.app.ovb.receiptTamperAriaLabel(receipt.path)}
                                onClick={() => onSimulateTamper(receipt.index)}
                              >
                                {catalog.app.ovb.receiptTamperAction}
                              </Button>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            )}
          </ScrollableRegion>
        </TabPanel>

        {/* Panel 3: Cryptographic Metadata */}
        <TabPanel
          value="metadata"
          keepMounted
          className="ovb-console__panel ovb-console__panel--printable"
          data-testid="panel-metadata"
        >
          <div className="ovb-panel-body">
            {!report ? (
              <p className="ovb-empty-state">{catalog.app.ovb.noReportPlaceholder}</p>
            ) : (
              <>
                <div className="ovb-meta-banner">
                  <span className="ovb-card__eyebrow">{catalog.app.ovb.metadataMmrMatchLabel}</span>
                  <span
                    className={`ovb-pill ${
                      mmrStatus === 'matched'
                        ? 'ovb-pill--verified'
                        : mmrStatus === 'mismatch'
                          ? 'ovb-pill--error'
                          : 'ovb-pill--pending'
                    }`}
                    data-testid="ovb-mmr-match-status"
                    data-status={mmrStatus}
                  >
                    {mmrStatus === 'matched' ? (
                      <CheckCircle2 size={14} strokeWidth={2} aria-hidden="true" />
                    ) : mmrStatus === 'mismatch' ? (
                      <AlertTriangle size={14} strokeWidth={2} aria-hidden="true" />
                    ) : null}
                    <span>
                      {mmrStatus === 'matched'
                        ? catalog.app.ovb.metadataMmrMatched
                        : mmrStatus === 'mismatch'
                          ? catalog.app.ovb.metadataMmrMismatch
                          : catalog.app.ovb.metadataMmrUnavailable}
                    </span>
                  </span>
                </div>

                <dl className="ovb-meta-grid">
                  {metadataRows.map((row) => {
                    const copyId = `meta-${row.key}`;
                    const isCopied = copiedKey === copyId;
                    const copyValue = row.copyValue;
                    return (
                      <div key={row.key} className="ovb-meta-grid__row">
                        <dt className="ovb-meta-grid__label">{row.label}</dt>
                        <dd className="ovb-meta-grid__value-wrap">
                          <code
                            className={`ovb-mono-code ovb-meta-grid__value ${
                              row.danger ? 'ovb-mono-code--danger' : ''
                            }`}
                            data-testid={row.testId}
                          >
                            {row.value ?? catalog.app.ovb.metadataUnavailable}
                          </code>
                          {copyValue !== null && (
                            <button
                              type="button"
                              className="ovb-icon-btn"
                              data-testid={`btn-copy-meta-${row.key}`}
                              aria-label={catalog.app.ovb.copyFieldAriaLabel(row.label)}
                              title={
                                isCopied ? catalog.app.ovb.copiedLabel : catalog.app.ovb.copyButton
                              }
                              onClick={() => copyToClipboard(copyId, copyValue, row.label)}
                            >
                              {isCopied ? (
                                <Check size={14} strokeWidth={2} aria-hidden="true" />
                              ) : (
                                <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
                              )}
                            </button>
                          )}
                        </dd>
                      </div>
                    );
                  })}
                </dl>
              </>
            )}
          </div>
        </TabPanel>

        {/* Panel 4: Raw JSON */}
        <TabPanel
          value="raw-json"
          keepMounted
          className="ovb-console__panel"
          data-testid="panel-raw-json"
        >
          <div className="ovb-toolbar">
            <div className="ovb-raw-json__heading">
              <h2 className="ovb-card__eyebrow">{catalog.app.ovb.rawJsonTitle}</h2>
              <p className="ovb-text-muted">{catalog.app.ovb.rawJsonDescription}</p>
            </div>
            <div className="ovb-raw-json__actions">
              <button
                type="button"
                className="ovb-btn ovb-btn--secondary ovb-btn--compact"
                data-testid="btn-copy-raw-json"
                disabled={!report}
                onClick={() => copyToClipboard('raw-json', rawJson, catalog.app.ovb.tabRawJson)}
              >
                {copiedKey === 'raw-json' ? (
                  <Check size={14} strokeWidth={2} aria-hidden="true" />
                ) : (
                  <Copy size={14} strokeWidth={1.75} aria-hidden="true" />
                )}
                <span>
                  {copiedKey === 'raw-json'
                    ? catalog.app.ovb.copiedLabel
                    : catalog.app.ovb.copyJsonButton}
                </span>
              </button>

              <button
                type="button"
                className="ovb-btn ovb-btn--primary ovb-btn--compact"
                data-testid="btn-download-raw-json"
                disabled={!report}
                onClick={onExportJson}
              >
                <Download size={14} strokeWidth={1.75} aria-hidden="true" />
                <span>{catalog.app.ovb.downloadJsonButton}</span>
              </button>
            </div>
          </div>

          <div className="ovb-panel-body">
            {!report ? (
              <p className="ovb-empty-state">{catalog.app.ovb.noReportPlaceholder}</p>
            ) : (
              <ScrollableRegion
                as="pre"
                className="ovb-json-pre"
                ariaLabel={catalog.app.ovb.rawJsonTitle}
              >
                <code data-testid="ovb-raw-json-code">{rawJson}</code>
              </ScrollableRegion>
            )}
          </div>
        </TabPanel>
      </Tabs>
    </section>
  );
}
