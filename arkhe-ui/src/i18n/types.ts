/**
 * Contratos tipados para a camada i18n multi-idioma do `arkhe-ui`.
 *
 * Sem dependências externas: a paridade estrutural entre `pt-BR`, `pt-PT` e `en`
 * é garantida em tempo de compilação pelo TypeScript através de `MessageCatalog`.
 */

export type SupportedLocale = 'pt-BR' | 'pt-PT' | 'en';

export const SUPPORTED_LOCALES: readonly SupportedLocale[] = ['pt-BR', 'pt-PT', 'en'] as const;

export const DEFAULT_LOCALE: SupportedLocale = 'pt-BR';

export const LOCALE_STORAGE_KEY = 'arkhe-locale';

export function isSupportedLocale(value: unknown): value is SupportedLocale {
  return value === 'pt-BR' || value === 'pt-PT' || value === 'en';
}

export type AcalTauLabel = 'CONFIRMADO' | 'REPORTADO' | 'DERIVADO' | 'HIPÓTESE' | 'NÃO ENCONTRADO';

export interface ErrorMessageEntry {
  readonly summary: string;
  readonly hint: string;
}

export interface MessageCatalog {
  readonly documentTitle: string;
  readonly shell: {
    readonly brand: string;
    readonly modeToggle: {
      readonly groupAriaLabel: string;
      readonly basic: string;
      readonly advanced: string;
    };
    readonly themeToggle: {
      readonly groupAriaLabel: string;
      readonly system: string;
      readonly light: string;
      readonly dark: string;
    };
    readonly localeSelector: {
      readonly ariaLabel: string;
      readonly options: {
        readonly 'pt-BR': string;
        readonly 'pt-PT': string;
        readonly en: string;
      };
    };
    readonly topNav: {
      readonly skipToMain: string;
      readonly searchAriaLabel: string;
      readonly mobileSearchAriaLabel: string;
      readonly searchPlaceholder: string;
      readonly closeSearchAriaLabel: string;
      readonly rootValidated: string;
      readonly hitlOverride: string;
      readonly docsLinkLabel: string;
      readonly docsLinkAriaLabel: string;
      readonly actions: {
        readonly terminal: string;
        readonly shield: string;
        readonly vault: string;
      };
    };
    readonly sideNav: {
      readonly ariaLabel: string;
      readonly drawerTitle: string;
      readonly drawerDescription: string;
      readonly openDrawerAriaLabel: string;
      readonly closeDrawerAriaLabel: string;
      readonly tabs: {
        readonly overview: string;
        readonly artifacts: string;
        readonly models: string;
        readonly ledger: string;
        readonly gates: string;
        readonly forensics: string;
        readonly wormgraph: string;
        readonly network: string;
        readonly keys: string;
        readonly settings: string;
      };
    };
    readonly appLauncher: {
      readonly triggerAriaLabel: string;
      readonly menuAriaLabel: string;
      readonly menuHeading: string;
    };
  };
  readonly surfaces: {
    readonly core: {
      readonly name: string;
      readonly description: string;
    };
    readonly enterprise: {
      readonly name: string;
      readonly description: string;
    };
    readonly govtech: {
      readonly name: string;
      readonly description: string;
    };
  };
  readonly cockpit: {
    readonly tau: Readonly<Record<AcalTauLabel, string>>;
    readonly tauSrOnlyPrefix: string;
    readonly tauDegraded: string;
    readonly oodMode: {
      readonly labels: {
        readonly nominal: string;
        readonly 'ood-hold': string;
        readonly recovering: string;
      };
      readonly nominalSummary: string;
      readonly oodHoldTitle: string;
      readonly oodHoldSummary: string;
      readonly oodHoldStepsHeading: string;
      readonly oodHoldSteps: readonly string[];
      readonly recoveringTitle: string;
      readonly recoveringSummary: string;
      readonly recoveringStepsHeading: string;
      readonly recoveringSteps: readonly string[];
    };
    readonly acalTau: {
      readonly CONFIRMADO: string;
      readonly REPORTADO: string;
      readonly DERIVADO: string;
      readonly HIPOTESE: string;
      readonly NAO_ENCONTRADO: string;
    };
    readonly observationalOnlyNotice: string;
    readonly functionalIndicatorNotice: string;
    readonly triad: {
      readonly integrity: string;
      readonly authority: string;
      readonly availability: string;
      readonly gaugeAriaLabel: (title: string, quorum: string, status: string) => string;
    };
    readonly layers: {
      readonly listAriaLabel: string;
      readonly authorityAriaLabel: string;
      readonly blockedBy: (layerId: string) => string;
      readonly names: {
        readonly L0: string;
        readonly L1: string;
        readonly L2: string;
        readonly L3: string;
        readonly L4: string;
        readonly L5: string;
        readonly L6: string;
        readonly L7: string;
        readonly L8: string;
        readonly L9: string;
      };
    };
    readonly proof: {
      readonly optionalBadge: string;
      readonly stepStatuses: {
        readonly pass: string;
        readonly fail: string;
        readonly pending: string;
        readonly skipped: string;
      };
      readonly verdicts: {
        readonly Verified: string;
        readonly Rejected: string;
        readonly Incomplete: string;
      };
      readonly reasons: {
        readonly stepFailed: (stepLabel: string) => string;
        readonly noSteps: string;
        readonly stepsMissing: (steps: string) => string;
      };
    };
    readonly gate: {
      readonly evidencePresent: string;
      readonly reasons: {
        readonly evidenceMissing: string;
        readonly incomplete: (detail: string) => string;
        readonly refuted: (detail: string) => string;
        readonly pending: (detail: string) => string;
        readonly oodHold: string;
      };
    };
    readonly ruleShift: {
      readonly title: string;
      readonly badge: string;
      readonly summary: (fromRule: string, toRule: string) => string;
      readonly holdNotice: string;
      readonly ariaLabel: string;
    };
    readonly abstention: {
      readonly title: string;
      readonly badge: string;
      readonly summary: (reason: string) => string;
      readonly defaultReason: string;
      readonly epistemicNotice: string;
      readonly ariaLabel: string;
    };
    readonly goalShiftParity: {
      readonly parityHeld: string;
      readonly frontierRegression: string;
      readonly baselineUnavailable: string;
      readonly revisionSummary: (revision: number, current: string, baseline: string) => string;
      readonly baselineUnavailableDetail: (revision: number) => string;
    };
  };
  readonly primitives: {
    readonly fileDropzone: {
      readonly defaultButtonLabel: string;
    };
  };
  readonly app: {
    readonly documentTitles: {
      readonly ovb: string;
      readonly gguf: string;
      readonly legacy: string;
      readonly trustRoots: string;
      readonly usfStudio: string;
      readonly error: string;
    };
    readonly shell: {
      readonly runtimeBrowser: string;
      readonly runtimeDesktop: string;
      readonly browserCapabilitiesNote: string;
    };
    readonly workflows: {
      readonly verify: {
        readonly navLabel: string;
        readonly title: string;
        readonly lede: string;
      };
      readonly gguf: {
        readonly navLabel: string;
        readonly title: string;
        readonly lede: string;
      };
      readonly trustRoots: {
        readonly navLabel: string;
        readonly title: string;
        readonly lede: string;
      };
      readonly updates: {
        readonly navLabel: string;
        readonly title: string;
        readonly lede: string;
      };
      readonly usfStudio: {
        readonly navLabel: string;
        readonly title: string;
        readonly lede: string;
        readonly authorityBarAriaLabel: string;
        readonly viewsNavAriaLabel: string;
        readonly exportAuditBundleButton: string;
        readonly copyAuditBundleButton: string;
        readonly downloadReportButton: string;
        readonly copyReportButton: string;
        readonly downloadXcfButton: string;
        readonly copyLinkButton: string;
        readonly openVerifierShortcut: string;
        readonly openTrustRootsShortcut: string;
        readonly docsLinkLabel: string;
        readonly exportedAuditFeedback: string;
        readonly copiedFeedback: string;
        readonly copyFailedFeedback: string;
      };
      readonly cognitiveComposer: {
        readonly navLabel: string;
        readonly title: string;
        readonly lede: string;
      };
    };
    readonly desktop: {
      readonly brandTitle: string;
      readonly versionLabel: string;
      readonly railFooter: string;
      readonly activeTrustRootEyebrow: string;
      readonly switchProfileButton: string;
      readonly clearButton: string;
      readonly cancelButton: string;
      readonly staleBadge: string;
      readonly copyButton: string;
      readonly copiedButton: string;
      readonly copyAriaLabel: (label: string) => string;
      readonly copiedAnnouncement: (label: string) => string;
      readonly inspectionCancelled: string;
      readonly updateCancelled: string;
      readonly verificationTabs: {
        readonly attestation: string;
        readonly modelAttestation: string;
        readonly ovb: string;
        readonly modelAttestationUnavailableNote: string;
      };
      readonly modelAttestation: {
        readonly pathLabel: string;
        readonly pathPlaceholder: string;
        readonly reportTitle: string;
        readonly headerCheck: string;
        readonly linkCheck: string;
        readonly pipelineCheck: string;
        readonly declaredDigest: string;
        readonly failedTitle: string;
        readonly unavailableTitle: string;
        readonly unavailableDescription: string;
        readonly verifyLinkedButton: string;
        readonly linkedSummaryPrefix: string;
        readonly pipelineStagesCount: (passed: number, total: number) => string;
      };
      readonly ggufPicker: {
        readonly browseButton: string;
        readonly dropTitle: string;
        readonly dropSubtitle: string;
        readonly dropActive: string;
        readonly selectedBadge: string;
      };
      readonly trustRootUi: {
        readonly sectionLabel: string;
        readonly validKeysCount: (count: number) => string;
        readonly emptyError: string;
        readonly invalidError: (detail: string | null) => string;
        readonly saveProfileButton: string;
        readonly renameButton: string;
        readonly deleteButton: string;
        readonly importButton: string;
        readonly importInputAriaLabel: string;
        readonly exportButton: string;
        readonly profileNamePlaceholder: string;
        readonly saveConfirmButton: string;
        readonly renameConfirmButton: string;
      };
      readonly validation: {
        readonly attestationEmpty: string;
        readonly attestationInvalidJson: string;
        readonly trustRootEmpty: string;
        readonly trustRootInvalidJson: string;
      };
    };
    readonly header: {
      readonly title: string;
      readonly lede: string;
      readonly verifierStatus: {
        readonly loading: string;
        readonly ready: string;
        readonly failed: string;
      };
    };
    readonly wasmFailedCard: {
      readonly title: string;
      readonly retryButton: string;
      readonly detailsAriaLabel: string;
    };
    readonly attestationForm: {
      readonly title: string;
      readonly description: string;
      readonly dropzoneLabel: string;
      readonly dropzoneDescription: string;
      readonly dropzoneButton: string;
      readonly loadedFilesAriaLabel: string;
      readonly removeFileAriaLabel: (fileName: string) => string;
      readonly fileLoadedAnnouncement: (fileName: string, role: string) => string;
      readonly noValidFileAnnouncement: string;
      readonly fileRemovedAnnouncement: (fileName: string) => string;
      readonly manualEditorToggle: string;
      readonly attestationLabel: string;
      readonly attestationPlaceholder: string;
      readonly trustRootLabel: string;
      readonly trustRootPlaceholder: string;
      readonly submitButton: string;
      readonly loadSampleButton: string;
      readonly tamperDemoButton: string;
      readonly loadingHint: string;
      readonly verifyingHint: string;
    };
    readonly verificationFailureCard: {
      readonly title: string;
      readonly detailsAriaLabel: string;
    };
    readonly reportCard: {
      readonly title: string;
      readonly verdicts: {
        readonly verified: string;
        readonly partial: string;
        readonly error: string;
      };
      readonly allStagesPassed: string;
      readonly stagesFailed: (failed: number, total: number) => string;
      readonly stagePassed: string;
      readonly stageFailed: string;
      readonly stages: {
        readonly sha256: string;
        readonly signature: string;
        readonly inclusion: string;
        readonly quorum: string;
      };
      readonly causeLabel: string;
      readonly detailsAriaLabel: string;
      readonly copyJsonButton: string;
      readonly copiedJsonButton: string;
      readonly downloadJsonButton: string;
      readonly copyJsonSuccessAnnouncement: string;
      readonly copyJsonErrorAnnouncement: string;
      readonly downloadJsonAnnouncement: (filename: string) => string;
    };
    readonly ggufForm: {
      readonly title: string;
      readonly badgeAvailable: string;
      readonly badgeUnavailable: string;
      readonly description: string;
      readonly pathLabel: string;
      readonly pathPlaceholder: string;
      readonly desktopRequiredNote: string;
      readonly selectFileButton: string;
      readonly dropzoneTitle: string;
      readonly dropzoneTitleDragging: string;
      readonly dropzoneSubtitle: string;
      readonly submitButton: string;
      readonly inspectingHint: string;
      readonly chooseFileButton: string;
      readonly copyDigestLabel: string;
      readonly copiedDigestLabel: string;
      readonly copyDigestAnnouncement: string;
      readonly copyFailedAnnouncement: string;
    };
    readonly ggufAttestation: {
      readonly title: string;
      readonly sizeCapNote: string;
      readonly sizeCapExceededBanner: string;
      readonly verifyButton: string;
      readonly verifyingHint: string;
      readonly verifyAnotherButton: string;
      readonly manualJsonToggle: string;
      readonly headerLabel: string;
      readonly linkLabel: string;
      readonly linkMatches: string;
      readonly linkMismatch: string;
      readonly linkAbsent: string;
      readonly payloadIsModelLabel: string;
      readonly yesLabel: string;
      readonly noLabel: string;
      readonly failedTitle: string;
      readonly failedDetailsAriaLabel: string;
    };
    readonly inspectionCard: {
      readonly unavailableTitle: string;
      readonly unavailableDescription: string;
      readonly failedTitle: string;
      readonly failedDetailsAriaLabel: string;
      readonly reportTitle: string;
      readonly headerValidBadge: string;
      readonly headerInvalidBadge: string;
      readonly staleBadge: string;
      readonly copyButton: string;
      readonly copiedButton: string;
      readonly copyDigestAriaLabel: (label: string) => string;
      readonly copiedAnnouncement: (label: string) => string;
      readonly readFromPrefix: string;
      readonly absentValue: string;
      readonly facts: {
        readonly digest: string;
        readonly bytes: string;
        readonly magic: string;
        readonly magicValid: string;
        readonly magicInvalid: string;
        readonly version: string;
        readonly tensors: string;
        readonly metadataKv: string;
      };
      readonly headerCauseLabel: string;
      readonly headerDetailsAriaLabel: string;
    };
    readonly updatesCard: {
      readonly title: string;
      readonly badgeAvailable: string;
      readonly badgeUnavailable: string;
      readonly description: string;
      readonly desktopRequiredNote: string;
      readonly checkButton: string;
      readonly checkingHint: string;
      readonly installingHint: string;
      readonly closeDrawerAriaLabel: string;
      readonly topbarTriggerAriaLabel: string;
      readonly staleBadge: string;
    };
    readonly updateResultCard: {
      readonly failedTitle: string;
      readonly failedBadge: string;
      readonly retryButton: string;
      readonly failedDetailsAriaLabel: string;
      readonly unavailableTitle: string;
      readonly unavailableBadge: string;
      readonly unavailableDescription: string;
      readonly noReleaseTitle: string;
      readonly noReleaseBadge: string;
      readonly noReleaseDescription: string;
      readonly availableTitle: string;
      readonly currentTitle: string;
      readonly availableBadge: (version: string) => string;
      readonly currentBadge: string;
      readonly availableSummary: (currentVersion: string, latestVersion: string) => string;
      readonly currentSummary: (currentVersion: string, publishedVersion: string) => string;
      readonly facts: {
        readonly currentVersion: string;
        readonly publishedVersion: string;
        readonly assetName: string;
        readonly assetKind: string;
        readonly publishedAt: string;
        readonly notDeclared: string;
      };
      readonly notesLabel: string;
      readonly installButton: string;
      readonly confirmInstallButton: string;
      readonly cancelInstallButton: string;
      readonly confirmInstallNotice: (version: string) => string;
      readonly downloadingLabel: string;
      readonly startingDownloadLabel: string;
      readonly finalizingInstallLabel: string;
      readonly progressAriaLabel: string;
      readonly installedBadge: string;
      readonly installedRestartNotice: (version: string) => string;
      readonly restartNowButton: string;
      readonly restartingLabel: string;
      readonly restartFailedNotice: string;
      readonly installFailedTitle: string;
      readonly installFailedDetailsAriaLabel: string;
      readonly installUnavailable: string;
    };
    readonly updatesDrawer: {
      readonly topbarLabel: (version: string) => string;
      readonly topbarAvailableLabel: (version: string) => string;
      readonly topbarAriaLabel: (version: string, available: boolean) => string;
      readonly subtitleDesktop: (version: string) => string;
      readonly subtitleBrowser: (version: string) => string;
      readonly closeAriaLabel: string;
      readonly checkOnStartupLabel: string;
      readonly checkNowButton: string;
      readonly idleTitle: string;
      readonly idleDescription: string;
      readonly releaseNotesLabel: string;
    };
    readonly technicalDetails: {
      readonly toggleLabel: string;
      readonly troubleshootingLinkLabel: string;
      readonly troubleshootingLinkAriaLabel: string;
    };
    readonly errorBoundary: {
      readonly title: string;
      readonly description: string;
      readonly detailsAriaLabel: string;
      readonly unknownRenderError: string;
      readonly retryButton: string;
      readonly reloadButton: string;
    };
    readonly ovb: {
      readonly skipToMain: string;
      readonly navAriaLabel: string;
      readonly topbarShieldTitle: string;
      readonly navVerifier: string;
      readonly navGgufModel: string;
      readonly navTamperLab: string;
      readonly navLegacyJson: string;
      readonly navSwitchMode: string;
      readonly title: string;
      readonly subtitle: string;
      readonly wasmReady: string;
      readonly wasmLoading: string;
      readonly wasmRecovering: string;
      readonly wasmFailed: string;
      readonly pqcBadge: string;
      readonly switchToLegacy: string;
      readonly switchToOvb: string;
      readonly bundleCardTitle: string;
      readonly bundleFormatTag: string;
      readonly emptyTitle: string;
      readonly emptyHint: string;
      readonly selectBundleButton: string;
      readonly trySampleButton: string;
      readonly sampleBadge: string;
      readonly sampleNotice: (bundleName: string) => string;
      readonly sampleUploadButton: string;
      readonly dropHint: string;
      readonly receiptsUnit: string;
      readonly reverifyButton: string;
      readonly loadAnotherButton: string;
      readonly cancelButton: string;
      readonly dismissErrorAriaLabel: string;
      readonly diagnosticDocsAriaLabel: (code: string) => string;
      readonly recoveryModal: {
        readonly closeAriaLabel: string;
        readonly timeoutLimitTag: (bundleName: string, timeoutSeconds: number) => string;
        readonly crashTag: (bundleName: string) => string;
        readonly dismissButton: string;
        readonly loadAnotherButton: string;
        readonly retryButton: string;
      };
      readonly resultsTitle: string;
      readonly reportLocaleLabel: (locale: string) => string;
      readonly verifyingLabel: string;
      readonly retryButton: string;
      readonly restartVerifierButton: string;
      readonly dismissErrorButton: string;
      readonly verificationFailedBadge: string;
      readonly verificationInterruptedBadge: string;
      readonly verificationInterruptedTitle: string;
      readonly verificationInterruptedDescription: string;
      readonly checklistUnavailableTitle: string;
      readonly checklistUnavailableDescription: string;
      readonly verdictPassed: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) => string;
      readonly verdictFailed: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) => string;
      readonly verdictInvalidFormat: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) => string;
      readonly verdictPolicyViolation: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) => string;
      readonly verdictUntrustedSigner: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) => string;
      readonly verdicts: {
        readonly verified: {
          readonly title: string;
          readonly description: string;
        };
        readonly invalid_format: {
          readonly title: string;
          readonly description: string;
        };
        readonly policy_violation: {
          readonly title: string;
          readonly description: string;
        };
        readonly integrity_violation: {
          readonly title: string;
          readonly description: string;
        };
        readonly untrusted_signer: {
          readonly title: string;
          readonly description: string;
          readonly configureTrustRootButton: string;
          readonly trustSignerButton: string;
        };
      };
      readonly trustSignerModal: {
        readonly title: string;
        readonly description: string;
        readonly closeAriaLabel: string;
        readonly fingerprintLabel: string;
        readonly publicKeyLabel: string;
        readonly targetSectionLabel: string;
        readonly targetAppendOption: (profileName: string) => string;
        readonly targetAppendSessionOption: (profileName: string) => string;
        readonly targetCreateOption: string;
        readonly targetReadonlyHint: (presetName: string) => string;
        readonly profileNameLabel: string;
        readonly profileNamePlaceholder: string;
        readonly profileNameRequiredError: string;
        readonly defaultClonedProfileName: (baseName: string, shortFingerprint: string) => string;
        readonly clonedProfileDescription: (baseName: string, shortFingerprint: string) => string;
        readonly outOfBandCheckboxLabel: string;
        readonly sessionOnlyNotice: string;
        readonly activeSessionNotice: string;
        readonly validationFailedFallback: string;
        readonly emptySignerKeyError: string;
        readonly invalidTrustRootJsonError: string;
        readonly trustRootMustBeArrayError: string;
        readonly cancelButton: string;
        readonly confirmButton: string;
        readonly confirmingButton: string;
        readonly announceProfileCreated: (profileName: string) => string;
        readonly announceProfileUpdated: (profileName: string) => string;
        readonly announceSessionProfileUpdated: (profileName: string) => string;
      };
      readonly configureTrustRootButton: string;
      readonly phases: {
        readonly zip_parse: string;
        readonly manifest_cbor: string;
        readonly mldsa65_signature: string;
        readonly bundle_id: string;
        readonly file_integrity: string;
        readonly wasm_digest: string;
        readonly execution_policy: string;
        readonly afir_receipts: string;
        readonly mmr_consistency: string;
        readonly final_verdict: string;
      };
      readonly phasePassed: string;
      readonly phaseFailed: string;
      readonly phaseRejected: string;
      readonly phaseAfirReceipts: (receiptCount: number) => string;
      readonly checks: Readonly<Record<string, string>>;
      readonly receiptCheckLabel: (receiptId: string, path: string) => string;
      readonly diagnostics: Readonly<
        Record<string, (params: Readonly<Record<string, string>>) => string>
      >;
      readonly tamperTitle: string;
      readonly tamperCollapsedHint: string;
      readonly tamperExpandedHint: string;
      readonly tamperDescription: (receiptNumber: string) => string;
      readonly tamperReceiptSelectLabel: string;
      readonly tamperNoReceiptsNotice: string;
      readonly tamperEmptyReceipts: string;
      readonly tamperLabBundleSummaryLabel: string;
      readonly tamperReceiptLabel: (receiptNumber: string) => string;
      readonly tamperByteAltered: string;
      readonly tamperFailedError: string;
      readonly tamperButton: string;
      readonly restoreButton: string;
      readonly restoreDemoButton: string;
      readonly multiFileNotice: (loadedName: string, ignoredCount: number) => string;
      readonly errorDetailsAriaLabel: string;
      readonly metadataTitle: string;
      readonly metadataBundleId: string;
      readonly metadataAlgorithm: string;
      readonly metadataMmrRoot: string;
      readonly metadataComputedMmrRoot: string;
      readonly metadataComputedMmrMismatch: string;
      readonly metadataWasmDigest: string;
      readonly metadataPolicyDigest: string;
      readonly metadataSignerKeyFingerprint: string;
      readonly metadataSignerPublicKey: string;
      readonly metadataFormatVersion: string;
      readonly metadataReceiptCount: string;
      readonly metadataArchiveBytes: string;
      readonly metadataMmrMatchLabel: string;
      readonly metadataMmrMatched: string;
      readonly metadataMmrMismatch: string;
      readonly metadataMmrUnavailable: string;
      readonly metadataUnavailable: string;
      readonly metadataReceipts: string;
      readonly metadataReceiptsVerified: (count: number) => string;
      readonly openTamperLabLink: string;
      readonly expandAllButton: string;
      readonly collapseAllButton: string;
      readonly copyJsonButton: string;
      readonly copyJsonCopied: string;
      readonly exportJsonButton: string;
      readonly jsonCopiedAnnouncement: string;
      readonly jsonExportedAnnouncement: (filename: string) => string;
      readonly copyFailedAnnouncement: string;
      readonly checkPassed: string;
      readonly checkFailed: string;
      readonly noChecksInPhase: string;
      readonly receiptsSectionSummary: (shown: number, total: number) => string;
      readonly receiptsFailedOnlyLabel: string;
      readonly receiptsAllPassedEmpty: string;
      readonly receiptExpectedLabel: string;
      readonly receiptActualLabel: string;
      readonly copyDigestAriaLabel: (label: string) => string;
      readonly copiedAnnouncement: (label: string) => string;
      readonly copyErrorAnnouncement: (label: string) => string;
      readonly revealFullValueAriaLabel: (label: string) => string;
      readonly hideFullValueAriaLabel: (label: string) => string;
      readonly invalidFileError: string;
      readonly legacySubtitle: string;
      readonly tabsAriaLabel: string;
      readonly tabPhases: (passedPhases: number, totalPhases: number) => string;
      readonly tabReceipts: (receiptCount: number) => string;
      readonly tabMetadata: string;
      readonly tabRawJson: string;
      readonly exportCsvButton: string;
      readonly exportSarifButton: string;
      readonly printSummaryButton: string;
      readonly copyButton: string;
      readonly copiedLabel: string;
      readonly copyFieldAriaLabel: (fieldLabel: string) => string;
      readonly downloadJsonButton: string;
      readonly filterAll: (count: number) => string;
      readonly filterPassed: (count: number) => string;
      readonly filterFailed: (count: number) => string;
      readonly phaseFilterAriaLabel: string;
      readonly phaseExpandAriaLabel: (phaseLabel: string) => string;
      readonly phaseNoChecks: string;
      readonly phaseEmptyFailed: string;
      readonly receiptsSearchPlaceholder: string;
      readonly receiptsSearchAriaLabel: string;
      readonly receiptsFilterAriaLabel: string;
      readonly receiptsMmrMismatchWarning: string;
      readonly receiptsEmpty: string;
      readonly receiptsTableAriaLabel: string;
      readonly receiptsColIndex: string;
      readonly receiptsColPath: string;
      readonly receiptsColId: string;
      readonly receiptsColActualDigest: string;
      readonly receiptsColExpectedDigest: string;
      readonly receiptsColStatus: string;
      readonly receiptsColActions: string;
      readonly receiptStatusPassed: string;
      readonly receiptStatusFailed: string;
      readonly receiptTamperAction: string;
      readonly receiptTamperedBadge: string;
      readonly receiptTamperAriaLabel: (receiptPath: string) => string;
      readonly rawJsonTitle: string;
      readonly rawJsonDescription: string;
      readonly noReportPlaceholder: string;
      readonly batch: {
        readonly dropzoneTitle: string;
        readonly dropzoneSubtitle: string;
        readonly reverifyAllButton: string;
        readonly addFilesButton: string;
        readonly selectFolderButton: string;
        readonly directoryFallbackNotice: string;
        readonly workersLabel: string;
        readonly workersAriaLabel: string;
        readonly failFastLabel: string;
        readonly haltedOnFailure: string;
        readonly historyTitle: string;
        readonly historyTableAriaLabel: string;
        readonly summaryCounts: (
          total: number,
          passed: number,
          failed: number,
          pending: number,
          skipped?: number,
        ) => string;
        readonly progressLabel: (completed: number, total: number) => string;
        readonly cancelQueueButton: string;
        readonly clearHistoryButton: string;
        readonly exportJsonButton: string;
        readonly exportCsvButton: string;
        readonly exportSarifButton: string;
        readonly filtersAriaLabel: string;
        readonly filterTabsAriaLabel: string;
        readonly filterAll: (count: number) => string;
        readonly filterVerified: (count: number) => string;
        readonly filterPassed: (count: number) => string;
        readonly filterFailed: (count: number) => string;
        readonly filterSkipped: (count: number) => string;
        readonly filterPending: (count: number) => string;
        readonly searchPlaceholder: string;
        readonly searchAriaLabel: string;
        readonly noFilterMatches: string;
        readonly intakeLoadedFromFolder: (count: number, rootName: string) => string;
        readonly intakeLoadedFiles: (count: number) => string;
        readonly intakeIgnoredFiles: (count: number) => string;
        readonly intakeTruncatedDepth: (maxDepth: number) => string;
        readonly intakeTruncatedCount: (maxFiles: number) => string;
        readonly intakeNoOvbFound: string;
        readonly staleNotice: string;
        readonly staleBadge: string;
        readonly emptyHistory: string;
        readonly colBundle: string;
        readonly colSize: string;
        readonly colReceipts: string;
        readonly colVerdict: string;
        readonly colPhases: string;
        readonly colActions: string;
        readonly statusQueued: string;
        readonly statusVerifying: string;
        readonly statusVerified: string;
        readonly statusFailed: string;
        readonly statusUntrustedSigner: string;
        readonly statusError: string;
        readonly statusCancelled: string;
        readonly statusSkipped: string;
        readonly actionInspect: string;
        readonly actionReverify: string;
        readonly actionRemove: string;
        readonly inspectAriaLabel: (name: string) => string;
        readonly reverifyAriaLabel: (name: string) => string;
        readonly removeAriaLabel: (name: string) => string;
        readonly evictedBytesHint: string;
        readonly announceBatchStart: (count: number) => string;
        readonly announceItemComplete: (
          index: number,
          total: number,
          name: string,
          verdict: string,
        ) => string;
        readonly announceBatchComplete: (total: number, passed: number, failed: number) => string;
        readonly announceQueueCancelled: (cancelledCount: number) => string;
        readonly announceHistoryCleared: string;
        readonly announceExportedJson: (filename: string) => string;
        readonly announceExportedCsv: (filename: string) => string;
        readonly announceExportedSarif: (filename: string) => string;
        readonly sarifBundleError: string;
      };
    };
    readonly ggufWorkbench: {
      readonly sidebarTitle: string;
      readonly sidebarEmpty: string;
      readonly clearModelsButton: string;
      readonly clearModelsAriaLabel: string;
      readonly removeModelAriaLabel: (name: string) => string;
      readonly dialogFilterName: string;
      readonly inspectFileButton: string;
      readonly inspectingButton: string;
      readonly dropzoneHint: string;
      readonly dropzoneActive: string;
      readonly emptyStateTitle: string;
      readonly emptyStateDescription: string;
      readonly browserFallbackTitle: string;
      readonly browserFallbackDescription: string;
      readonly browserFallbackBadge: string;
      readonly statusVerified: string;
      readonly statusStale: string;
      readonly statusHeaderValid: string;
      readonly statusAttention: string;
      readonly statusCalibratedAbstention: string;
      readonly statusRuntimeError: string;
      readonly statusFailed: string;
      readonly abstentionBannerTitle: string;
      readonly abstentionRuleLabel: (ruleId: string, version?: string) => string;
      readonly abstentionConfirmAction: string;
      readonly runtimeErrorBannerTitle: string;
      readonly runtimeErrorCodeLabel: (code: string) => string;
      readonly runtimeErrorRetryAction: string;
      readonly staleBannerText: string;
      readonly reverifyNowButton: string;
      readonly copyDigestButton: string;
      readonly copiedDigestButton: string;
      readonly headerVersionBadge: (version: number, tensors: number) => string;
      readonly headerInvalidBadge: string;
      readonly bindingFullPayloadBadge: string;
      readonly bindingStreamingDigestBadge: string;
      readonly bindingNotVerifiedBadge: string;
      readonly tabsAriaLabel: string;
      readonly tabOverview: string;
      readonly tabMetadataKv: string;
      readonly tabAttestation: string;
      readonly overviewArchitecture: string;
      readonly overviewFileSize: string;
      readonly overviewFormatVersion: string;
      readonly overviewTensors: string;
      readonly overviewKvCount: string;
      readonly overviewBindingMode: string;
      readonly overviewPath: string;
      readonly overviewUnknownArchitecture: string;
      readonly overviewHeaderErrorTitle: string;
      readonly quantizationSummaryTitle: string;
      readonly quantizationDominantLabel: string;
      readonly quantizationParametersLabel: string;
      readonly quantizationWeightsMemoryLabel: string;
      readonly quantizationContextLengthLabel: string;
      readonly quantizationBreakdownLabel: string;
      readonly quantizationUnknown: string;
      readonly quantizationWeightsOnlyNote: string;
      readonly quantizationPartialPrefixNotice: string;
      readonly quantizationPartialTensorsNotice: (inspected: number, declared: number) => string;
      readonly quantizationTensorCountLabel: (count: number) => string;
      readonly metadataSearchPlaceholder: string;
      readonly metadataSearchAriaLabel: string;
      readonly metadataCountSummary: (shown: number, total: number) => string;
      readonly metadataColumnKey: string;
      readonly metadataColumnType: string;
      readonly metadataColumnValue: string;
      readonly metadataEmpty: string;
      readonly metadataNoMatch: string;
      readonly metadataTruncatedNotice: string;
      readonly metadataErrorNotice: (message: string) => string;
      readonly metadataEntryTruncatedTag: string;
      readonly attestationDropzoneTitle: string;
      readonly attestationDropzoneDescription: string;
      readonly attestationDropzoneButton: string;
      readonly attestationJsonLabel: string;
      readonly attestationJsonPlaceholder: string;
      readonly attestationTrustRootLabel: string;
      readonly attestationTrustRootPlaceholder: string;
      readonly attestationVerifyButton: string;
      readonly attestationVerifyingButton: string;
      readonly attestationStreamingNote: string;
      readonly attestationFullPayloadNote: string;
      readonly attestationDigestLinkLabel: string;
      readonly attestationDigestLinkMatched: string;
      readonly attestationDigestLinkMismatch: string;
      readonly attestationDigestLinkUnavailable: string;
      readonly attestationVerdictPassed: string;
      readonly attestationVerdictFailed: string;
      readonly attestationPayloadModeLabel: string;
      readonly attestationPayloadFullValue: string;
      readonly attestationPayloadStreamingValue: string;
      readonly overrideLabel: (source: string) => string;
      readonly overrideFallbackSource: string;
      readonly overrideRevertButton: string;
      readonly overrideSaveButton: string;
      readonly overrideGlobalMutedLabel: string;
      readonly attestationStaleNotice: string;
      readonly attestationReverifyButton: string;
      readonly footerLocalOnly: string;
      readonly footerSessionOnly: string;
      readonly footerChunkInfo: string;
      readonly footerWebChunkInfo: string;
      readonly streamingProgressLabel: (
        processed: string,
        total: string,
        percent: number,
      ) => string;
      readonly cancelStreamingButton: string;
      readonly loadSampleModelButton: string;
      readonly exportToolbarAriaLabel: string;
      readonly exportJsonButton: string;
      readonly exportCsvButton: string;
      readonly exportSarifButton: string;
      readonly exportPrintButton: string;
      readonly exportStaleHint: string;
      readonly replicationPanelTitle: string;
      readonly replicationPanelDescription: string;
      readonly replicationVerifyButton: string;
      readonly replicationClearButton: string;
      readonly replicationVerdictReplicated: string;
      readonly replicationVerdictDrift: string;
      readonly replicationVerdictInvalid: string;
      readonly replicationDegradationWarningTitle: string;
      readonly replicationDiffTableAriaLabel: string;
      readonly replicationColumnField: string;
      readonly replicationColumnLocal: string;
      readonly replicationColumnExternal: string;
      readonly replicationColumnDelta: string;
      readonly replicationColumnStatus: string;
      readonly replicationStatusMatched: string;
      readonly replicationStatusDivergent: string;
      readonly replicationStatusWithinTolerance: string;
      readonly replicationStatusDrift: string;
      readonly replicationSourceLabel: (source: string) => string;
      readonly sarif: {
        readonly headerInvalidShortDescription: string;
        readonly headerInvalidFallback: string;
        readonly metadataErrorShortDescription: string;
        readonly digestMismatchShortDescription: string;
        readonly digestMismatchFallback: (expectedHex: string, computedHex: string) => string;
        readonly stageFailed: {
          readonly sha256: string;
          readonly signature: string;
          readonly inclusion: string;
          readonly quorum: string;
        };
        readonly attestationFailedShortDescription: string;
        readonly attestationFailedFallback: string;
        readonly unattestedShortDescription: string;
        readonly unattestedMessage: string;
      };
    };
  };
  readonly intake: {
    readonly roles: {
      readonly attestation: string;
      readonly trustRoot: string;
      readonly bundle: string;
    };
    readonly errors: {
      readonly ovbUnsupported: (fileName: string) => string;
      readonly zipUnsupported: (fileName: string) => string;
      readonly fileTooLarge: (fileName: string, formattedSize: string) => string;
      readonly readFailed: (fileName: string) => string;
      readonly invalidJson: (fileName: string) => string;
      readonly unknownShape: (fileName: string) => string;
    };
  };
  readonly trustRoots: {
    readonly presets: {
      readonly officialName: string;
      readonly officialDescription: string;
      readonly devLocalName: string;
      readonly devLocalDescription: string;
    };
    readonly defaultCustomDescription: string;
    readonly defaultSessionDescription: string;
    readonly defaultImportedName: string;
    readonly notices: {
      readonly storageUnavailable: string;
      readonly storageBlocked: string;
      readonly corruptedReset: string;
      readonly saveUnavailable: string;
      readonly saveFailed: string;
    };
    readonly importErrors: {
      readonly fileTooLarge: (fileName: string) => string;
      readonly readFailed: (fileName: string) => string;
    };
    readonly topbar: {
      readonly pillLabel: (profileName: string) => string;
      readonly pillAriaLabel: (profileName: string) => string;
    };
    readonly summaryBar: {
      readonly label: string;
      readonly validKeys: (keyCount: number) => string;
      readonly invalidProfile: string;
      readonly validating: string;
      readonly unverified: string;
      readonly manageButton: string;
      readonly sessionOnlyBadge: string;
      readonly savePermanentlyButton: string;
      readonly switchBackButton: string;
      readonly sessionScopeNote: string;
      readonly exploratoryVerdictOrigin: string;
      readonly signedPreregVerdictOrigin: string;
    };
    readonly drawer: {
      readonly title: string;
      readonly subtitle: string;
      readonly closeAriaLabel: string;
      readonly ovbScopeNote: string;
      readonly importButton: string;
      readonly importInputAriaLabel: string;
      readonly newProfileButton: string;
      readonly builtInSectionTitle: string;
      readonly sessionSectionTitle: string;
      readonly sessionCount: (count: number) => string;
      readonly savePermanentlyButton: string;
      readonly readOnlyBadge: string;
      readonly inspectJsonButton: string;
      readonly hideJsonButton: string;
      readonly readOnlyNotice: string;
      readonly readOnlyJsonLabel: (profileName: string) => string;
      readonly duplicateAsCustomButton: string;
      readonly duplicateProfileName: (sourceName: string) => string;
      readonly customSectionTitle: string;
      readonly savedCount: (count: number) => string;
      readonly emptyCustomMessage: string;
      readonly keyCount: (count: number) => string;
      readonly activeWithKeys: (keyCount: number) => string;
      readonly activeInvalid: string;
      readonly activeValidating: string;
      readonly useProfileButton: string;
      readonly editJsonButton: string;
      readonly renameButton: string;
      readonly exportButton: string;
      readonly deleteButton: string;
      readonly fingerprintsLabel: string;
      readonly noFingerprints: string;
      readonly editor: {
        readonly createTitle: string;
        readonly importTitle: string;
        readonly editTitle: (profileName: string) => string;
        readonly nameLabel: string;
        readonly namePlaceholder: string;
        readonly descriptionLabel: string;
        readonly descriptionPlaceholder: string;
        readonly jsonLabel: string;
        readonly jsonPlaceholder: string;
        readonly validationPending: string;
        readonly validationUnavailable: string;
        readonly validationValid: (keyCount: number) => string;
        readonly validationInvalidPrefix: string;
        readonly nameRequiredError: string;
        readonly saveButton: string;
        readonly saveAndActivateButton: string;
        readonly cancelButton: string;
      };
      readonly rename: {
        readonly inputAriaLabel: string;
        readonly saveButton: string;
        readonly cancelButton: string;
      };
    };
    readonly picker: {
      readonly profileLabel: string;
      readonly builtInBadge: string;
      readonly customBadge: string;
      readonly sessionBadge: string;
      readonly importButton: string;
      readonly exportButton: string;
      readonly renameButton: string;
      readonly deleteButton: string;
      readonly saveAsProfileButton: string;
      readonly updateProfileButton: string;
      readonly saveButton: string;
      readonly cancelButton: string;
      readonly profileNameLabel: string;
      readonly profileNamePlaceholder: string;
      readonly validatingKeys: string;
      readonly validKeysCount: (count: number) => string;
      readonly invalidTrustRoot: string;
      readonly importValidationFailed: string;
      readonly emptyNameError: string;
      readonly dropzoneSavePrompt: (suggestedName: string) => string;
      readonly expandButton: string;
      readonly collapseButton: string;
      readonly activeKeysLabel: string;
      readonly scopeNote: string;
      readonly newProfileButton: string;
    };
    readonly view: {
      readonly readOnlyNotice: string;
      readonly duplicateButton: string;
      readonly duplicateProfileName: (profileName: string) => string;
      readonly sessionNotice: string;
      readonly savePermanentlyButton: string;
    };
    readonly deleteDialog: {
      readonly title: string;
      readonly description: (profileName: string) => string;
      readonly sessionWarning: string;
      readonly customWarning: string;
      readonly closeAriaLabel: string;
      readonly cancelButton: string;
      readonly confirmButton: string;
    };
  };
  readonly errors: {
    readonly adapter: {
      readonly ggufUnexpectedShape: string;
      readonly ggufTimeout: (duration: string) => string;
      readonly modelAttestationUnexpectedShape: string;
      readonly updaterUnexpectedShape: string;
      readonly updaterUnknownHandle: string;
      readonly updaterTimeout: (duration: string) => string;
    };
    readonly fallbackDetail: string;
    readonly wasm: {
      readonly fetchFailed: ErrorMessageEntry;
      readonly unsupported: ErrorMessageEntry;
      readonly unknown: ErrorMessageEntry;
    };
    readonly verification: {
      readonly malformedJson: ErrorMessageEntry;
      readonly sha256Mismatch: ErrorMessageEntry;
      readonly invalidSignature: ErrorMessageEntry;
      readonly invalidInclusion: ErrorMessageEntry;
      readonly insufficientQuorum: ErrorMessageEntry;
      readonly unknown: ErrorMessageEntry;
    };
    readonly ovb: {
      readonly fileEmpty: ErrorMessageEntry;
      readonly fileTooLarge: ErrorMessageEntry;
      readonly invalidArchive: ErrorMessageEntry;
      readonly readFailed: ErrorMessageEntry;
      readonly tamperFailed: ErrorMessageEntry;
      readonly workerCrash: ErrorMessageEntry;
      readonly workerTimeout: ErrorMessageEntry;
      readonly cancelled: ErrorMessageEntry;
      readonly unknown: ErrorMessageEntry;
    };
    readonly gguf: {
      readonly fileNotFound: ErrorMessageEntry;
      readonly permissionDenied: ErrorMessageEntry;
      readonly notRegularFile: ErrorMessageEntry;
      readonly fileTooLarge: ErrorMessageEntry;
      readonly invalidTrustRoot: ErrorMessageEntry;
      readonly invalidHeader: ErrorMessageEntry;
      readonly unexpectedShape: ErrorMessageEntry;
      readonly unknown: ErrorMessageEntry;
    };
    readonly updater: {
      readonly networkTimeout: ErrorMessageEntry;
      readonly unsupportedPlatform: ErrorMessageEntry;
      readonly invalidManifest: ErrorMessageEntry;
      readonly unexpectedShape: ErrorMessageEntry;
      readonly unknown: ErrorMessageEntry;
    };
  };
}

export type I18nCatalog = MessageCatalog;
