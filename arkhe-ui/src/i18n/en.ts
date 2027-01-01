/**
 * Typed English (en) message catalog for the Arkhe UI.
 *
 * Zero external i18n dependencies: all keys are checked at compile time against
 * `MessageCatalog` and validated by tests for structural parity and absence of
 * internal jargon, literal backticks, crate names, IPC commands, or CLI commands.
 */
import type { MessageCatalog } from './types';

export const EN: MessageCatalog = {
  documentTitle: 'Arkhe — Attestation verification',
  shell: {
    brand: 'ARKHE // OS',
    modeToggle: {
      groupAriaLabel: 'System exposure level',
      basic: 'Basic Mode',
      advanced: 'Advanced Mode',
    },
    themeToggle: {
      groupAriaLabel: 'Theme',
      system: 'System',
      light: 'Light',
      dark: 'Dark',
    },
    localeSelector: {
      ariaLabel: 'Interface language',
      options: {
        'pt-BR': 'Português (BR)',
        'pt-PT': 'Português (PT)',
        en: 'English',
      },
    },
    topNav: {
      skipToMain: 'Skip to main content',
      searchAriaLabel: 'Search ledger',
      mobileSearchAriaLabel: 'Search system',
      searchPlaceholder: 'Search ledger…',
      closeSearchAriaLabel: 'Close search',
      rootValidated: 'Trust root validated',
      hitlOverride: 'Human control (safe lock)',
      docsLinkLabel: 'Docs',
      docsLinkAriaLabel: 'Open documentation (opens in a new tab)',
      actions: {
        terminal: 'System terminal',
        shield: 'Kernel shield',
        vault: 'Vault locked',
      },
    },
    sideNav: {
      ariaLabel: 'Primary navigation',
      drawerTitle: 'Navigation',
      drawerDescription: 'Main workspace sections',
      openDrawerAriaLabel: 'Open navigation',
      closeDrawerAriaLabel: 'Close navigation',
      tabs: {
        overview: 'Overview',
        artifacts: 'Artifacts',
        models: 'Models',
        ledger: 'Ledger',
        gates: 'Gates',
        forensics: 'Forensics',
        wormgraph: 'Graph',
        network: 'Network',
        keys: 'Keys',
        settings: 'Settings',
      },
    },
    appLauncher: {
      triggerAriaLabel: 'Switch application',
      menuAriaLabel: 'Arkhe ecosystem',
      menuHeading: 'Arkhe ecosystem',
    },
  },
  surfaces: {
    core: {
      name: 'Arkhe-Intra Core',
      description: 'Documents and evidence core',
    },
    enterprise: {
      name: 'Arkhe Enterprise',
      description: 'Enterprise governance and compliance',
    },
    govtech: {
      name: 'Arkhe GovTech',
      description: 'Public-sector compliance and operations',
    },
  },
  cockpit: {
    tau: {
      CONFIRMADO: 'Confirmed',
      DERIVADO: 'Derived',
      HIPÓTESE: 'Hypothesis',
      REPORTADO: 'Reported',
      'NÃO ENCONTRADO': 'Not found',
    },
    tauSrOnlyPrefix: 'Epistemic tau status:',
    tauDegraded: 'ACAL degraded',
    oodMode: {
      labels: {
        nominal: 'Nominal',
        'ood-hold': 'OOD-HOLD',
        recovering: 'Recovering',
      },
      nominalSummary: 'Nominal operation within the validated envelope.',
      oodHoldTitle: 'OOD-HOLD — autonomous actions paused',
      oodHoldSummary:
        'The agent paused autonomous actions because the runtime detected operation outside the validated envelope. No critical action will execute until the envelope is verified and recovered.',
      oodHoldStepsHeading: 'Verification and recovery steps:',
      oodHoldSteps: [
        'Inspect telemetry and evidence for the deviation outside the validated envelope.',
        'Confirm return to the validated domain and integrity of layers L0–L9.',
        'Wait for transition to Recovering and revalidation before resuming autonomous actions.',
      ],
      recoveringTitle: 'Recovering — intermediate validation in progress',
      recoveringSummary:
        'The runtime is returning to the validated envelope in an intermediate state. Epistemic status remains provisional (Hypothesis) until all checks complete.',
      recoveringStepsHeading: 'Checks in progress:',
      recoveringSteps: [
        'Monitor revalidation of proof steps and quorum before treating status as Nominal.',
      ],
    },
    acalTau: {
      CONFIRMADO: 'CONFIRMED',
      REPORTADO: 'REPORTED',
      DERIVADO: 'DERIVED',
      HIPOTESE: 'HYPOTHESIS',
      NAO_ENCONTRADO: 'NOT FOUND',
    },
    observationalOnlyNotice:
      'ACAL monitoring is strictly observational (functional indicators only; does not establish phenomenal consciousness or sentience).',
    functionalIndicatorNotice:
      'ACAL functional indicators (GWT+HOT, AST, τ): mathematical and operational measurements — they do not imply phenomenal consciousness or sentience.',
    triad: {
      integrity: 'Integrity',
      authority: 'Authority',
      availability: 'Availability',
      gaugeAriaLabel: (title: string, quorum: string, status: string) =>
        `${title} ${quorum}, ${status}`,
    },
    layers: {
      listAriaLabel: 'Layer stack L0 to L9',
      authorityAriaLabel: 'Authority layer',
      blockedBy: (layerId: string) => `Blocked by ${layerId}`,
      names: {
        L0: 'Execution base and supply chain',
        L1: 'Canonical primitives',
        L2: 'Kernel (TCB)',
        L3: 'Governance',
        L4: 'Evidence',
        L5: 'Pure verification',
        L6: 'Cognition',
        L7: 'Work and orchestration',
        L8: 'Distribution',
        L9: 'Interfaces and discovery',
      },
    },
    proof: {
      optionalBadge: 'optional',
      stepStatuses: {
        pass: 'Passed',
        fail: 'Failed',
        pending: 'Pending',
        skipped: 'Skipped',
      },
      verdicts: {
        Verified: 'Verified',
        Rejected: 'Rejected',
        Incomplete: 'Incomplete',
      },
      reasons: {
        stepFailed: (stepLabel: string) => `Failed step: ${stepLabel}`,
        noSteps: 'No verification steps provided',
        stepsMissing: (steps: string) => `Pending steps: ${steps}`,
      },
    },
    gate: {
      evidencePresent: 'evidence present',
      reasons: {
        evidenceMissing: 'Evidence missing',
        incomplete: (detail: string) => `Incomplete evidence: ${detail}`,
        refuted: (detail: string) => `Refuted evidence: ${detail}`,
        pending: (detail: string) => `Pending evidence: ${detail}`,
        oodHold: 'Blocked in OOD-HOLD: autonomous actions paused outside the validated envelope',
      },
    },
    ruleShift: {
      title: 'Real-time rule shift detected',
      badge: 'Rule shift',
      summary: (fromRule: string, toRule: string) =>
        `Active rule transitioned from ${fromRule} to ${toRule}. Prior evidence requires revalidation before release.`,
      holdNotice: 'Execution held in fail-closed containment until the new rule set is verified.',
      ariaLabel: 'Real-time rule shift alert',
    },
    abstention: {
      title: 'Calibrated abstention triggered',
      badge: 'Calibrated abstention',
      summary: (reason: string) =>
        `The system abstained from executing the action due to calibrated uncertainty (${reason}).`,
      defaultReason: 'evidence outside calibrated envelope',
      epistemicNotice:
        'Operational ACAL calibration indicator; abstention does not imply subjective state or sentience.',
      ariaLabel: 'Calibrated abstention alert',
    },
    goalShiftParity: {
      parityHeld: 'Parity held',
      frontierRegression: 'Frontier regression after goal shift',
      baselineUnavailable: 'Human baseline unavailable (fail-closed)',
      revisionSummary: (revision: number, current: string, baseline: string) =>
        `rev. ${revision} · current ${current} vs baseline ${baseline}`,
      baselineUnavailableDetail: (revision: number) =>
        `rev. ${revision} · degraded state without human baseline`,
    },
  },
  primitives: {
    fileDropzone: {
      defaultButtonLabel: 'Select files',
    },
  },
  app: {
    documentTitles: {
      ovb: 'Offline Verification (.ovb) — Arkhe',
      gguf: 'GGUF Model — Arkhe',
      legacy: 'Legacy JSON attestation — Arkhe',
      trustRoots: 'Trust Roots — Arkhe',
      usfStudio: 'USF P7 · Unified Studio — Arkhe',
      error: 'Unexpected error — Arkhe',
    },
    shell: {
      runtimeBrowser: 'WebAssembly Engine',
      runtimeDesktop: 'Desktop app',
      browserCapabilitiesNote:
        'GGUF model inspection and update checks require the desktop application.',
    },
    workflows: {
      verify: {
        navLabel: 'Verification',
        title: 'Attestation verification',
        lede: 'Verification runs locally on your device. Entered data is never sent to external servers.',
      },
      gguf: {
        navLabel: 'GGUF Model',
        title: 'GGUF Model',
        lede: 'Locally inspect the SHA-256 digest and GGUF header of a model file without sending bytes over the network.',
      },
      trustRoots: {
        navLabel: 'Trust Roots',
        title: 'Trust Roots',
        lede: 'Manage local ML-DSA-65 (.ovb) and Ed25519 (legacy JSON) public key profiles for offline verification.',
      },
      updates: {
        navLabel: 'Updates',
        title: 'Updates',
        lede: 'Check if newer versions have been published for your desktop application.',
      },
      usfStudio: {
        navLabel: 'USF P7 Studio',
        title: 'USF P7 · Unified Studio',
        lede: 'Engineering workbench and normative governance console for the 25 USF labs, /usf/ hierarchy, USF-FND-003 policy mediation, WORM artifacts, and conformance suites. No local security authority.',
        authorityBarAriaLabel: 'USF P7 normative context and authority separation',
        viewsNavAriaLabel: 'USF P7 Unified Studio views',
        exportAuditBundleButton: 'Download P7 audit bundle (JSON)',
        copyAuditBundleButton: 'Copy P7 audit',
        downloadReportButton: 'Download JSON report',
        copyReportButton: 'Copy JSON report',
        downloadXcfButton: 'Download XCF review (JSON)',
        copyLinkButton: 'Copy Studio mode link',
        openVerifierShortcut: 'Open OVB verifier',
        openTrustRootsShortcut: 'Manage trust roots',
        docsLinkLabel: 'Normative specification',
        exportedAuditFeedback: 'USF P7 audit bundle exported locally as JSON.',
        copiedFeedback: 'Content copied to clipboard.',
        copyFailedFeedback: 'Could not copy to clipboard in this browser.',
      },
      cognitiveComposer: {
        navLabel: 'Cognitive Composer',
        title: 'Local Cognitive Composer',
        lede: 'Typed CognitiveStreamEventV1 streaming over local loopback (BitLLM 127.0.0.1:7778 or local Ollama), RFC 8785 JCS citations, DPG S1, and WormGraph (NEG).',
      },
    },
    desktop: {
      brandTitle: 'Arkhe Desktop',
      versionLabel: 'v0.2.3',
      railFooter: 'Ed25519 · Offline',
      activeTrustRootEyebrow: 'Active Trust Root',
      switchProfileButton: 'Switch profile',
      clearButton: 'Clear',
      cancelButton: 'Cancel',
      staleBadge: 'stale',
      copyButton: 'Copy',
      copiedButton: 'Copied',
      copyAriaLabel: (label: string) => `Copy ${label}`,
      copiedAnnouncement: (label: string) => `${label} copied to clipboard.`,
      inspectionCancelled: 'Inspection cancelled.',
      updateCancelled: 'Update check cancelled.',
      verificationTabs: {
        attestation: 'JSON Attestation',
        modelAttestation: 'Model + Attestation',
        ovb: '.ovb Bundle',
        modelAttestationUnavailableNote:
          'Unified GGUF model + attestation verification is unavailable outside the desktop application.',
      },
      modelAttestation: {
        pathLabel: 'GGUF model path',
        pathPlaceholder: 'Enter the local path of the .gguf file…',
        reportTitle: 'Model and attestation verification',
        headerCheck: 'GGUF Header',
        linkCheck: 'Model ↔ attestation link',
        pipelineCheck: 'Attestation pipeline',
        declaredDigest: 'Digest declared in attestation',
        failedTitle: 'Verification produced no result',
        unavailableTitle: 'Model verification unavailable',
        unavailableDescription:
          'Unified model verification requires the desktop application with local filesystem access.',
        verifyLinkedButton: 'Verify this model attestation',
        linkedSummaryPrefix: 'Model-attestation link:',
        pipelineStagesCount: (passed: number, total: number) =>
          `Pipeline (${passed}/${total} stages)`,
      },
      ggufPicker: {
        browseButton: 'Select file…',
        dropTitle: 'Drag a .gguf file here or select from your computer',
        dropSubtitle: 'Reading runs locally; model bytes never leave your device.',
        dropActive: 'Drop the .gguf file to inspect',
        selectedBadge: 'Selected',
      },
      trustRootUi: {
        sectionLabel: 'Trust root profiles',
        validKeysCount: (count: number) => (count === 1 ? '1 valid key' : `${count} valid keys`),
        emptyError: 'Trust root is empty. Provide at least one ML-DSA-65 or Ed25519 public key.',
        invalidError: (detail: string | null) =>
          detail
            ? `Invalid trust root (${detail}). Provide a JSON array of hex ML-DSA-65 (.ovb) or 32-byte Ed25519 (legacy JSON) public keys.`
            : 'Invalid trust root. Provide a JSON array of hex ML-DSA-65 (.ovb) or 32-byte Ed25519 (legacy JSON) public keys.',
        saveProfileButton: 'Save profile',
        renameButton: 'Rename',
        deleteButton: 'Delete',
        importButton: 'Import JSON',
        importInputAriaLabel: 'Import trust root JSON',
        exportButton: 'Export JSON',
        profileNamePlaceholder: 'Profile name…',
        saveConfirmButton: 'Save',
        renameConfirmButton: 'Confirm',
      },
      validation: {
        attestationEmpty: 'Enter the attestation JSON.',
        attestationInvalidJson: 'Invalid JSON in attestation.',
        trustRootEmpty: 'Enter the trust root JSON (array of hex public keys).',
        trustRootInvalidJson: 'Invalid JSON in trust root. Enter an array of hex public keys.',
      },
    },
    header: {
      title: 'Attestation verification',
      lede: 'Verification runs locally on your device. Entered data is never sent to external servers.',
      verifierStatus: {
        loading: 'Local verifier: loading',
        ready: 'Local verifier: ready',
        failed: 'Local verifier: unavailable',
      },
    },
    wasmFailedCard: {
      title: 'Could not load the local verifier',
      retryButton: 'Try again',
      detailsAriaLabel: 'Technical details — verifier loading',
    },
    attestationForm: {
      title: 'Attestation and trust root',
      description:
        'Upload the attestation and trust root JSON files, or edit the contents manually.',
      dropzoneLabel:
        'Drag attestation and trust root (.json) files here or select from your computer',
      dropzoneDescription:
        'Automatic classification of attestation and trust root · Max 5 MB per file',
      dropzoneButton: 'Select files',
      loadedFilesAriaLabel: 'Loaded files',
      removeFileAriaLabel: (fileName: string) => `Remove ${fileName}`,
      fileLoadedAnnouncement: (fileName: string, role: string) => `${fileName} loaded as ${role}`,
      noValidFileAnnouncement: 'No valid file was loaded.',
      fileRemovedAnnouncement: (fileName: string) => `${fileName} removed.`,
      manualEditorToggle: 'Edit JSON manually',
      attestationLabel: 'Attestation (JSON)',
      attestationPlaceholder: '{"payload_b64":"…","merkle_root_hex":"…", …}',
      trustRootLabel: 'Trust root (JSON)',
      trustRootPlaceholder: '["1f8f…c2","a30b…77"]',
      submitButton: 'Verify',
      loadSampleButton: 'Load valid sample',
      tamperDemoButton: 'Simulate tampering',
      loadingHint: 'Loading local verifier…',
      verifyingHint: 'Verifying attestation…',
    },
    verificationFailureCard: {
      title: 'Could not verify the attestation',
      detailsAriaLabel: 'Technical details — verification',
    },
    reportCard: {
      title: 'Result',
      verdicts: {
        verified: 'Verified',
        partial: 'Partial',
        error: 'Rejected',
      },
      allStagesPassed: 'All four verification checks passed successfully.',
      stagesFailed: (failed: number, total: number) =>
        `${failed} of ${total} verification checks failed.`,
      stagePassed: 'passed',
      stageFailed: 'failed',
      stages: {
        sha256: 'Content SHA-256 digest',
        signature: 'Ed25519 signature against trust root',
        inclusion: 'Merkle inclusion (RFC 6962)',
        quorum: 'Distinct witness quorum (≥ 2)',
      },
      causeLabel: 'Cause:',
      detailsAriaLabel: 'Technical details — verification result',
      copyJsonButton: 'Copy JSON',
      copiedJsonButton: 'Copied',
      downloadJsonButton: 'Download JSON',
      copyJsonSuccessAnnouncement: 'Verification report JSON copied to clipboard.',
      copyJsonErrorAnnouncement: 'Could not copy verification report JSON to clipboard.',
      downloadJsonAnnouncement: (filename: string) =>
        `Verification report downloaded as ${filename}.`,
    },
    ggufForm: {
      title: 'GGUF model inspection',
      badgeAvailable: 'Desktop app ready',
      badgeUnavailable: 'Desktop app required',
      description:
        'Locally computes the SHA-256 digest and validates the GGUF header of a model file on your computer.',
      pathLabel: 'File path',
      pathPlaceholder: 'Enter the full path of the local model file…',
      desktopRequiredNote:
        'Local model inspection is available in the desktop application. Attestation verification above continues to work in the browser.',
      selectFileButton: 'Select file',
      dropzoneTitle: 'Drag and drop a local .gguf file here to populate the path',
      dropzoneTitleDragging: 'Drop the .gguf file here to inspect',
      dropzoneSubtitle:
        'Reading runs locally in the desktop app — model bytes never leave your device.',
      submitButton: 'Inspect',
      inspectingHint: 'Reading file…',
      chooseFileButton: 'Choose .gguf file',
      copyDigestLabel: 'Copy SHA-256 digest',
      copiedDigestLabel: 'SHA-256 digest copied',
      copyDigestAnnouncement: 'SHA-256 digest copied to clipboard.',
      copyFailedAnnouncement: 'Could not copy SHA-256 digest.',
    },
    ggufAttestation: {
      title: 'Bound model attestation',
      sizeCapNote: 'Supports bound payload check up to 256 MiB',
      sizeCapExceededBanner:
        'This model exceeds the 256 MiB limit for bound attestation checks. Streaming header and SHA-256 inspection above remains available.',
      verifyButton: 'Verify bound attestation',
      verifyingHint: 'Verifying bound attestation…',
      verifyAnotherButton: 'Verify another attestation',
      manualJsonToggle: 'Edit JSON manually',
      headerLabel: 'GGUF header:',
      linkLabel: 'Model digest link:',
      linkMatches: 'matches',
      linkMismatch: 'mismatch',
      linkAbsent: 'absent',
      payloadIsModelLabel: 'Payload is model:',
      yesLabel: 'yes',
      noLabel: 'no',
      failedTitle: 'Could not verify the model attestation',
      failedDetailsAriaLabel: 'Technical details — model attestation',
    },
    inspectionCard: {
      unavailableTitle: 'Inspection unavailable in browser',
      unavailableDescription:
        'Local model file inspection requires the desktop application. This is neither a read error nor a verdict on the model.',
      failedTitle: 'Could not inspect the model',
      failedDetailsAriaLabel: 'Technical details — model inspection',
      reportTitle: 'Model inspection',
      headerValidBadge: 'valid GGUF header',
      headerInvalidBadge: 'header rejected',
      staleBadge: 'outdated',
      copyButton: 'Copy',
      copiedButton: 'Copied',
      copyDigestAriaLabel: (label: string) => `Copy ${label}`,
      copiedAnnouncement: (label: string) => `${label} copied to clipboard.`,
      readFromPrefix: 'File read:',
      absentValue: 'absent',
      facts: {
        digest: 'Model SHA-256 digest',
        bytes: 'Bytes read from file',
        magic: 'GGUF signature',
        magicValid: 'matches',
        magicInvalid: 'mismatch',
        version: 'Declared version',
        tensors: 'Tensors',
        metadataKv: 'Key-value pairs',
      },
      headerCauseLabel: 'Cause:',
      headerDetailsAriaLabel: 'Technical details — GGUF header',
    },
    updatesCard: {
      title: 'Application updates',
      badgeAvailable: 'Service available',
      badgeUnavailable: 'Desktop app required',
      description:
        'Check for newly published versions and install updates directly in the application.',
      desktopRequiredNote:
        'Update checks are available in the desktop application. You can click the button below to confirm this status.',
      checkButton: 'Check for updates',
      checkingHint: 'Checking for updates…',
      installingHint: 'installation in progress…',
      closeDrawerAriaLabel: 'Close updates drawer',
      topbarTriggerAriaLabel: 'Open application updates drawer',
      staleBadge: 'stale',
    },
    updateResultCard: {
      failedTitle: 'Could not check for updates',
      failedBadge: 'Check failed',
      retryButton: 'Try again',
      failedDetailsAriaLabel: 'Technical details — updates',
      unavailableTitle: 'Check unavailable in browser',
      unavailableBadge: 'Desktop app required',
      unavailableDescription:
        'Update checks are only available in the desktop application. Attestation verification above continues to work normally.',
      noReleaseTitle: 'No published release',
      noReleaseBadge: 'No release',
      noReleaseDescription:
        'There is no published version to compare against on this channel yet. Could not determine whether the application is up to date.',
      availableTitle: 'Update available',
      currentTitle: 'Application up to date',
      availableBadge: (version: string) => `version ${version}`,
      currentBadge: 'up to date',
      availableSummary: (currentVersion: string, latestVersion: string) =>
        `You are running version ${currentVersion}; version ${latestVersion} is available.`,
      currentSummary: (currentVersion: string, publishedVersion: string) =>
        `You are running version ${currentVersion}; the published version (${publishedVersion}) is not newer.`,
      facts: {
        currentVersion: 'Running version',
        publishedVersion: 'Published version',
        assetName: 'Selected package',
        assetKind: 'Format',
        publishedAt: 'Published at',
        notDeclared: 'not declared',
      },
      notesLabel: 'Notes:',
      installButton: 'Download and install',
      confirmInstallButton: 'Confirm installation',
      cancelInstallButton: 'Cancel',
      confirmInstallNotice: (version: string) =>
        `Version ${version} will be downloaded and installed to replace the running version.`,
      downloadingLabel: 'Downloading update…',
      startingDownloadLabel: 'Starting download…',
      finalizingInstallLabel: 'Finalizing installation…',
      progressAriaLabel: 'Update download progress',
      installedBadge: 'Installed',
      installedRestartNotice: (version: string) =>
        `Update to version ${version} installed. Restart the application manually to run the new version.`,
      restartNowButton: 'Restart now',
      restartingLabel: 'Restarting…',
      restartFailedNotice:
        'Could not restart automatically. Please restart the application manually to run the new version.',
      installFailedTitle: 'Could not install the update',
      installFailedDetailsAriaLabel: 'Technical details — update installation',
      installUnavailable: 'Installing updates is only available in the desktop application.',
    },
    updatesDrawer: {
      topbarLabel: (version: string) => `v${version}`,
      topbarAvailableLabel: (version: string) => `v${version} · Update available`,
      topbarAriaLabel: (version: string, available: boolean) =>
        available
          ? `Version ${version}, update available. Open updates drawer`
          : `Version ${version}. Open updates drawer`,
      subtitleDesktop: (version: string) => `Desktop app · v${version}`,
      subtitleBrowser: (version: string) => `Browser runtime · v${version}`,
      closeAriaLabel: 'Close updates drawer',
      checkOnStartupLabel: 'Check for updates on startup',
      checkNowButton: 'Check now',
      idleTitle: 'On-demand update checks',
      idleDescription:
        'No network requests are made automatically. Click Check now or enable startup checks to look for new releases.',
      releaseNotesLabel: 'Release notes',
    },
    technicalDetails: {
      toggleLabel: 'Technical details',
      troubleshootingLinkLabel: 'Troubleshooting guide',
      troubleshootingLinkAriaLabel: 'Open troubleshooting guide (opens in a new tab)',
    },
    errorBoundary: {
      title: 'An unexpected error occurred',
      description:
        'The interface encountered a rendering failure. You can try again or reload the application.',
      detailsAriaLabel: 'Application error details',
      unknownRenderError: 'Unknown error during rendering.',
      retryButton: 'Try again',
      reloadButton: 'Reload application',
    },
    ovb: {
      skipToMain: 'Skip to main content',
      navAriaLabel: 'Verification modes',
      topbarShieldTitle: 'Offline cryptographic verification',
      navVerifier: 'Offline Verifier',
      navGgufModel: 'GGUF Model',
      navTamperLab: 'Tamper Lab',
      navLegacyJson: 'Legacy JSON',
      navSwitchMode: 'Switch Mode',
      title: 'Arkhe Offline Verification',
      subtitle: 'Local cryptographic verification on your device with zero server calls.',
      wasmReady: 'Local verifier: ready',
      wasmLoading: 'Local verifier: loading',
      wasmRecovering: 'Local verifier: restarting…',
      wasmFailed: 'Local verifier: unavailable',
      pqcBadge: 'ML-DSA-65 + MMR',
      switchToLegacy: 'Legacy JSON attestation',
      switchToOvb: 'Back to .ovb verifier',
      bundleCardTitle: 'Offline Verification Bundle (.ovb)',
      bundleFormatTag: 'v2 format · local-first',
      emptyTitle: 'Drop an .ovb bundle here to verify',
      emptyHint:
        'Select a local .ovb file or load the sample bundle to inspect offline verification.',
      selectBundleButton: 'Select .ovb file',
      trySampleButton: 'Try sample bundle',
      sampleBadge: 'Sample bundle',
      sampleNotice: (bundleName: string) =>
        `Viewing preloaded sample bundle (${bundleName}). Upload your own .ovb file to audit production data.`,
      sampleUploadButton: 'Upload your .ovb',
      dropHint: 'Drag another .ovb file here or upload your own',
      receiptsUnit: 'receipts',
      reverifyButton: 'Re-verify bundle',
      loadAnotherButton: 'Load another .ovb',
      cancelButton: 'Cancel',
      dismissErrorAriaLabel: 'Dismiss alert',
      diagnosticDocsAriaLabel: (code: string) =>
        `Open documentation for ${code} (opens in a new tab)`,
      recoveryModal: {
        closeAriaLabel: 'Close recovery modal',
        timeoutLimitTag: (bundleName: string, timeoutSeconds: number) =>
          `${bundleName} · ${timeoutSeconds}s limit`,
        crashTag: (bundleName: string) => `${bundleName} · worker isolated`,
        dismissButton: 'Dismiss',
        loadAnotherButton: 'Load another .ovb',
        retryButton: 'Retry verification',
      },
      resultsTitle: 'Verification Result',
      reportLocaleLabel: (locale: string) => `Report locale: ${locale}`,
      verifyingLabel: 'Verifying bundle locally…',
      retryButton: 'Retry',
      restartVerifierButton: 'Restart verifier',
      dismissErrorButton: 'Dismiss',
      verificationFailedBadge: 'Verification failed',
      verificationInterruptedBadge: 'Verification interrupted',
      verificationInterruptedTitle: 'Verification did not complete',
      verificationInterruptedDescription:
        'Retry verification above to execute all 10 cryptographic phases, including ML-DSA-65 signature checks and MMR inclusion proofs.',
      checklistUnavailableTitle: 'Checklist unavailable for this bundle',
      checklistUnavailableDescription:
        'Fix the bundle error above or load another .ovb file to run all 10 verification phases.',
      verdictPassed: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) =>
        `Verified · ${passedPhases}/${totalPhases} phases (${passedChecks}/${totalChecks} checks)`,
      verdictFailed: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) =>
        `Tampering detected · ${passedPhases}/${totalPhases} phases (${passedChecks}/${totalChecks} checks)`,
      verdictInvalidFormat: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) =>
        `Invalid file format · ${passedPhases}/${totalPhases} phases (${passedChecks}/${totalChecks} checks)`,
      verdictPolicyViolation: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) =>
        `Policy violation · ${passedPhases}/${totalPhases} phases (${passedChecks}/${totalChecks} checks)`,
      verdictUntrustedSigner: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) =>
        `Untrusted signer · ${passedPhases}/${totalPhases} phases (${passedChecks}/${totalChecks} checks)`,
      verdicts: {
        verified: {
          title: 'Bundle verified',
          description:
            'All 10 verification phases passed. Cryptographic signatures, file digests, and the MMR consistency proof are intact.',
        },
        invalid_format: {
          title: 'Invalid file format (not tampering)',
          description:
            'This file could not be read as a valid .ovb archive. Check that the download completed and try loading the file again.',
        },
        untrusted_signer: {
          title: 'Untrusted signer (no authorized trust root)',
          description:
            'Internal integrity checks passed, but the ML-DSA-65 signing key is not authorized by any active trust root. Configure a trusted root before trusting this bundle.',
          configureTrustRootButton: 'Configure trust root',
          trustSignerButton: 'Trust this signer',
        },
        policy_violation: {
          title: 'Execution policy violation',
          description:
            'This archive was parsed successfully, but it does not satisfy the required runtime digest or execution policy rules.',
        },
        integrity_violation: {
          title: 'Tampering detected',
          description:
            'One or more cryptographic checks failed. The bundle contents, signatures, or MMR consistency proof do not match the sealed manifest.',
        },
      },
      trustSignerModal: {
        title: 'Trust this signer',
        description:
          'Verify the BLAKE3 fingerprint through an out-of-band channel before adding this ML-DSA-65 public key to a custom trust root profile.',
        closeAriaLabel: 'Close trust signer dialog',
        fingerprintLabel: 'Signer fingerprint (BLAKE3)',
        publicKeyLabel: 'ML-DSA-65 public key',
        targetSectionLabel: 'Target trust root profile',
        targetAppendOption: (profileName: string) =>
          `Append key to active custom profile (${profileName})`,
        targetAppendSessionOption: (profileName: string) =>
          `Append key to active session profile (${profileName})`,
        targetCreateOption: 'Clone into a new custom profile',
        targetReadonlyHint: (presetName: string) =>
          `Built-in preset "${presetName}" is read-only. Confirming will clone its keys into a new custom profile and activate it.`,
        profileNameLabel: 'New custom profile name',
        profileNamePlaceholder: 'e.g. Partner Release Signers',
        profileNameRequiredError: 'Enter a name for the new custom profile.',
        defaultClonedProfileName: (baseName: string, shortFingerprint: string) =>
          `${baseName} + ${shortFingerprint}`,
        clonedProfileDescription: (baseName: string, shortFingerprint: string) =>
          `Cloned from ${baseName} with authorized signer ${shortFingerprint}.`,
        outOfBandCheckboxLabel:
          'I verified this BLAKE3 signer fingerprint out-of-band and want to trust this ML-DSA-65 key.',
        sessionOnlyNotice:
          'Browser storage is unavailable. This custom profile will remain active for this session only.',
        activeSessionNotice:
          'This updates the temporary session profile in memory only and will not be saved to browser storage.',
        validationFailedFallback: 'The updated trust root failed validation and was not saved.',
        emptySignerKeyError: 'Signer public key is empty.',
        invalidTrustRootJsonError: 'Invalid trust root JSON.',
        trustRootMustBeArrayError: 'Trust root JSON must be an array of public key strings.',
        cancelButton: 'Cancel',
        confirmButton: 'Authorize signer and re-verify',
        confirmingButton: 'Validating…',
        announceProfileCreated: (profileName: string) =>
          `Created custom trust root profile "${profileName}" and started re-verification.`,
        announceProfileUpdated: (profileName: string) =>
          `Updated custom trust root profile "${profileName}" and started re-verification.`,
        announceSessionProfileUpdated: (profileName: string) =>
          `Updated session trust root profile "${profileName}" in memory and started re-verification.`,
      },
      configureTrustRootButton: 'Configure trust root',
      phases: {
        zip_parse: '1. ZIP archive parsing',
        manifest_cbor: '2. CBOR manifest',
        mldsa65_signature: '3. ML-DSA-65 signature',
        bundle_id: '4. Bundle ID (BLAKE3)',
        file_integrity: '5. File integrity',
        wasm_digest: '6. Pinned runtime digest',
        execution_policy: '7. Execution policy',
        afir_receipts: '8. AFiR Receipts',
        mmr_consistency: '9. MMR consistency proof',
        final_verdict: '10. Final verdict',
      },
      phasePassed: 'passed',
      phaseFailed: 'failed',
      phaseRejected: 'rejected',
      phaseAfirReceipts: (receiptCount: number) => `8. AFiR Receipts (${receiptCount})`,
      checks: {
        '1.1': 'Archive size within limits (<= 32 MiB)',
        '1.2': 'Valid ZIP archive header and directory',
        '1.3': 'ZIP entry count within limit',
        '1.4': 'Safe archive paths without traversal or duplicates',
        '1.5': 'Decompression within limits (anti zip-bomb)',
        '1.6': 'Required bundle files present',
        '2.1': 'CBOR manifest size within limit',
        '2.2': 'Deterministic CBOR decoding (RFC 8949 §4.2)',
        '2.3': 'Manifest v2 schema and required fields',
        '2.4': 'All files declared in manifest exist in ZIP',
        '3.1': 'Declared cryptographic algorithm is ML-DSA-65 (FIPS 204)',
        '3.2': 'Valid ML-DSA-65 public key (1952 bytes)',
        '3.3': 'Valid ML-DSA-65 signature length (3309 bytes)',
        '3.4': 'Manifest signing payload with domain separation',
        '3.5': 'Valid ML-DSA-65 manifest signature',
        '3.6': 'ML-DSA-65 public key authorized in trust root',
        '4.1': 'Deterministic BLAKE3 Bundle ID recomputation',
        '4.2': 'Computed Bundle ID matches manifest',
        '5.1': 'BLAKE3 integrity of policy.cbor',
        '5.2': 'BLAKE3 integrity of verifier module',
        '5.3': 'Receipts present and non-empty',
        '5.4': 'BLAKE3 digests of all receipts match',
        '5.5': 'No undeclared files in bundle',
        '5.6': 'Overall file table integrity',
        '6.1': 'Valid verifier module binary header',
        '6.2': 'BLAKE3 digest of verifier module matches pinned digest',
        '7.1': 'Deterministic CBOR decoding of policy.cbor',
        '7.2': 'Required policy rules present',
        '7.3': 'BLAKE3 digest of policy.cbor matches manifest.policy_digest',
        '7.4': 'Bundle satisfies all execution policy constraints',
        '8.1_empty': 'AFiR receipts present in bundle',
        '9.1': 'Leaf count matches manifest.receipt_count',
        '9.2': 'MMR bag-of-peaks computation (BLAKE3)',
        '9.3': 'Computed MMR peaks match manifest.mmr_peaks',
        '9.4': 'Computed MMR root matches manifest.mmr_root',
        '10.1': 'All 9 prior verification phases passed',
        '10.2': 'Offline bundle integrity verified',
      },
      receiptCheckLabel: (receiptId: string, path: string) =>
        `Receipt ${receiptId} (${path}): CBOR + ML-DSA-65 + BLAKE3`,
      diagnostics: {
        OVB_INVALID_ZIP: () => 'Invalid or corrupted ZIP archive',
        OVB_ARCHIVE_SIZE_OUT_OF_BOUNDS: (p) =>
          p.bytes || p.max_bytes
            ? `Archive size (${p.bytes ?? '?'} bytes) is out of allowed bounds (max ${p.max_bytes ?? '?'} bytes)`
            : 'Archive size is out of allowed bounds',
        OVB_ENTRY_COUNT_OUT_OF_BOUNDS: (p) =>
          p.count || p.max_entries
            ? `ZIP entry count (${p.count ?? '?'}) is out of allowed bounds (1..=${p.max_entries ?? '?'})`
            : 'ZIP entry count is out of allowed bounds',
        OVB_ZIP_ENTRY_READ_FAILED: (p) =>
          `Failed to read ZIP entry #${p.index ?? '?'}${p.reason ? `: ${p.reason}` : ''}`,
        OVB_UNSAFE_ARCHIVE_PATH: (p) => `Unsafe archive path: ${p.path ?? '?'}`,
        OVB_DUPLICATE_ARCHIVE_ENTRY: (p) => `Duplicate ZIP entry: ${p.path ?? '?'}`,
        OVB_ENTRY_DECOMPRESS_FAILED: (p) =>
          `Failed to decompress ${p.path ?? '?'}${p.reason ? `: ${p.reason}` : ''}`,
        OVB_ENTRY_TOO_LARGE: (p) =>
          `Entry '${p.path ?? '?'}' exceeds the ${p.max_bytes ?? '?'}-byte limit`,
        OVB_TOTAL_UNCOMPRESSED_TOO_LARGE: (p) =>
          `Total uncompressed size exceeds ${p.max_bytes ?? '?'} bytes`,
        OVB_ZIP_UNAVAILABLE: () => 'ZIP archive unavailable',
        OVB_MISSING_REQUIRED_ENTRIES: () =>
          'Missing required bundle entries (manifest, signature, policy, verifier module, or receipts)',
        OVB_MANIFEST_SIZE_INVALID: () => 'manifest.cbor is missing, empty, or exceeds size limit',
        OVB_MANIFEST_CBOR_INVALID: () => 'Invalid or non-deterministic CBOR manifest',
        OVB_MANIFEST_MISSING: () => 'manifest.cbor is missing',
        OVB_MANIFEST_FIELD_MISSING: (p) => `Missing required manifest field '${p.field ?? '?'}'`,
        OVB_UNSUPPORTED_MANIFEST_VERSION: (p) =>
          `Unsupported manifest version: ${p.version ?? '?'} (expected ${p.expected ?? '2'})`,
        OVB_MANIFEST_FIELD_INVALID: (p) =>
          `Invalid manifest field '${p.field ?? '?'}'${p.reason ? `: ${p.reason}` : ''}`,
        OVB_MANIFEST_FILES_KEY_INVALID: () => "Non-text file key in manifest 'files' table",
        OVB_MANIFEST_FILE_DIGEST_INVALID: (p) =>
          `Invalid BLAKE3 digest for '${p.path ?? '?'}'${p.reason ? `: ${p.reason}` : ''}`,
        OVB_MANIFEST_MMR_PEAK_INVALID: (p) =>
          `Invalid MMR peak #${p.index ?? '?'}${p.reason ? `: ${p.reason}` : ''}`,
        OVB_MANIFEST_DECODE_UNAVAILABLE: () => 'Decoded CBOR manifest unavailable',
        OVB_MANIFEST_FILES_MISSING_IN_ZIP: (p) =>
          `Files declared in manifest are missing from ZIP: ${p.paths ?? '?'}`,
        OVB_MANIFEST_UNAVAILABLE: () => 'Manifest unavailable',
        OVB_ALGORITHM_NOT_MLDSA65: () => 'Algorithm is not ML-DSA-65',
        OVB_INVALID_PUBLIC_KEY: (p) =>
          `Invalid ML-DSA-65 public key (expected ${p.expected_bytes ?? '1952'} bytes)`,
        OVB_INVALID_SIGNATURE_LENGTH: (p) =>
          `manifest.sig is missing or has invalid length (expected ${p.expected_bytes ?? '3309'} bytes)`,
        OVB_MANIFEST_SIGNING_PAYLOAD_UNAVAILABLE: () => 'manifest.cbor unavailable for signing',
        OVB_MANIFEST_SIGNATURE_INVALID: () => 'Manifest ML-DSA-65 signature verification failed',
        OVB_UNTRUSTED_SIGNER: () =>
          'Untrusted signer: ML-DSA-65 public key is not present in the trust root',
        OVB_NO_TRUST_ROOT: () =>
          'Untrusted signer: no trust root provided to authorize the ML-DSA-65 public key',
        OVB_BUNDLE_ID_UNAVAILABLE: () => 'Manifest unavailable to compute Bundle ID',
        OVB_BUNDLE_ID_MISMATCH: () => 'Computed BLAKE3 Bundle ID does not match the manifest',
        OVB_FILE_UNDECLARED_IN_MANIFEST: (p) =>
          `'${p.path ?? '?'}' is not declared in the manifest file table`,
        OVB_FILE_MISSING_IN_ZIP: (p) => `'${p.path ?? '?'}' is missing from the ZIP archive`,
        OVB_DIGEST_MISMATCH: (p) =>
          p.path ? `BLAKE3 digest mismatch on ${p.path}` : 'BLAKE3 file digest mismatch detected',
        OVB_NO_VALID_RECEIPTS: () => 'No valid receipts found under receipts/',
        OVB_NO_RECEIPTS_TO_VALIDATE: () => 'No receipts available to validate',
        OVB_UNDECLARED_FILES: (p) => `Undeclared files in bundle: ${p.paths ?? '?'}`,
        OVB_FILE_INTEGRITY_FAILED: () => 'Tampering or inconsistency detected in bundle files',
        OVB_WASM_HEADER_INVALID: () => 'Verifier module does not contain a valid binary header',
        OVB_WASM_DIGEST_MISMATCH: () =>
          'BLAKE3 digest of verifier module does not match the pinned manifest digest',
        OVB_POLICY_CBOR_INVALID: () => 'Invalid policy.cbor CBOR',
        OVB_POLICY_MISSING: () => 'policy.cbor is missing',
        OVB_POLICY_RULES_MISSING: () => 'policy.cbor does not declare all required policy rules',
        OVB_POLICY_DIGEST_MISMATCH: () =>
          'BLAKE3 digest of policy.cbor does not match the manifest',
        OVB_POLICY_VIOLATION: () => 'Execution policy constraints were not satisfied',
        OVB_NO_AFIR_RECEIPTS: () => 'No AFiR receipts found under receipts/',
        OVB_RECEIPT_FIELD_MISSING: (p) =>
          `Missing required receipt field '${p.field ?? '?'}'${p.path ? ` in ${p.path}` : ''}`,
        OVB_RECEIPT_PUBKEY_UNAVAILABLE: () => 'Manifest public key unavailable',
        OVB_RECEIPT_TAMPERED: (p) =>
          p.receipt_id
            ? `Invalid ML-DSA-65 signature on receipt ${p.receipt_id}${p.path ? ` (${p.path})` : ''}`
            : 'Invalid ML-DSA-65 signature on receipt',
        OVB_RECEIPT_DIGEST_MISMATCH: (p) =>
          p.receipt_id
            ? `Receipt ${p.receipt_id} BLAKE3 digest does not match manifest`
            : 'Receipt BLAKE3 digest does not match manifest',
        OVB_RECEIPT_CBOR_INVALID: (p) =>
          `Invalid CBOR in ${p.path ?? 'receipt'}${p.reason ? `: ${p.reason}` : ''}`,
        OVB_MMR_LEAF_COUNT_MISMATCH: () => 'Receipt count does not match manifest.receipt_count',
        OVB_MMR_NO_LEAVES: () => 'No leaves available to build the MMR',
        OVB_MMR_PEAKS_MISMATCH: () => 'Computed MMR peaks do not match the manifest',
        OVB_MMR_ROOT_MISMATCH: () => 'Computed MMR root does not match the manifest',
        OVB_PRIOR_PHASES_FAILED: () => 'One or more prior verification phases failed',
        OVB_BUNDLE_REJECTED: () => 'Bundle rejected: integrity or signature verification failed',
      },
      tamperTitle: 'Tamper Test',
      tamperCollapsedHint: 'Optional sandbox · collapsed',
      tamperExpandedHint: 'Optional sandbox · expanded',
      tamperDescription: (receiptNumber: string) =>
        `Injects a deterministic 1-byte modification into receipt #${receiptNumber} in memory to demonstrate immediate tamper detection by the local verifier.`,
      tamperReceiptSelectLabel: 'Target receipt',
      tamperNoReceiptsNotice:
        'This bundle contains no AFiR receipts, so 1-byte receipt tamper simulation is disabled.',
      tamperEmptyReceipts:
        'This bundle contains no AFiR receipts to tamper with. Load a bundle with at least one receipt to run a 1-byte tamper simulation.',
      tamperLabBundleSummaryLabel: 'Active bundle in memory',
      tamperReceiptLabel: (receiptNumber: string) => `receipt #${receiptNumber}`,
      tamperByteAltered: ' (1 byte modified)',
      tamperFailedError: 'Could not tamper with the target receipt in this bundle.',
      tamperButton: 'Simulate 1-byte change',
      restoreButton: 'Restore original bundle',
      restoreDemoButton: 'Restore demo bundle',
      multiFileNotice: (loadedName: string, ignoredCount: number) =>
        `Loaded ${loadedName}. ${ignoredCount} ${
          ignoredCount === 1 ? 'extra file was' : 'extra files were'
        } ignored because only one .ovb bundle can be verified at a time.`,
      errorDetailsAriaLabel: 'Technical details — .ovb verification',
      metadataTitle: 'Cryptographic Metadata',
      metadataBundleId: 'Bundle ID',
      metadataAlgorithm: 'Algorithm',
      metadataMmrRoot: 'MMR Root',
      metadataComputedMmrRoot: 'Computed MMR Root',
      metadataComputedMmrMismatch: 'mismatch',
      metadataWasmDigest: 'Module Digest',
      metadataPolicyDigest: 'Policy Digest',
      metadataSignerKeyFingerprint: 'Signer Fingerprint (BLAKE3)',
      metadataSignerPublicKey: 'Signer Public Key (ML-DSA-65)',
      metadataFormatVersion: 'Format Version',
      metadataReceiptCount: 'Receipt Count',
      metadataArchiveBytes: 'Archive Size',
      metadataMmrMatchLabel: 'MMR Root Consistency',
      metadataMmrMatched: 'MMR root matched',
      metadataMmrMismatch: 'MMR root mismatch',
      metadataMmrUnavailable: 'MMR root unavailable',
      metadataUnavailable: 'Unavailable',
      metadataReceipts: 'Receipts',
      metadataReceiptsVerified: (count: number) => `${count} verified`,
      openTamperLabLink: 'Test tamper detection in Tamper Lab →',
      expandAllButton: 'Expand all',
      collapseAllButton: 'Collapse all',
      copyJsonButton: 'Copy JSON',
      copyJsonCopied: 'Copied',
      exportJsonButton: 'Export JSON',
      jsonCopiedAnnouncement: 'Verification report JSON copied to clipboard.',
      jsonExportedAnnouncement: (filename: string) =>
        `Exported verification report as ${filename}.`,
      copyFailedAnnouncement: 'Could not copy value to clipboard.',
      checkPassed: 'passed',
      checkFailed: 'failed',
      noChecksInPhase: 'No individual checks reported for this phase.',
      receiptsSectionSummary: (shown: number, total: number) =>
        `Showing ${shown} of ${total} receipts`,
      receiptsFailedOnlyLabel: 'Failed only',
      receiptsAllPassedEmpty: 'All receipts passed verification.',
      receiptExpectedLabel: 'Expected',
      receiptActualLabel: 'Actual',
      copyDigestAriaLabel: (label: string) => `Copy ${label}`,
      copiedAnnouncement: (label: string) => `${label} copied to clipboard.`,
      copyErrorAnnouncement: (label: string) => `Could not copy ${label} to clipboard.`,
      revealFullValueAriaLabel: (label: string) => `Reveal full ${label}`,
      hideFullValueAriaLabel: (label: string) => `Hide full ${label}`,
      invalidFileError: 'Select a valid .ovb or .zip file (max 32 MB).',
      legacySubtitle: 'SHA-256 · Ed25519 · RFC 6962 · Quorum',
      tabsAriaLabel: 'Audit console sections',
      tabPhases: (passedPhases: number, totalPhases: number) =>
        `Phases (${passedPhases}/${totalPhases})`,
      tabReceipts: (receiptCount: number) => `Receipts (${receiptCount})`,
      tabMetadata: 'Metadata',
      tabRawJson: 'Raw JSON',
      exportCsvButton: 'Export CSV',
      exportSarifButton: 'Export SARIF',
      printSummaryButton: 'Print summary',
      copyButton: 'Copy',
      copiedLabel: 'Copied',
      copyFieldAriaLabel: (fieldLabel: string) => `Copy ${fieldLabel}`,
      downloadJsonButton: 'Download JSON',
      filterAll: (count: number) => `All (${count})`,
      filterPassed: (count: number) => `Passed (${count})`,
      filterFailed: (count: number) => `Failed (${count})`,
      phaseFilterAriaLabel: 'Filter phases by status',
      phaseExpandAriaLabel: (phaseLabel: string) => `Toggle checks for ${phaseLabel}`,
      phaseNoChecks: 'No individual checks recorded for this phase.',
      phaseEmptyFailed: 'All verification phases passed. No failed phases to display.',
      receiptsSearchPlaceholder: 'Filter by receipt ID or path...',
      receiptsSearchAriaLabel: 'Search receipts by ID or path',
      receiptsFilterAriaLabel: 'Filter receipts by status',
      receiptsMmrMismatchWarning: 'MMR Root mismatch detected',
      receiptsEmpty: 'No receipts match the current filter.',
      receiptsTableAriaLabel: 'AFiR receipts table',
      receiptsColIndex: '#',
      receiptsColPath: 'Receipt Path',
      receiptsColId: 'Receipt ID',
      receiptsColActualDigest: 'Actual BLAKE3 Digest',
      receiptsColExpectedDigest: 'Expected BLAKE3 Digest',
      receiptsColStatus: 'Status',
      receiptsColActions: 'Actions',
      receiptStatusPassed: 'passed',
      receiptStatusFailed: 'failed',
      receiptTamperAction: 'Tamper',
      receiptTamperedBadge: 'Tampered',
      receiptTamperAriaLabel: (receiptPath: string) =>
        `Tamper ${receiptPath} (simulate 1-byte tamper)`,
      rawJsonTitle: 'CLI-Parity JSON Report',
      rawJsonDescription:
        'Canonical snake_case verification report matching the local CLI JSON output.',
      noReportPlaceholder: 'Waiting for local verification report…',
      batch: {
        dropzoneTitle: 'Drop .ovb files or release folders here',
        dropzoneSubtitle:
          'Supports recursive folder audit and batch verification of signed CBOR/ZIP archives offline',
        reverifyAllButton: 'Re-verify all',
        addFilesButton: 'Add .ovb files',
        selectFolderButton: 'Select folder',
        directoryFallbackNotice:
          'Folder selection is not supported in this browser. Use Add .ovb files to select multiple bundles.',
        workersLabel: 'Workers',
        workersAriaLabel: 'Parallel verification workers',
        failFastLabel: 'Fail-fast',
        haltedOnFailure: 'Halted on failure',
        historyTitle: 'Session Verification History',
        historyTableAriaLabel: 'Session verification history',
        summaryCounts: (
          total: number,
          passed: number,
          failed: number,
          pending: number,
          skipped = 0,
        ) => {
          const bundleLabel = total === 1 ? '1 bundle' : `${total} bundles`;
          const parts = [bundleLabel, `${passed} verified`, `${failed} failed`];
          if (skipped > 0) {
            parts.push(`${skipped} skipped`);
          }
          if (pending > 0) {
            parts.push(`${pending} pending`);
          }
          return parts.join(' · ');
        },
        progressLabel: (completed: number, total: number) =>
          `Verifying ${completed} of ${total} bundles locally…`,
        cancelQueueButton: 'Cancel remaining',
        clearHistoryButton: 'Clear history',
        exportJsonButton: 'Export JSON',
        exportCsvButton: 'Export CSV',
        exportSarifButton: 'Export SARIF',
        filtersAriaLabel: 'Filter release queue by status',
        filterTabsAriaLabel: 'Filter bundles by status',
        filterAll: (count: number) => `All (${count})`,
        filterVerified: (count: number) => `Verified (${count})`,
        filterPassed: (count: number) => `Passed (${count})`,
        filterFailed: (count: number) => `Failed (${count})`,
        filterSkipped: (count: number) => `Skipped (${count})`,
        filterPending: (count: number) => `Pending (${count})`,
        searchPlaceholder: 'Search bundles by path…',
        searchAriaLabel: 'Search bundles by path',
        noFilterMatches: 'No bundles match the current filter or search query.',
        intakeLoadedFromFolder: (count: number, rootName: string) =>
          count === 1
            ? `Loaded 1 .ovb bundle from ${rootName}`
            : `Loaded ${count} .ovb bundles from ${rootName}`,
        intakeLoadedFiles: (count: number) =>
          count === 1 ? 'Loaded 1 .ovb bundle' : `Loaded ${count} .ovb bundles`,
        intakeIgnoredFiles: (count: number) =>
          count === 1 ? '1 non-.ovb file ignored' : `${count} non-.ovb files ignored`,
        intakeTruncatedDepth: (maxDepth: number) =>
          `Subdirectories deeper than ${maxDepth} levels were skipped`,
        intakeTruncatedCount: (maxFiles: number) => `Limited to the first ${maxFiles} .ovb bundles`,
        intakeNoOvbFound: 'No .ovb bundles were found in the selected folder.',
        staleNotice:
          'The active trust root changed. Prior verification results are stale — re-verify all bundles to evaluate them against the current trust root.',
        staleBadge: 'Stale',
        emptyHistory: 'No .ovb bundles in this session yet. Drop or add files above to verify.',
        colBundle: 'Bundle',
        colSize: 'Size',
        colReceipts: 'Receipts',
        colVerdict: 'Verdict',
        colPhases: 'Phases',
        colActions: 'Actions',
        statusQueued: 'Queued',
        statusVerifying: 'Verifying…',
        statusVerified: 'Verified',
        statusFailed: 'Tampering detected',
        statusUntrustedSigner: 'Untrusted signer',
        statusError: 'Invalid file',
        statusCancelled: 'Cancelled',
        statusSkipped: 'Skipped',
        actionInspect: 'Inspect',
        actionReverify: 'Re-verify',
        actionRemove: 'Remove',
        inspectAriaLabel: (name: string) => `Inspect ${name}`,
        reverifyAriaLabel: (name: string) => `Re-verify ${name}`,
        removeAriaLabel: (name: string) => `Remove ${name} from session history`,
        evictedBytesHint:
          'Raw bundle bytes were released to stay within browser memory limits. Re-upload this file to re-verify.',
        announceBatchStart: (count: number) =>
          count === 1
            ? 'Started verifying 1 bundle.'
            : `Started batch verification of ${count} bundles.`,
        announceItemComplete: (index: number, total: number, name: string, verdict: string) =>
          `Verified ${index} of ${total}: ${name} — ${verdict}.`,
        announceBatchComplete: (total: number, passed: number, failed: number) =>
          `Batch verification complete: ${passed} verified, ${failed} failed out of ${total} bundles.`,
        announceQueueCancelled: (cancelledCount: number) =>
          cancelledCount === 1
            ? 'Cancelled 1 remaining queued bundle.'
            : `Cancelled ${cancelledCount} remaining queued bundles.`,
        announceHistoryCleared: 'Session verification history cleared.',
        announceExportedJson: (filename: string) => `Exported batch JSON report as ${filename}.`,
        announceExportedCsv: (filename: string) => `Exported batch CSV summary as ${filename}.`,
        announceExportedSarif: (filename: string) => `Exported batch SARIF report as ${filename}.`,
        sarifBundleError: 'Bundle verification error',
      },
    },
    ggufWorkbench: {
      sidebarTitle: 'Session models',
      sidebarEmpty: 'No models inspected in this session yet.',
      clearModelsButton: 'Clear',
      clearModelsAriaLabel: 'Clear all session models',
      removeModelAriaLabel: (name: string) => `Remove ${name} from session`,
      dialogFilterName: 'GGUF model',
      inspectFileButton: 'Inspect .gguf file',
      inspectingButton: 'Inspecting…',
      dropzoneHint: 'Or drop a .gguf file onto this window',
      dropzoneActive: 'Drop the .gguf file to start inspection',
      emptyStateTitle: 'Inspect a GGUF model locally',
      emptyStateDescription:
        'Select or drop a .gguf file to parse its header, extract bounded key-value metadata in a single streaming pass, and verify cryptographic attestation without loading the full model into memory.',
      browserFallbackTitle: 'Native GGUF model inspection requires the desktop app',
      browserFallbackDescription:
        'Web browsers cannot stream multi-gigabyte local files directly from disk. Open the Arkhe desktop application to inspect .gguf files locally.',
      browserFallbackBadge: 'Desktop app required',
      statusVerified: 'Verified',
      statusStale: 'Stale',
      statusHeaderValid: 'Header valid',
      statusAttention: 'Attention',
      statusCalibratedAbstention: 'Calibrated abstention',
      statusRuntimeError: 'Technical error',
      statusFailed: 'Failed',
      abstentionBannerTitle: 'Calibrated Abstention',
      abstentionRuleLabel: (ruleId: string, version?: string) =>
        version ? `Changed rule: ${ruleId} (${version})` : `Changed rule: ${ruleId}`,
      abstentionConfirmAction: 'Confirm and re-evaluate',
      runtimeErrorBannerTitle: 'Technical Error',
      runtimeErrorCodeLabel: (code: string) => `Diagnostic code: ${code}`,
      runtimeErrorRetryAction: 'Try again',
      staleBannerText:
        'Active trust root or attestation JSON changed. Re-verify to update verdict.',
      reverifyNowButton: 'Re-verify now',
      copyDigestButton: 'Copy',
      copiedDigestButton: 'Copied',
      headerVersionBadge: (version: number, tensors: number) =>
        `GGUF v${version} · ${tensors} tensors`,
      headerInvalidBadge: 'Invalid header',
      bindingFullPayloadBadge: 'Full-payload binding',
      bindingStreamingDigestBadge: 'Streaming digest binding',
      bindingNotVerifiedBadge: 'Attestation not verified',
      tabsAriaLabel: 'GGUF model inspection sections',
      tabOverview: 'Overview',
      tabMetadataKv: 'Metadata KV',
      tabAttestation: 'Attestation',
      overviewArchitecture: 'Architecture',
      overviewFileSize: 'File size',
      overviewFormatVersion: 'GGUF version',
      overviewTensors: 'Tensors',
      overviewKvCount: 'Metadata KV pairs',
      overviewBindingMode: 'Binding mode',
      overviewPath: 'Local path',
      overviewUnknownArchitecture: 'Not declared',
      overviewHeaderErrorTitle: 'Header diagnostic',
      quantizationSummaryTitle: 'Quantization & memory summary',
      quantizationDominantLabel: 'Dominant quantization',
      quantizationParametersLabel: 'Parameters',
      quantizationWeightsMemoryLabel: 'Estimated weights memory',
      quantizationContextLengthLabel: 'Context length',
      quantizationBreakdownLabel: 'ggml_type breakdown',
      quantizationUnknown: 'Not declared',
      quantizationWeightsOnlyNote:
        'Estimate covers tensor weights only; actual VRAM usage also includes KV cache and runtime overhead.',
      quantizationPartialPrefixNotice:
        'Partial estimate (header/prefix): based on metadata and tensors present in the inspected prefix; covers weights only, excluding KV cache.',
      quantizationPartialTensorsNotice: (inspected: number, declared: number) =>
        `Partial estimate (prefix): computed from ${inspected} of ${declared} tensors present in the inspected header/prefix (weights only, excluding KV cache).`,
      quantizationTensorCountLabel: (count: number) =>
        count === 1 ? '1 tensor' : `${count} tensors`,
      metadataSearchPlaceholder: 'Filter keys, types, or values…',
      metadataSearchAriaLabel: 'Filter key-value metadata',
      metadataCountSummary: (shown: number, total: number) =>
        `Showing ${shown} of ${total} entries`,
      metadataColumnKey: 'Key',
      metadataColumnType: 'Type',
      metadataColumnValue: 'Value',
      metadataEmpty: 'No key-value entries were extracted from this file.',
      metadataNoMatch: 'No entries match your filter.',
      metadataTruncatedNotice:
        'Metadata entries were capped or abbreviated to keep streaming memory bounded. The SHA-256 digest remains exact over the entire file.',
      metadataErrorNotice: (message: string) =>
        `Metadata parsing stopped early: ${message}. The SHA-256 digest and header report remain available.`,
      metadataEntryTruncatedTag: 'truncated',
      attestationDropzoneTitle: 'Load attestation & trust root (.json)',
      attestationDropzoneDescription:
        'Drop or select attestation and trust root JSON files to verify the cryptographic binding to this model.',
      attestationDropzoneButton: 'Select JSON',
      attestationJsonLabel: 'Attestation JSON',
      attestationJsonPlaceholder: 'Paste the model attestation JSON payload…',
      attestationTrustRootLabel: 'Trust root (Ed25519 keys)',
      attestationTrustRootPlaceholder: 'Paste the trust root JSON…',
      attestationVerifyButton: 'Verify model attestation',
      attestationVerifyingButton: 'Verifying attestation…',
      attestationStreamingNote:
        'Model exceeds 256 MiB: verification uses streaming SHA-256 digest binding without loading full model bytes into memory.',
      attestationFullPayloadNote:
        'Model is up to 256 MiB: verification confirms byte-for-byte that the attested payload matches this file.',
      attestationDigestLinkLabel: 'SHA-256 digest link',
      attestationDigestLinkMatched: 'Model digest matches attestation',
      attestationDigestLinkMismatch: 'Model digest does not match attestation',
      attestationDigestLinkUnavailable: 'Link unavailable (invalid attestation JSON)',
      attestationVerdictPassed: 'Model and attestation verified',
      attestationVerdictFailed: 'Attestation verification failed',
      attestationPayloadModeLabel: 'Binding mode',
      attestationPayloadFullValue: 'Full payload (byte-for-byte)',
      attestationPayloadStreamingValue: 'Streaming digest (over 256 MiB)',
      overrideLabel: (source: string) => `Per-model trust root override: ${source}`,
      overrideFallbackSource: 'dropped file',
      overrideRevertButton: 'Revert to active profile',
      overrideSaveButton: 'Save to Trust Roots',
      overrideGlobalMutedLabel: 'Global profile (overridden):',
      attestationStaleNotice: 'Inputs or trust root changed since last verification.',
      attestationReverifyButton: 'Re-verify now',
      footerLocalOnly: '100% local verification · Zero bytes sent over the network',
      footerSessionOnly: 'Session model history kept in memory only',
      footerChunkInfo: '64 KiB streaming pass',
      footerWebChunkInfo: '4 MiB WASM streaming pass',
      streamingProgressLabel: (processed: string, total: string, percent: number) =>
        `Streaming SHA-256… ${processed} / ${total} (${percent}%)`,
      cancelStreamingButton: 'Cancel',
      loadSampleModelButton: 'Load sample model',
      exportToolbarAriaLabel: 'Export GGUF report',
      exportJsonButton: 'Export JSON',
      exportCsvButton: 'Export CSV',
      exportSarifButton: 'Export SARIF',
      exportPrintButton: 'Print',
      exportStaleHint: 'Re-verify before exporting JSON, CSV, or SARIF.',
      replicationPanelTitle: 'Independent replication comparison',
      replicationPanelDescription:
        'Import a third-party JSON replication bundle (manifestHash, seed, modelSha256, and metrics) to compare against this local run.',
      replicationVerifyButton: 'Verify Independent Replication',
      replicationClearButton: 'Clear bundle',
      replicationVerdictReplicated:
        'Replication confirmed — hashes, seed, and metrics are within tolerance.',
      replicationVerdictDrift:
        'Degradation detected — hash, seed, or metric divergence exceeds tolerance.',
      replicationVerdictInvalid: 'Invalid replication bundle — unable to audit replication.',
      replicationDegradationWarningTitle: 'Explicit degradation warning',
      replicationDiffTableAriaLabel:
        'Side-by-side comparison table between local run and external replication bundle',
      replicationColumnField: 'Field / Metric',
      replicationColumnLocal: 'Local run',
      replicationColumnExternal: 'External bundle',
      replicationColumnDelta: 'Delta (tolerance)',
      replicationColumnStatus: 'Status',
      replicationStatusMatched: 'Matched',
      replicationStatusDivergent: 'Divergent',
      replicationStatusWithinTolerance: 'Within tolerance',
      replicationStatusDrift: 'Drift',
      replicationSourceLabel: (source: string) => `External bundle: ${source}`,
      sarif: {
        headerInvalidShortDescription: 'Invalid GGUF v2/v3 header',
        headerInvalidFallback: 'Invalid GGUF header.',
        metadataErrorShortDescription: 'GGUF metadata parsing error',
        digestMismatchShortDescription: 'Model SHA-256 digest does not match attestation',
        digestMismatchFallback: (expectedHex: string, computedHex: string) =>
          `Expected ${expectedHex}, computed ${computedHex}`,
        stageFailed: {
          sha256: 'Attestation SHA-256 digest verification failed',
          signature: 'Attestation cryptographic signature verification failed',
          inclusion: 'Attestation Merkle inclusion proof verification failed',
          quorum: 'Attestation witness quorum verification failed',
        },
        attestationFailedShortDescription: 'GGUF attestation verification failed',
        attestationFailedFallback: 'GGUF attestation rejected.',
        unattestedShortDescription: 'GGUF model without cryptographic attestation',
        unattestedMessage:
          'GGUF header inspected without verified cryptographic attestation (τ: REPORTADO; cryptographically_verified=false).',
      },
    },
  },
  intake: {
    roles: {
      attestation: 'Attestation',
      trustRoot: 'Trust root',
      bundle: 'Attestation + Trust root',
    },
    errors: {
      ovbUnsupported: (fileName: string) =>
        `File "${fileName}": .ovb bundles are not yet supported in this mode. Upload the attestation and trust root .json files.`,
      zipUnsupported: (fileName: string) =>
        `File "${fileName}": ZIP/.ovb files are not yet supported in this mode. Upload the attestation and trust root .json files.`,
      fileTooLarge: (fileName: string, formattedSize: string) =>
        `File "${fileName}" exceeds the 5 MB limit (${formattedSize}).`,
      readFailed: (fileName: string) => `Could not read file "${fileName}".`,
      invalidJson: (fileName: string) =>
        `File "${fileName}" does not contain valid JSON. Check the syntax and try again.`,
      unknownShape: (fileName: string) =>
        `File "${fileName}" does not match a recognized attestation or trust root JSON.`,
    },
  },
  trustRoots: {
    presets: {
      officialName: 'Arkhe Official (Release)',
      officialDescription: 'Official Arkhe release and witness ML-DSA-65 and Ed25519 public keys.',
      devLocalName: 'Local development',
      devLocalDescription: 'Local deterministic keys (seeds 1–3) for the verification sample.',
    },
    defaultCustomDescription: 'Custom profile saved locally in the browser.',
    defaultSessionDescription: 'Temporary profile active for this session only.',
    defaultImportedName: 'Imported profile',
    notices: {
      storageUnavailable:
        'Browser local storage is unavailable; custom profiles will only be kept for this session.',
      storageBlocked:
        'Browser local storage is blocked; using the default profile for this session.',
      corruptedReset:
        'Locally saved profiles were corrupted and have been reset to the default profile.',
      saveUnavailable:
        'Browser local storage is unavailable; changes remain active for this session only.',
      saveFailed:
        'Could not write to browser local storage; changes remain active for this session only.',
    },
    importErrors: {
      fileTooLarge: (fileName: string) => `File "${fileName}" exceeds the 5 MB limit.`,
      readFailed: (fileName: string) => `Could not read file "${fileName}".`,
    },
    topbar: {
      pillLabel: (profileName: string) => `Trust root: ${profileName}`,
      pillAriaLabel: (profileName: string) =>
        `Trust root: ${profileName} — manage trust root profiles`,
    },
    summaryBar: {
      label: 'Active trust root:',
      validKeys: (keyCount: number) => (keyCount === 1 ? '1 valid key' : `${keyCount} valid keys`),
      invalidProfile: 'Invalid trust root JSON',
      validating: 'Validating keys…',
      unverified: 'Unverified',
      manageButton: 'Manage profiles',
      sessionOnlyBadge: 'Session only',
      savePermanentlyButton: 'Save permanently',
      switchBackButton: 'Switch back',
      sessionScopeNote: 'Active across desktop verification tabs for this session.',
      exploratoryVerdictOrigin: 'Exploratory / Unsigned',
      signedPreregVerdictOrigin: 'Signed Pre-registered',
    },
    drawer: {
      title: 'Trust Root Profiles',
      subtitle: 'Stored locally in your browser with zero network calls.',
      closeAriaLabel: 'Close trust root profiles drawer',
      ovbScopeNote:
        'The active trust root profile applies to both ML-DSA-65 (.ovb bundle signers) and Ed25519 (legacy JSON attestation) verification.',
      importButton: 'Import .json',
      importInputAriaLabel: 'Import trust root JSON file',
      newProfileButton: 'New profile',
      builtInSectionTitle: 'Built-in presets',
      sessionSectionTitle: 'Session profiles',
      sessionCount: (count: number) => `${count} temporary`,
      savePermanentlyButton: 'Save permanently',
      readOnlyBadge: 'Read-only',
      inspectJsonButton: 'Inspect JSON',
      hideJsonButton: 'Hide JSON',
      readOnlyNotice: 'Built-in presets cannot be edited directly.',
      readOnlyJsonLabel: (profileName: string) => `Read-only trust root JSON for ${profileName}`,
      duplicateAsCustomButton: 'Duplicate as custom profile',
      duplicateProfileName: (sourceName: string) => `${sourceName} (Custom)`,
      customSectionTitle: 'Custom profiles',
      savedCount: (count: number) => `${count} saved`,
      emptyCustomMessage:
        'No custom profiles saved yet. Import a .json file or create a new profile.',
      keyCount: (count: number) => (count === 1 ? '1 key' : `${count} keys`),
      activeWithKeys: (keyCount: number) =>
        keyCount === 1 ? 'Active · 1 valid key' : `Active · ${keyCount} valid keys`,
      activeInvalid: 'Active · Invalid JSON',
      activeValidating: 'Active · Validating…',
      useProfileButton: 'Use profile',
      editJsonButton: 'Edit JSON',
      renameButton: 'Rename',
      exportButton: 'Export .json',
      deleteButton: 'Delete',
      fingerprintsLabel: 'Authorized key fingerprints (ML-DSA-65 / Ed25519)',
      noFingerprints: 'No keys in this trust root.',
      editor: {
        createTitle: 'New custom profile',
        importTitle: 'Review imported profile',
        editTitle: (profileName: string) => `Edit JSON · ${profileName}`,
        nameLabel: 'Profile name',
        namePlaceholder: 'e.g. Audit Team Keys',
        descriptionLabel: 'Description (optional)',
        descriptionPlaceholder: 'Short note about these witness keys',
        jsonLabel: 'Trust root JSON (ML-DSA-65 or Ed25519 hex public keys)',
        jsonPlaceholder: '["<hex ML-DSA-65 or 64-char Ed25519 public key>"]',
        validationPending: 'Validating with local WASM verifier…',
        validationUnavailable: 'Local WASM verifier is not ready yet.',
        validationValid: (keyCount: number) =>
          keyCount === 1 ? 'Valid · 1 key' : `Valid · ${keyCount} keys`,
        validationInvalidPrefix: 'Validation error:',
        nameRequiredError: 'Enter a profile name before saving.',
        saveButton: 'Save changes',
        saveAndActivateButton: 'Save and use profile',
        cancelButton: 'Cancel',
      },
      rename: {
        inputAriaLabel: 'New profile name',
        saveButton: 'Save',
        cancelButton: 'Cancel',
      },
    },
    picker: {
      profileLabel: 'Trust root profile',
      builtInBadge: 'Built-in · Read-only',
      customBadge: 'Custom',
      sessionBadge: 'Session only',
      importButton: 'Import .json',
      exportButton: 'Export .json',
      renameButton: 'Rename',
      deleteButton: 'Delete',
      saveAsProfileButton: 'Save as profile',
      updateProfileButton: 'Update profile',
      saveButton: 'Save',
      cancelButton: 'Cancel',
      profileNameLabel: 'Profile name',
      profileNamePlaceholder: 'e.g. Audit Team Keys',
      validatingKeys: 'Validating keys…',
      validKeysCount: (count: number) => (count === 1 ? '1 valid key' : `${count} valid keys`),
      invalidTrustRoot: 'Invalid trust root',
      importValidationFailed: 'The imported file is not a valid ML-DSA-65 or Ed25519 trust root.',
      emptyNameError: 'Enter a name for the profile.',
      dropzoneSavePrompt: (suggestedName: string) =>
        `Trust root loaded from "${suggestedName}". Save it locally to reuse across sessions.`,
      expandButton: 'Expand',
      collapseButton: 'Collapse',
      activeKeysLabel: 'Active keys:',
      scopeNote:
        'Applies to ML-DSA-65 (.ovb bundle signers) and Ed25519 (legacy JSON attestations).',
      newProfileButton: 'New profile',
    },
    view: {
      readOnlyNotice: 'This built-in preset is read-only. Duplicate it to make changes.',
      duplicateButton: 'Duplicate as custom profile',
      duplicateProfileName: (profileName: string) => `${profileName} (Copy)`,
      sessionNotice:
        'This temporary profile is active for this session only and edits remain in memory. Save it permanently to reuse it across sessions.',
      savePermanentlyButton: 'Save permanently',
    },
    deleteDialog: {
      title: 'Delete trust root profile?',
      description: (profileName: string) =>
        `The profile "${profileName}" will be removed and this action cannot be undone.`,
      sessionWarning:
        'If this temporary profile is active, the verifier will fall back to the previous profile or the default preset.',
      customWarning:
        'Public keys saved in this custom profile will be removed from local device storage.',
      closeAriaLabel: 'Close delete confirmation dialog',
      cancelButton: 'Cancel',
      confirmButton: 'Delete profile',
    },
  },
  errors: {
    adapter: {
      ggufUnexpectedShape: 'The model inspection response does not match the declared shape.',
      ggufTimeout: (duration: string) => `Model inspection timed out (${duration}, timeout).`,
      modelAttestationUnexpectedShape:
        'The model attestation verification response does not match the declared shape.',
      updaterUnexpectedShape: 'The update check response does not match the declared shape.',
      updaterUnknownHandle:
        'The selected update is no longer available. Check for updates again before installing.',
      updaterTimeout: (duration: string) => `Update check timed out (${duration}, timeout).`,
    },
    fallbackDetail: 'No additional technical details.',
    wasm: {
      fetchFailed: {
        summary: 'Could not download the local verification module.',
        hint: 'Check your network connection, reload the page, and try again.',
      },
      unsupported: {
        summary: 'The browser could not initialize the local verification module.',
        hint: 'Make sure WebAssembly is enabled in your browser and try again.',
      },
      unknown: {
        summary: 'An unexpected error occurred while starting the local verifier.',
        hint: 'Try again or reload the page.',
      },
    },
    verification: {
      malformedJson: {
        summary: 'The entered content is not valid JSON.',
        hint: 'Check the formatting of the attestation and trust root and try again.',
      },
      sha256Mismatch: {
        summary: 'The cryptographic content digest does not match the expected value.',
        hint: 'Confirm that the attestation file or content has not been altered.',
      },
      invalidSignature: {
        summary: 'The digital signature could not be validated with the provided trust root.',
        hint: 'Verify that you loaded the correct trust root for this attestation.',
      },
      invalidInclusion: {
        summary: 'The Merkle ledger inclusion proof is invalid.',
        hint: 'The attestation may be tampered with or incomplete; obtain a valid copy.',
      },
      insufficientQuorum: {
        summary: 'The attestation did not meet the minimum number of valid witnesses.',
        hint: 'Confirm that the attestation includes enough trusted witness signatures.',
      },
      unknown: {
        summary: 'Attestation verification could not be completed.',
        hint: 'Check the entered data or inspect the technical details below.',
      },
    },
    ovb: {
      fileEmpty: {
        summary: 'The selected .ovb file is empty.',
        hint: 'Select a non-empty .ovb or .zip archive (max 32 MB), or restore the demo bundle to test verification.',
      },
      fileTooLarge: {
        summary: 'The selected .ovb file exceeds the 32 MB size limit.',
        hint: 'Choose a smaller .ovb or .zip archive (up to 32 MB), or restore the demo bundle to test verification.',
      },
      invalidArchive: {
        summary: 'The uploaded file is not a valid .ovb bundle.',
        hint: 'Confirm the file is an unmodified .ovb or .zip archive (max 32 MB), or restore the demo bundle to test verification.',
      },
      readFailed: {
        summary: 'Could not read the selected .ovb file.',
        hint: 'Check file read permissions and try loading the file again, or restore the demo bundle.',
      },
      tamperFailed: {
        summary: 'Could not simulate tampering on this .ovb bundle.',
        hint: 'Ensure the bundle contains valid AFiR receipts, or restore the demo bundle to test tamper detection.',
      },
      workerCrash: {
        summary: 'Isolated verification worker stopped unexpectedly',
        hint: 'The isolated verification worker crashed and was terminated automatically. Your workspace remains safe and unaffected.',
      },
      workerTimeout: {
        summary: 'Verification timed out in isolated worker',
        hint: 'The isolated verification worker exceeded the time limit and was terminated automatically. Your workspace remains safe and unaffected.',
      },
      cancelled: {
        summary: 'Verification cancelled.',
        hint: 'The isolated verification worker was terminated immediately. You can retry or load another .ovb bundle.',
      },
      unknown: {
        summary: 'Could not verify the .ovb bundle.',
        hint: 'Inspect the technical details below, load another .ovb file, or restore the demo bundle.',
      },
    },
    gguf: {
      fileNotFound: {
        summary: 'The model file was not found at the specified path.',
        hint: 'Confirm the file path and verify that the model exists on disk.',
      },
      permissionDenied: {
        summary: 'Permission denied while reading the specified model file.',
        hint: 'Check the file read permissions or select another location.',
      },
      notRegularFile: {
        summary: 'The specified path does not point to a regular file.',
        hint: 'Select a valid GGUF model file instead of a directory.',
      },
      fileTooLarge: {
        summary: 'The model file exceeds the maximum size supported for this operation.',
        hint: 'Use streaming inspection or select a file within the allowed size limit.',
      },
      invalidTrustRoot: {
        summary: 'The trust root provided to verify the model is invalid.',
        hint: 'Verify the JSON format and Ed25519 public keys in the trust root.',
      },
      invalidHeader: {
        summary: 'The file does not have a valid GGUF header.',
        hint: 'Confirm that the file is a complete GGUF model and is not truncated or corrupted.',
      },
      unexpectedShape: {
        summary: 'The model inspection response could not be interpreted.',
        hint: 'Restart the desktop application and try inspecting again.',
      },
      unknown: {
        summary: 'Could not complete inspection of the model file.',
        hint: 'Verify that the file is accessible and try again.',
      },
    },
    updater: {
      networkTimeout: {
        summary: 'Could not reach the update service.',
        hint: 'Check your internet connection and try again shortly.',
      },
      unsupportedPlatform: {
        summary: 'No update package is available for your operating system.',
        hint: 'Check the releases page to confirm support for this platform.',
      },
      invalidManifest: {
        summary: 'The received update manifest is invalid or could not be verified.',
        hint: 'Try again later or inspect the technical details below.',
      },
      unexpectedShape: {
        summary: 'The update service response has an unexpected format.',
        hint: 'Try again later; if the issue persists, update the application manually.',
      },
      unknown: {
        summary: 'Could not check for updates.',
        hint: 'Try again or inspect the technical details below.',
      },
    },
  },
};

export type EnCatalog = typeof EN;
