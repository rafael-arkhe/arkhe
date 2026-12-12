/**
 * Typed English (en) message catalog for the Arkhe UI.
 *
 * Zero external i18n dependencies: all keys are checked at compile time against
 * `MessageCatalog` and validated by tests for structural parity and absence of
 * internal jargon, literal backticks, crate names, IPC commands, or CLI commands.
 */
import type { MessageCatalog } from './types';

export const EN: MessageCatalog = {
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
      searchAriaLabel: 'Search ledger',
      mobileSearchAriaLabel: 'Search system',
      searchPlaceholder: 'Search ledger…',
      closeSearchAriaLabel: 'Close search',
      rootValidated: 'Trust root validated',
      hitlOverride: 'Human control (safe lock)',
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
  },
  primitives: {
    fileDropzone: {
      defaultButtonLabel: 'Select files',
    },
  },
  app: {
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
        lede: 'Manage local Ed25519 public key profiles without sending data to external servers.',
      },
      updates: {
        navLabel: 'Updates',
        title: 'Updates',
        lede: 'Check if newer versions have been published for your desktop application.',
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
        validKeysCount: (count: number) =>
          count === 1 ? '1 Ed25519 key verified' : `${count} Ed25519 keys verified`,
        emptyError: 'Trust root is empty. Provide at least one Ed25519 public key.',
        invalidError: (detail: string | null) =>
          detail
            ? `Invalid trust root (${detail}). Provide a JSON array of 32-byte hex Ed25519 public keys.`
            : 'Invalid trust root. Provide a JSON array of 32-byte hex Ed25519 public keys.',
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
      submitButton: 'Inspect',
      inspectingHint: 'Reading file…',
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
      installFailedTitle: 'Could not install the update',
      installFailedDetailsAriaLabel: 'Technical details — update installation',
      installUnavailable: 'Installing updates is only available in the desktop application.',
    },
    technicalDetails: {
      toggleLabel: 'Technical details',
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
      navAriaLabel: 'Verification modes',
      topbarShieldTitle: 'Offline cryptographic verification',
      navVerifier: 'Offline Verifier',
      navSwitchMode: 'Switch Mode',
      title: 'Arkhe Offline Verification',
      subtitle: 'Local cryptographic verification in WebAssembly with zero server calls.',
      wasmReady: 'WASM verifier: ready',
      wasmLoading: 'WASM verifier: loading',
      wasmFailed: 'WASM verifier: unavailable',
      pqcBadge: 'ML-DSA-65 + MMR',
      switchToLegacy: 'Legacy JSON attestation',
      switchToOvb: 'Back to .ovb verifier',
      bundleCardTitle: 'Offline Verification Bundle (.ovb)',
      bundleFormatTag: 'v2 format · local-first',
      dropHint: 'Drag another .ovb file here or use the controls on the side',
      receiptsUnit: 'receipts',
      reverifyButton: 'Re-verify bundle',
      loadAnotherButton: 'Load another .ovb',
      resultsTitle: 'Verification Result',
      verifyingLabel: 'Verifying bundle in Web Worker…',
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
      phasePassed: 'passed',
      phaseFailed: 'failed',
      phaseRejected: 'rejected',
      phaseAfirReceipts: (receiptCount: number) => `8. AFiR Receipts (${receiptCount})`,
      tamperTitle: 'Tamper Test',
      tamperDescription:
        'Injects a deterministic 1-byte modification into receipt #04 in memory to demonstrate immediate tamper detection by the WASM verifier.',
      tamperReceiptLabel: (receiptNumber: string) => `receipt #${receiptNumber}`,
      tamperByteAltered: ' (1 byte modified)',
      tamperFailedError: 'Could not tamper with the target receipt in this bundle.',
      tamperButton: 'Simulate 1-byte change',
      restoreButton: 'Restore original bundle',
      metadataTitle: 'Cryptographic Metadata',
      metadataBundleId: 'Bundle ID',
      metadataAlgorithm: 'Algorithm',
      metadataMmrRoot: 'MMR Root',
      invalidFileError: 'Select a valid .ovb or .zip file (max 32 MB).',
      legacySubtitle: 'SHA-256 · Ed25519 · RFC 6962 · Quorum',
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
      officialDescription: 'Official Arkhe release and witness Ed25519 public keys.',
      devLocalName: 'Local development',
      devLocalDescription: 'Local deterministic keys (seeds 1–3) for the verification sample.',
    },
    defaultCustomDescription: 'Custom profile saved locally in the browser.',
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
