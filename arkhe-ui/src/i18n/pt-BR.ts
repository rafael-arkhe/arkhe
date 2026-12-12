/**
 * Catálogo padrão de mensagens em português do Brasil (pt-BR) para a interface Arkhe.
 *
 * Sem dependências externas de i18n: todas as chaves são verificadas em tempo
 * de compilação contra `MessageCatalog` e testadas para garantir ausência de
 * vocabulário pt-PT, rótulos em inglês indevidos, crases literais, nomes de
 * crates, comandos IPC ou comandos CLI de desenvolvimento.
 */
import type { MessageCatalog } from './types';

export const PT_BR: MessageCatalog = {
  documentTitle: 'Arkhe — Verificação de atestações',
  shell: {
    brand: 'ARKHE // OS',
    modeToggle: {
      groupAriaLabel: 'Nível de exposição do sistema',
      basic: 'Modo Básico',
      advanced: 'Modo Avançado',
    },
    themeToggle: {
      groupAriaLabel: 'Tema',
      system: 'Sistema',
      light: 'Claro',
      dark: 'Escuro',
    },
    localeSelector: {
      ariaLabel: 'Idioma da interface',
      options: {
        'pt-BR': 'Português (BR)',
        'pt-PT': 'Português (PT)',
        en: 'English',
      },
    },
    topNav: {
      searchAriaLabel: 'Pesquisar no registro',
      mobileSearchAriaLabel: 'Pesquisar no sistema',
      searchPlaceholder: 'Pesquisar no registro…',
      closeSearchAriaLabel: 'Fechar pesquisa',
      rootValidated: 'Raiz de confiança validada',
      hitlOverride: 'Controle humano (bloqueio seguro)',
      actions: {
        terminal: 'Terminal do sistema',
        shield: 'Proteção do núcleo',
        vault: 'Cofre bloqueado',
      },
    },
    sideNav: {
      ariaLabel: 'Navegação principal',
      drawerTitle: 'Navegação',
      drawerDescription: 'Seções principais do espaço de trabalho',
      openDrawerAriaLabel: 'Abrir navegação',
      closeDrawerAriaLabel: 'Fechar navegação',
      tabs: {
        overview: 'Visão Geral',
        artifacts: 'Artefatos',
        models: 'Modelos',
        ledger: 'Registro',
        gates: 'Portões',
        forensics: 'Forense',
        wormgraph: 'Grafo',
        network: 'Rede',
        keys: 'Chaves',
        settings: 'Configurações',
      },
    },
  },
  primitives: {
    fileDropzone: {
      defaultButtonLabel: 'Selecionar arquivos',
    },
  },
  app: {
    documentTitles: {
      ovb: 'Verificação Offline (.ovb) — Arkhe',
      gguf: 'Modelo GGUF — Arkhe',
      legacy: 'Atestação JSON legada — Arkhe',
      error: 'Erro inesperado — Arkhe',
    },
    shell: {
      runtimeBrowser: 'Motor WebAssembly',
      runtimeDesktop: 'Aplicativo desktop',
      browserCapabilitiesNote:
        'A inspeção de modelos GGUF e a verificação de atualizações exigem o aplicativo desktop.',
    },
    workflows: {
      verify: {
        navLabel: 'Verificação',
        title: 'Verificação de atestações',
        lede: 'A verificação ocorre localmente no seu dispositivo. Os dados inseridos não são enviados para servidores externos.',
      },
      gguf: {
        navLabel: 'Modelo GGUF',
        title: 'Modelo GGUF',
        lede: 'Inspecione localmente o resumo SHA-256 e o cabeçalho GGUF de um arquivo de modelo sem enviar bytes pela rede.',
      },
      updates: {
        navLabel: 'Atualizações',
        title: 'Atualizações',
        lede: 'Verifique se existem novas versões publicadas para o seu aplicativo desktop.',
      },
    },
    header: {
      title: 'Verificação de atestações',
      lede: 'A verificação ocorre localmente no seu dispositivo. Os dados inseridos não são enviados para servidores externos.',
      verifierStatus: {
        loading: 'Verificador local: carregando',
        ready: 'Verificador local: pronto',
        failed: 'Verificador local: indisponível',
      },
    },
    wasmFailedCard: {
      title: 'Não foi possível carregar o verificador local',
      retryButton: 'Tentar novamente',
      detailsAriaLabel: 'Detalhes técnicos — carregamento do verificador',
    },
    attestationForm: {
      title: 'Atestação e raiz de confiança',
      description:
        'Carregue os arquivos JSON da atestação e da raiz de confiança, ou edite o conteúdo manualmente.',
      dropzoneLabel:
        'Arraste os arquivos de atestação e raiz de confiança (.json) ou selecione do computador',
      dropzoneDescription:
        'Classificação automática de atestação e raiz de confiança · Máx. 5 MB por arquivo',
      dropzoneButton: 'Selecionar arquivos',
      loadedFilesAriaLabel: 'Arquivos carregados',
      removeFileAriaLabel: (fileName: string) => `Remover ${fileName}`,
      fileLoadedAnnouncement: (fileName: string, role: string) =>
        `${fileName} carregado como ${role}`,
      noValidFileAnnouncement: 'Nenhum arquivo válido foi carregado.',
      fileRemovedAnnouncement: (fileName: string) => `${fileName} removido.`,
      manualEditorToggle: 'Editar JSON manualmente',
      attestationLabel: 'Atestação (JSON)',
      attestationPlaceholder: '{"payload_b64":"…","merkle_root_hex":"…", …}',
      trustRootLabel: 'Raiz de confiança (JSON)',
      trustRootPlaceholder: '["1f8f…c2","a30b…77"]',
      submitButton: 'Verificar',
      loadSampleButton: 'Carregar exemplo válido',
      tamperDemoButton: 'Simular adulteração',
      loadingHint: 'Carregando o verificador local…',
      verifyingHint: 'Verificando a atestação…',
    },
    verificationFailureCard: {
      title: 'Não foi possível verificar a atestação',
      detailsAriaLabel: 'Detalhes técnicos — verificação',
    },
    reportCard: {
      title: 'Resultado',
      verdicts: {
        verified: 'Verificada',
        partial: 'Parcial',
        error: 'Rejeitada',
      },
      allStagesPassed: 'Todas as quatro verificações passaram com sucesso.',
      stagesFailed: (failed: number, total: number) =>
        `${failed} de ${total} verificações falharam.`,
      stagePassed: 'confere',
      stageFailed: 'falha',
      stages: {
        sha256: 'Resumo SHA-256 do conteúdo',
        signature: 'Assinatura Ed25519 contra a raiz de confiança',
        inclusion: 'Inclusão Merkle (RFC 6962)',
        quorum: 'Quórum de testemunhas distintas (≥ 2)',
      },
      causeLabel: 'Causa:',
      detailsAriaLabel: 'Detalhes técnicos — resultado da verificação',
    },
    ggufForm: {
      title: 'Inspeção de modelo GGUF',
      badgeAvailable: 'Aplicativo desktop pronto',
      badgeUnavailable: 'Aplicativo desktop necessário',
      description:
        'Calcula localmente o resumo SHA-256 e valida o cabeçalho GGUF de um arquivo de modelo no seu computador.',
      pathLabel: 'Caminho do arquivo',
      pathPlaceholder: 'Informe o caminho completo do arquivo de modelo local…',
      desktopRequiredNote:
        'A inspeção local de modelos está disponível no aplicativo desktop. A verificação de atestações acima continua funcionando no navegador.',
      submitButton: 'Inspecionar',
      inspectingHint: 'Lendo o arquivo…',
    },
    inspectionCard: {
      unavailableTitle: 'Inspeção indisponível no navegador',
      unavailableDescription:
        'A inspeção local de arquivos de modelo exige o aplicativo desktop. Isso não é um erro de leitura nem um resultado sobre o modelo.',
      failedTitle: 'Não foi possível inspecionar o modelo',
      failedDetailsAriaLabel: 'Detalhes técnicos — inspeção do modelo',
      reportTitle: 'Inspeção do modelo',
      headerValidBadge: 'cabeçalho GGUF válido',
      headerInvalidBadge: 'cabeçalho recusado',
      readFromPrefix: 'Arquivo lido:',
      absentValue: 'ausente',
      facts: {
        digest: 'Resumo SHA-256 do modelo',
        bytes: 'Bytes lidos do arquivo',
        magic: 'Assinatura GGUF',
        magicValid: 'confere',
        magicInvalid: 'não confere',
        version: 'Versão declarada',
        tensors: 'Tensores',
        metadataKv: 'Pares chave-valor',
      },
      headerCauseLabel: 'Causa:',
      headerDetailsAriaLabel: 'Detalhes técnicos — cabeçalho GGUF',
    },
    updatesCard: {
      title: 'Atualizações do aplicativo',
      badgeAvailable: 'Serviço disponível',
      badgeUnavailable: 'Aplicativo desktop necessário',
      description:
        'Verifique se existem novas versões disponíveis e instale atualizações diretamente no aplicativo.',
      desktopRequiredNote:
        'A verificação de atualizações está disponível no aplicativo desktop. Você pode clicar no botão abaixo para confirmar este estado.',
      checkButton: 'Procurar atualizações',
      checkingHint: 'Verificando atualizações…',
      installingHint: 'instalação em andamento…',
    },
    updateResultCard: {
      failedTitle: 'Não foi possível verificar atualizações',
      failedBadge: 'Falha na consulta',
      retryButton: 'Tentar novamente',
      failedDetailsAriaLabel: 'Detalhes técnicos — atualizações',
      unavailableTitle: 'Consulta indisponível no navegador',
      unavailableBadge: 'Aplicativo desktop necessário',
      unavailableDescription:
        'A verificação de atualizações só está disponível no aplicativo desktop. A verificação de atestações acima continua funcionando normalmente.',
      noReleaseTitle: 'Nenhuma versão publicada',
      noReleaseBadge: 'Sem publicação',
      noReleaseDescription:
        'Ainda não existe uma versão publicada para comparação neste canal. Não foi possível determinar se o aplicativo está atualizado.',
      availableTitle: 'Atualização disponível',
      currentTitle: 'Aplicativo atualizado',
      availableBadge: (version: string) => `versão ${version}`,
      currentBadge: 'já atualizado',
      availableSummary: (currentVersion: string, latestVersion: string) =>
        `Você está usando a versão ${currentVersion}; a versão ${latestVersion} está disponível.`,
      currentSummary: (currentVersion: string, publishedVersion: string) =>
        `Você está usando a versão ${currentVersion}; a versão publicada (${publishedVersion}) não é mais recente.`,
      facts: {
        currentVersion: 'Versão em execução',
        publishedVersion: 'Versão publicada',
        assetName: 'Pacote selecionado',
        assetKind: 'Formato',
        publishedAt: 'Publicado em',
        notDeclared: 'não declarado',
      },
      notesLabel: 'Notas:',
      installButton: 'Baixar e instalar',
      confirmInstallButton: 'Confirmar instalação',
      cancelInstallButton: 'Cancelar',
      confirmInstallNotice: (version: string) =>
        `A versão ${version} será baixada e instalada para substituir a versão em execução.`,
      downloadingLabel: 'Baixando atualização…',
      startingDownloadLabel: 'Iniciando transferência…',
      finalizingInstallLabel: 'Concluindo instalação…',
      progressAriaLabel: 'Progresso da transferência da atualização',
      installedBadge: 'Instalada',
      installedRestartNotice: (version: string) =>
        `Atualização para a versão ${version} instalada. Reinicie o aplicativo manualmente para executar a nova versão.`,
      installFailedTitle: 'Não foi possível instalar a atualização',
      installFailedDetailsAriaLabel: 'Detalhes técnicos — instalação da atualização',
      installUnavailable: 'A instalação de atualizações só está disponível no aplicativo desktop.',
    },
    technicalDetails: {
      toggleLabel: 'Detalhes técnicos',
    },
    errorBoundary: {
      title: 'Ocorreu um erro inesperado',
      description:
        'A interface encontrou uma falha durante a renderização. Você pode tentar novamente ou recarregar o aplicativo.',
      detailsAriaLabel: 'Detalhes do erro do aplicativo',
      unknownRenderError: 'Erro desconhecido durante a renderização.',
      retryButton: 'Tentar novamente',
      reloadButton: 'Recarregar aplicativo',
    },
    ovb: {
      skipToMain: 'Pular para o conteúdo principal',
      navAriaLabel: 'Modos de verificação',
      topbarShieldTitle: 'Verificação criptográfica offline',
      navVerifier: 'Verificador Offline',
      navGgufModel: 'Modelo GGUF',
      navTamperLab: 'Laboratório de Adulteração',
      navLegacyJson: 'JSON Legado',
      navSwitchMode: 'Alternar Modo',
      title: 'Verificação Offline Arkhe',
      subtitle: 'Verificação criptográfica local no seu dispositivo sem chamadas a servidores.',
      wasmReady: 'Verificador local: pronto',
      wasmLoading: 'Verificador local: carregando',
      wasmFailed: 'Verificador local: indisponível',
      pqcBadge: 'ML-DSA-65 + MMR',
      switchToLegacy: 'Atestação JSON legada',
      switchToOvb: 'Voltar ao verificador .ovb',
      bundleCardTitle: 'Pacote de Verificação Offline (.ovb)',
      bundleFormatTag: 'formato v2 · execução local',
      sampleBadge: 'Pacote de exemplo',
      sampleNotice: (bundleName: string) =>
        `Exibindo pacote de exemplo pré-carregado (${bundleName}). Envie seu próprio arquivo .ovb para auditar dados de produção.`,
      sampleUploadButton: 'Enviar seu .ovb',
      dropHint: 'Arraste outro arquivo .ovb para esta área ou use os controles ao lado',
      receiptsUnit: 'recibos',
      reverifyButton: 'Reverificar pacote',
      loadAnotherButton: 'Carregar outro .ovb',
      resultsTitle: 'Resultado da Verificação',
      verifyingLabel: 'Verificando pacote localmente…',
      verificationFailedBadge: 'Falha na verificação',
      checklistUnavailableTitle: 'Lista de verificação indisponível',
      checklistUnavailableDescription:
        'O pacote não pôde ser interpretado em etapas verificáveis. Consulte o resumo do erro acima.',
      verdictPassed: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) =>
        `Verificada · ${passedPhases}/${totalPhases} fases (${passedChecks}/${totalChecks} passos)`,
      verdictFailed: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) =>
        `Adulteração detectada · ${passedPhases}/${totalPhases} fases (${passedChecks}/${totalChecks} passos)`,
      verdictInvalidFormat: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) =>
        `Formato inválido · ${passedPhases}/${totalPhases} fases (${passedChecks}/${totalChecks} passos)`,
      verdictPolicyFailed: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) =>
        `Falha de política · ${passedPhases}/${totalPhases} fases (${passedChecks}/${totalChecks} passos)`,
      phases: {
        zip_parse: '1. Leitura do arquivo ZIP',
        manifest_cbor: '2. Manifesto CBOR',
        mldsa65_signature: '3. Assinatura ML-DSA-65',
        bundle_id: '4. Identificador do pacote (BLAKE3)',
        file_integrity: '5. Integridade de arquivos',
        wasm_digest: '6. Resumo do módulo fixado',
        execution_policy: '7. Política de execução',
        afir_receipts: '8. Recibos AFiR',
        mmr_consistency: '9. Prova de consistência MMR',
        final_verdict: '10. Veredito final',
      },
      phasePassed: 'confere',
      phaseFailed: 'falhou',
      phaseRejected: 'rejeitado',
      phaseAfirReceipts: (receiptCount: number) => `8. Recibos AFiR (${receiptCount})`,
      tamperTitle: 'Laboratório de Adulteração',
      tamperDescription: (receiptNumber: string) =>
        `Injeta uma modificação determinística de 1 byte no conteúdo do recibo #${receiptNumber} em memória para demonstrar a detecção imediata de adulteração pelo verificador local.`,
      tamperReceiptSelectLabel: 'Recibo alvo',
      tamperEmptyReceipts:
        'Este pacote não contém recibos AFiR para adulteração. Carregue um pacote com pelo menos um recibo para executar a simulação de 1 byte.',
      tamperLabBundleSummaryLabel: 'Pacote ativo em memória',
      tamperReceiptLabel: (receiptNumber: string) => `recibo #${receiptNumber}`,
      tamperByteAltered: ' (1 byte alterado)',
      tamperFailedError: 'Não foi possível adulterar o recibo alvo neste pacote.',
      tamperButton: 'Simular alteração de 1 byte',
      restoreButton: 'Restaurar pacote original',
      metadataTitle: 'Metadados Criptográficos',
      metadataBundleId: 'Identificador do pacote',
      metadataAlgorithm: 'Algoritmo',
      metadataMmrRoot: 'Raiz MMR',
      metadataComputedMmrRoot: 'Raiz MMR calculada',
      metadataComputedMmrMismatch: 'divergente',
      metadataWasmDigest: 'Resumo do módulo',
      metadataPolicyDigest: 'Resumo da política',
      metadataFormatVersion: 'Versão do formato',
      metadataReceiptCount: 'Quantidade de recibos',
      metadataArchiveBytes: 'Tamanho do pacote',
      metadataReceipts: 'Recibos',
      metadataReceiptsVerified: (count: number) => `${count} verificados`,
      openTamperLabLink: 'Testar detecção no Laboratório de Adulteração →',
      expandAllButton: 'Expandir tudo',
      collapseAllButton: 'Recolher tudo',
      copyJsonButton: 'Copiar JSON',
      copyJsonCopied: 'Copiado',
      exportJsonButton: 'Exportar JSON',
      jsonCopiedAnnouncement: 'Relatório JSON de verificação copiado para a área de transferência.',
      jsonExportedAnnouncement: (filename: string) =>
        `Relatório de verificação exportado como ${filename}.`,
      copyFailedAnnouncement: 'Não foi possível copiar o valor para a área de transferência.',
      checkPassed: 'confere',
      checkFailed: 'falhou',
      noChecksInPhase: 'Nenhum passo individual registrado nesta fase.',
      receiptsSectionSummary: (shown: number, total: number) =>
        `Exibindo ${shown} de ${total} recibos`,
      receiptsFailedOnlyLabel: 'Somente falhas',
      receiptsAllPassedEmpty: 'Todos os recibos passaram na verificação.',
      receiptExpectedLabel: 'Esperado',
      receiptActualLabel: 'Obtido',
      copyDigestAriaLabel: (label: string) => `Copiar ${label}`,
      copiedAnnouncement: (label: string) => `${label} copiado para a área de transferência.`,
      revealFullValueAriaLabel: (label: string) => `Exibir valor completo de ${label}`,
      hideFullValueAriaLabel: (label: string) => `Ocultar valor completo de ${label}`,
      invalidFileError: 'Selecione um arquivo .ovb ou .zip válido (máx. 32 MB).',
      legacySubtitle: 'SHA-256 · Ed25519 · RFC 6962 · Quórum',
    },
    ggufWorkbench: {
      sidebarTitle: 'Modelos da sessão',
      sidebarEmpty: 'Nenhum modelo inspecionado nesta sessão.',
      inspectFileButton: 'Inspecionar arquivo .gguf',
      inspectingButton: 'Inspecionando…',
      dropzoneHint: 'Ou arraste um arquivo .gguf para esta janela',
      dropzoneActive: 'Solte o arquivo .gguf para iniciar a inspeção',
      emptyStateTitle: 'Inspecione um modelo GGUF localmente',
      emptyStateDescription:
        'Selecione ou arraste um arquivo .gguf para ler o cabeçalho, extrair metadados chave-valor em streaming e validar a atestação criptográfica sem carregar o modelo inteiro na memória.',
      browserFallbackTitle: 'Inspeção nativa de arquivos GGUF requer o aplicativo desktop',
      browserFallbackDescription:
        'No navegador não há acesso direto em streaming ao sistema de arquivos para modelos de vários gigabytes. Abra o aplicativo desktop do Arkhe para inspecionar arquivos .gguf localmente.',
      browserFallbackBadge: 'Somente no aplicativo desktop',
      statusVerified: 'Verificado',
      statusHeaderValid: 'Cabeçalho válido',
      statusAttention: 'Atenção',
      statusFailed: 'Falhou',
      copyDigestButton: 'Copiar',
      copiedDigestButton: 'Copiado',
      headerVersionBadge: (version: number, tensors: number) =>
        `GGUF v${version} · ${tensors} tensores`,
      headerInvalidBadge: 'Cabeçalho inválido',
      bindingFullPayloadBadge: 'Vínculo completo',
      bindingStreamingDigestBadge: 'Vínculo por resumo em streaming',
      bindingNotVerifiedBadge: 'Sem atestação verificada',
      tabsAriaLabel: 'Seções de inspeção do modelo GGUF',
      tabOverview: 'Visão geral',
      tabMetadataKv: 'Metadados KV',
      tabAttestation: 'Atestação',
      overviewArchitecture: 'Arquitetura',
      overviewFileSize: 'Tamanho do arquivo',
      overviewFormatVersion: 'Versão GGUF',
      overviewTensors: 'Tensores',
      overviewKvCount: 'Pares de metadados KV',
      overviewBindingMode: 'Modo de vínculo',
      overviewPath: 'Caminho local',
      overviewUnknownArchitecture: 'Não declarada',
      overviewHeaderErrorTitle: 'Diagnóstico do cabeçalho',
      metadataSearchPlaceholder: 'Filtrar chaves, tipos ou valores…',
      metadataSearchAriaLabel: 'Filtrar metadados chave-valor',
      metadataCountSummary: (shown: number, total: number) =>
        `${shown} de ${total} entradas exibidas`,
      metadataColumnKey: 'Chave',
      metadataColumnType: 'Tipo',
      metadataColumnValue: 'Valor',
      metadataEmpty: 'Nenhum par chave-valor extraído deste arquivo.',
      metadataNoMatch: 'Nenhuma entrada corresponde ao filtro informado.',
      metadataTruncatedNotice:
        'Os metadados foram truncados ou abreviados para preservar o limite de memória em streaming. O resumo SHA-256 continua exato sobre o arquivo inteiro.',
      metadataErrorNotice: (message: string) =>
        `Leitura de metadados interrompida: ${message}. O resumo SHA-256 e o cabeçalho permanecem disponíveis.`,
      metadataEntryTruncatedTag: 'abreviado',
      attestationDropzoneTitle: 'Carregar atestação e raiz de confiança (.json)',
      attestationDropzoneDescription:
        'Arraste ou selecione os arquivos JSON de atestação e raiz de confiança para validar a ligação criptográfica com este modelo.',
      attestationDropzoneButton: 'Selecionar JSON',
      attestationJsonLabel: 'Atestação JSON',
      attestationJsonPlaceholder: 'Cole aqui o conteúdo JSON da atestação do modelo…',
      attestationTrustRootLabel: 'Raiz de confiança (chaves Ed25519)',
      attestationTrustRootPlaceholder: 'Cole aqui o JSON da raiz de confiança…',
      attestationVerifyButton: 'Verificar atestação do modelo',
      attestationVerifyingButton: 'Verificando atestação…',
      attestationStreamingNote:
        'Modelo acima de 256 MiB: a verificação usa vínculo por resumo SHA-256 em streaming sem carregar o modelo inteiro na memória.',
      attestationFullPayloadNote:
        'Modelo até 256 MiB: a verificação confirma byte a byte que o conteúdo atestado coincide exatamente com este arquivo.',
      attestationDigestLinkLabel: 'Ligação de resumo SHA-256',
      attestationDigestLinkMatched: 'Resumo do modelo confere com a atestação',
      attestationDigestLinkMismatch: 'Resumo do modelo diverge da atestação',
      attestationDigestLinkUnavailable: 'Ligação indisponível (JSON de atestação inválido)',
      attestationVerdictPassed: 'Modelo e atestação verificados',
      attestationVerdictFailed: 'Verificação da atestação falhou',
      attestationPayloadModeLabel: 'Modo de vinculação',
      attestationPayloadFullValue: 'Carga completa (byte a byte)',
      attestationPayloadStreamingValue: 'Resumo em streaming (acima de 256 MiB)',
      footerLocalOnly: 'Verificação 100% local · Zero bytes enviados pela rede',
      footerSessionOnly: 'Histórico mantido apenas em memória nesta sessão',
      footerChunkInfo: 'Leitura em streaming de 64 KiB',
    },
  },
  intake: {
    roles: {
      attestation: 'Atestação',
      trustRoot: 'Raiz de confiança',
      bundle: 'Atestação + Raiz de confiança',
    },
    errors: {
      ovbUnsupported: (fileName: string) =>
        `Arquivo "${fileName}": pacotes .ovb ainda não são suportados neste modo. Carregue os arquivos .json de atestação e raiz de confiança.`,
      zipUnsupported: (fileName: string) =>
        `Arquivo "${fileName}": arquivos ZIP/.ovb ainda não são suportados neste modo. Carregue os arquivos .json de atestação e raiz de confiança.`,
      fileTooLarge: (fileName: string, formattedSize: string) =>
        `Arquivo "${fileName}" excede o limite de 5 MB (${formattedSize}).`,
      readFailed: (fileName: string) => `Não foi possível ler o arquivo "${fileName}".`,
      invalidJson: (fileName: string) =>
        `Arquivo "${fileName}" não contém JSON válido. Verifique a sintaxe e tente novamente.`,
      unknownShape: (fileName: string) =>
        `Arquivo "${fileName}" não corresponde a uma atestação nem a uma raiz de confiança JSON reconhecida.`,
    },
  },
  trustRoots: {
    presets: {
      officialName: 'Arkhe Oficial (Lançamento)',
      officialDescription: 'Chaves públicas Ed25519 oficiais de lançamento e testemunhas da Arkhe.',
      devLocalName: 'Desenvolvimento local',
      devLocalDescription:
        'Chaves determinísticas locais (sementes 1–3) para o exemplo de verificação.',
    },
    defaultCustomDescription: 'Perfil personalizado salvo localmente no navegador.',
    defaultImportedName: 'Perfil importado',
    notices: {
      storageUnavailable:
        'O armazenamento local do navegador está indisponível; os perfis personalizados serão mantidos apenas nesta sessão.',
      storageBlocked:
        'O armazenamento local do navegador está bloqueado; usando o perfil padrão nesta sessão.',
      corruptedReset:
        'Os perfis salvos localmente estavam corrompidos e foram restaurados para o perfil padrão.',
      saveUnavailable:
        'O armazenamento local do navegador está indisponível; as alterações ficam ativas apenas nesta sessão.',
      saveFailed:
        'Não foi possível gravar no armazenamento local do navegador; as alterações ficam ativas apenas nesta sessão.',
    },
    importErrors: {
      fileTooLarge: (fileName: string) => `O arquivo "${fileName}" excede o limite de 5 MB.`,
      readFailed: (fileName: string) => `Não foi possível ler o arquivo "${fileName}".`,
    },
    picker: {
      profileLabel: 'Perfil de raiz de confiança',
      builtInBadge: 'Predefinido · Somente leitura',
      customBadge: 'Personalizado',
      importButton: 'Importar .json',
      exportButton: 'Exportar .json',
      renameButton: 'Renomear',
      deleteButton: 'Excluir',
      saveAsProfileButton: 'Salvar como perfil',
      updateProfileButton: 'Atualizar perfil',
      saveButton: 'Salvar',
      cancelButton: 'Cancelar',
      profileNameLabel: 'Nome do perfil',
      profileNamePlaceholder: 'Ex.: Chaves da Equipe de Auditoria',
      validatingKeys: 'Validando chaves…',
      validKeysCount: (count: number) =>
        count === 1 ? '1 chave Ed25519 válida' : `${count} chaves Ed25519 válidas`,
      invalidTrustRoot: 'Raiz de confiança inválida',
      importValidationFailed: 'O arquivo importado não é uma raiz de confiança Ed25519 válida.',
      emptyNameError: 'Informe um nome para o perfil.',
      dropzoneSavePrompt: (suggestedName: string) =>
        `Raiz de confiança carregada de "${suggestedName}". Salve localmente para reutilizar entre sessões.`,
    },
  },
  errors: {
    adapter: {
      ggufUnexpectedShape: 'A resposta da inspeção do modelo não tem a forma declarada.',
      ggufTimeout: (duration: string) =>
        `A inspeção do modelo excedeu o tempo limite (${duration}).`,
      modelAttestationUnexpectedShape:
        'A resposta da verificação de atestação do modelo não tem a forma declarada.',
      updaterUnexpectedShape:
        'A resposta da verificação de atualizações não tem a forma declarada.',
      updaterUnknownHandle:
        'A atualização selecionada não está mais disponível. Procure atualizações novamente antes de instalar.',
      updaterTimeout: (duration: string) =>
        `A consulta de atualizações excedeu o tempo limite (${duration}).`,
    },
    fallbackDetail: 'Sem detalhes técnicos adicionais.',
    wasm: {
      fetchFailed: {
        summary: 'Não foi possível transferir o módulo de verificação local.',
        hint: 'Verifique a conexão de rede, recarregue a página e tente novamente.',
      },
      unsupported: {
        summary: 'O navegador não conseguiu inicializar o módulo de verificação local.',
        hint: 'Confirme que o WebAssembly está ativo no navegador e tente novamente.',
      },
      unknown: {
        summary: 'Ocorreu um erro inesperado ao iniciar o verificador local.',
        hint: 'Tente novamente ou recarregue a página.',
      },
    },
    verification: {
      malformedJson: {
        summary: 'O conteúdo inserido não é um arquivo JSON válido.',
        hint: 'Verifique a formatação da atestação e da raiz de confiança e tente novamente.',
      },
      sha256Mismatch: {
        summary: 'O resumo criptográfico do conteúdo não corresponde ao esperado.',
        hint: 'Confirme que o arquivo ou o conteúdo da atestação não foi alterado.',
      },
      invalidSignature: {
        summary: 'A assinatura digital não pôde ser validada com a raiz de confiança fornecida.',
        hint: 'Verifique se carregou a raiz de confiança correta para esta atestação.',
      },
      invalidInclusion: {
        summary: 'A prova de inclusão no registro Merkle é inválida.',
        hint: 'A atestação pode estar adulterada ou incompleta; obtenha uma cópia válida.',
      },
      insufficientQuorum: {
        summary: 'A atestação não atingiu o número mínimo de testemunhas válidas.',
        hint: 'Confirme se a atestação inclui assinaturas de testemunhas suficientes e confiáveis.',
      },
      unknown: {
        summary: 'A verificação da atestação não pôde ser concluída.',
        hint: 'Verifique os dados inseridos ou consulte os detalhes técnicos abaixo.',
      },
    },
    gguf: {
      fileNotFound: {
        summary: 'O arquivo de modelo não foi encontrado no caminho informado.',
        hint: 'Confirme o caminho do arquivo e verifique se o modelo existe no disco.',
      },
      permissionDenied: {
        summary: 'Sem permissão para ler o arquivo de modelo informado.',
        hint: 'Verifique as permissões de leitura do arquivo ou selecione outro local.',
      },
      notRegularFile: {
        summary: 'O caminho informado não aponta para um arquivo regular.',
        hint: 'Selecione um arquivo de modelo GGUF válido em vez de uma pasta.',
      },
      fileTooLarge: {
        summary: 'O arquivo de modelo excede o limite de tamanho suportado para esta operação.',
        hint: 'Use a inspeção em streaming ou selecione um arquivo dentro do limite permitido.',
      },
      invalidTrustRoot: {
        summary: 'A raiz de confiança fornecida para verificar o modelo é inválida.',
        hint: 'Verifique o formato JSON e as chaves públicas Ed25519 da raiz de confiança.',
      },
      invalidHeader: {
        summary: 'O arquivo não apresenta um cabeçalho GGUF válido.',
        hint: 'Confirme que o arquivo é um modelo GGUF completo e não está truncado ou corrompido.',
      },
      unexpectedShape: {
        summary: 'A resposta da inspeção do modelo não pôde ser interpretada.',
        hint: 'Reinicie o aplicativo desktop e tente inspecionar novamente.',
      },
      unknown: {
        summary: 'Não foi possível concluir a inspeção do arquivo de modelo.',
        hint: 'Verifique se o arquivo está acessível e tente novamente.',
      },
    },
    updater: {
      networkTimeout: {
        summary: 'Não foi possível contatar o serviço de atualizações.',
        hint: 'Verifique a conexão com a internet e tente novamente em instantes.',
      },
      unsupportedPlatform: {
        summary: 'Não existe um pacote de atualização disponível para o seu sistema operacional.',
        hint: 'Consulte a página de publicações para verificar o suporte desta plataforma.',
      },
      invalidManifest: {
        summary: 'O manifesto de atualização recebido é inválido ou não pôde ser verificado.',
        hint: 'Tente novamente mais tarde ou consulte os detalhes técnicos abaixo.',
      },
      unexpectedShape: {
        summary: 'A resposta do serviço de atualizações tem um formato inesperado.',
        hint: 'Tente novamente mais tarde; se o problema persistir, atualize o aplicativo manualmente.',
      },
      unknown: {
        summary: 'Não foi possível verificar se existem atualizações.',
        hint: 'Tente novamente ou consulte os detalhes técnicos abaixo.',
      },
    },
  },
};

export type PtBrCatalog = typeof PT_BR;
