/**
 * Catálogo tipado de mensagens em português europeu (PT-PT) para a interface Arkhe.
 *
 * Sem dependências externas de i18n: todas as chaves são verificadas em tempo
 * de compilação e testadas para garantir ausência de jargão interno, crases
 * literais, nomes de crates, comandos IPC ou comandos CLI de desenvolvimento.
 */

export const PT_PT = {
  shell: {
    brand: 'ARKHE // OS',
    modeToggle: {
      groupAriaLabel: 'Nível de exposição do sistema',
      basic: 'Modo Básico',
      advanced: 'Modo Avançado',
    },
    topNav: {
      searchAriaLabel: 'Pesquisar no registo',
      searchPlaceholder: 'Pesquisar no registo…',
      closeSearchAriaLabel: 'Fechar pesquisa',
      rootValidated: 'Raiz de confiança validada',
      hitlOverride: 'Controlo humano (bloqueio seguro)',
      actions: {
        terminal: 'Terminal do sistema',
        shield: 'Protecção do núcleo',
        vault: 'Cofre bloqueado',
      },
    },
    sideNav: {
      ariaLabel: 'Navegação principal',
      drawerTitle: 'Navegação',
      drawerDescription: 'Secções principais do espaço de trabalho',
      openDrawerAriaLabel: 'Abrir navegação',
      closeDrawerAriaLabel: 'Fechar navegação',
      tabs: {
        overview: 'Visão Geral',
        artifacts: 'Artefactos',
        models: 'Modelos',
        ledger: 'Registo',
        gates: 'Portões',
        forensics: 'Forense',
        wormgraph: 'Grafo',
        network: 'Rede',
        keys: 'Chaves',
        settings: 'Configuração',
      },
    },
  },
  app: {
    shell: {
      runtimeBrowser: 'WASM Runtime',
      runtimeDesktop: 'Ambiente de trabalho',
      browserCapabilitiesNote:
        'A inspecção de modelos GGUF e a verificação de actualizações requerem a aplicação de ambiente de trabalho.',
    },
    workflows: {
      verify: {
        navLabel: 'Verificação',
        title: 'Verificação de atestações',
        lede: 'A verificação corre localmente no seu dispositivo. Os dados introduzidos não são enviados para servidores externos.',
      },
      gguf: {
        navLabel: 'Modelo GGUF',
        title: 'Modelo GGUF',
        lede: 'Inspeccione localmente o resumo SHA-256 e o cabeçalho GGUF de um ficheiro de modelo sem enviar bytes pela rede.',
      },
      updates: {
        navLabel: 'Actualizações',
        title: 'Actualizações',
        lede: 'Verifique se existem novas versões publicadas para a sua aplicação de ambiente de trabalho.',
      },
    },
    header: {
      title: 'Verificação de atestações',
      lede: 'A verificação corre localmente no seu dispositivo. Os dados introduzidos não são enviados para servidores externos.',
      verifierStatus: {
        loading: 'Verificador local: a carregar',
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
        'Carregue os ficheiros JSON da atestação e da raiz de confiança, ou edite o conteúdo manualmente.',
      dropzoneLabel:
        'Arraste os ficheiros de atestação e raiz de confiança (.json) ou seleccione do computador',
      dropzoneDescription:
        'Classificação automática de atestação e raiz de confiança · Máx. 5 MB por ficheiro',
      dropzoneButton: 'Seleccionar ficheiros',
      loadedFilesAriaLabel: 'Ficheiros carregados',
      removeFileAriaLabel: (fileName: string) => `Remover ${fileName}`,
      fileLoadedAnnouncement: (fileName: string, role: string) =>
        `${fileName} carregado como ${role}`,
      noValidFileAnnouncement: 'Nenhum ficheiro válido foi carregado.',
      fileRemovedAnnouncement: (fileName: string) => `${fileName} removido.`,
      manualEditorToggle: 'Editar JSON manualmente',
      attestationLabel: 'Atestação (JSON)',
      attestationPlaceholder: '{"payload_b64":"…","merkle_root_hex":"…", …}',
      trustRootLabel: 'Raiz de confiança (JSON)',
      trustRootPlaceholder: '["1f8f…c2","a30b…77"]',
      submitButton: 'Verificar',
      loadSampleButton: 'Carregar exemplo válido',
      tamperDemoButton: 'Simular adulteração',
      loadingHint: 'A carregar o verificador local…',
      verifyingHint: 'A verificar a atestação…',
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
      title: 'Inspecção de modelo GGUF',
      badgeAvailable: 'Aplicação de ambiente de trabalho pronta',
      badgeUnavailable: 'Aplicação de ambiente de trabalho necessária',
      description:
        'Calcula localmente o resumo SHA-256 e valida o cabeçalho GGUF de um ficheiro de modelo no seu computador.',
      pathLabel: 'Caminho do ficheiro',
      pathPlaceholder: 'Indique o caminho completo do ficheiro de modelo local…',
      desktopRequiredNote:
        'A inspecção local de modelos está disponível na aplicação de ambiente de trabalho. A verificação de atestações acima continua a funcionar no navegador.',
      submitButton: 'Inspeccionar',
      inspectingHint: 'A ler o ficheiro…',
    },
    inspectionCard: {
      unavailableTitle: 'Inspecção indisponível no navegador',
      unavailableDescription:
        'A inspecção local de ficheiros de modelo requer a aplicação de ambiente de trabalho. Isto não é um erro de leitura nem um resultado sobre o modelo.',
      failedTitle: 'Não foi possível inspeccionar o modelo',
      failedDetailsAriaLabel: 'Detalhes técnicos — inspecção do modelo',
      reportTitle: 'Inspecção do modelo',
      headerValidBadge: 'cabeçalho GGUF válido',
      headerInvalidBadge: 'cabeçalho recusado',
      readFromPrefix: 'Ficheiro lido:',
      absentValue: 'ausente',
      facts: {
        digest: 'Resumo SHA-256 do modelo',
        bytes: 'Bytes lidos do ficheiro',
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
      title: 'Actualizações da aplicação',
      badgeAvailable: 'Serviço disponível',
      badgeUnavailable: 'Aplicação de ambiente de trabalho necessária',
      description:
        'Verifique se existem novas versões disponíveis e instale actualizações directamente na aplicação.',
      desktopRequiredNote:
        'A verificação de actualizações está disponível na aplicação de ambiente de trabalho. Pode premir o botão abaixo para confirmar este estado.',
      checkButton: 'Procurar actualizações',
      checkingHint: 'A verificar actualizações…',
      installingHint: 'instalação em curso…',
    },
    updateResultCard: {
      failedTitle: 'Não foi possível verificar actualizações',
      failedBadge: 'Falha na consulta',
      retryButton: 'Tentar novamente',
      failedDetailsAriaLabel: 'Detalhes técnicos — actualizações',
      unavailableTitle: 'Consulta indisponível no navegador',
      unavailableBadge: 'Ambiente de trabalho necessário',
      unavailableDescription:
        'A verificação de actualizações só está disponível na aplicação de ambiente de trabalho. A verificação de atestações acima continua a funcionar normalmente.',
      noReleaseTitle: 'Nenhuma versão publicada',
      noReleaseBadge: 'Sem publicação',
      noReleaseDescription:
        'Ainda não existe uma versão publicada para comparação neste canal. Não foi possível determinar se a aplicação está actualizada.',
      availableTitle: 'Actualização disponível',
      currentTitle: 'Aplicação actualizada',
      availableBadge: (version: string) => `versão ${version}`,
      currentBadge: 'já actualizada',
      availableSummary: (currentVersion: string, latestVersion: string) =>
        `Está a utilizar a versão ${currentVersion}; a versão ${latestVersion} está disponível.`,
      currentSummary: (currentVersion: string, publishedVersion: string) =>
        `Está a utilizar a versão ${currentVersion}; a versão publicada (${publishedVersion}) não é mais recente.`,
      facts: {
        currentVersion: 'Versão em execução',
        publishedVersion: 'Versão publicada',
        assetName: 'Pacote seleccionado',
        assetKind: 'Formato',
        publishedAt: 'Publicado em',
        notDeclared: 'não declarado',
      },
      notesLabel: 'Notas:',
      installButton: 'Descarregar e instalar',
      confirmInstallButton: 'Confirmar instalação',
      cancelInstallButton: 'Cancelar',
      confirmInstallNotice: (version: string) =>
        `A versão ${version} será descarregada e instalada para substituir a versão em execução.`,
      downloadingLabel: 'A descarregar actualização…',
      startingDownloadLabel: 'A iniciar transferência…',
      finalizingInstallLabel: 'A concluir instalação…',
      progressAriaLabel: 'Progresso da transferência da actualização',
      installedBadge: 'Instalada',
      installedRestartNotice: (version: string) =>
        `Actualização para a versão ${version} instalada. Reinicie a aplicação manualmente para executar a nova versão.`,
      installFailedTitle: 'Não foi possível instalar a actualização',
      installFailedDetailsAriaLabel: 'Detalhes técnicos — instalação da actualização',
      installUnavailable:
        'A instalação de actualizações só está disponível na aplicação de ambiente de trabalho.',
    },
    technicalDetails: {
      toggleLabel: 'Detalhes técnicos',
    },
    ovb: {
      navVerifier: 'Verificador Offline',
      navSwitchMode: 'Alternar Modo',
      title: 'Verificação Offline Arkhe',
      subtitle: 'Verificação criptográfica local em WebAssembly sem chamadas a servidores.',
      wasmReady: 'verificador WASM: pronto',
      wasmLoading: 'verificador WASM: a carregar',
      wasmFailed: 'verificador WASM: indisponível',
      pqcBadge: 'ML-DSA-65 + MMR',
      switchToLegacy: 'Atestação JSON legada',
      switchToOvb: 'Voltar ao verificador .ovb',
      bundleCardTitle: 'Pacote de Verificação Offline (.ovb)',
      bundleFormatTag: 'formato v2 · offline-first',
      dropHint: 'Arraste outro ficheiro .ovb para esta área ou utilize os controlos ao lado',
      reverifyButton: 'Re-verificar pacote',
      loadAnotherButton: 'Carregar outro .ovb',
      resultsTitle: 'Resultado da Verificação',
      verifyingLabel: 'A verificar pacote em Web Worker…',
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
        `Adulteração detetada · ${passedPhases}/${totalPhases} fases (${passedChecks}/${totalChecks} passos)`,
      phasePassed: 'confere',
      phaseFailed: 'falhou',
      phaseRejected: 'rejeitado',
      tamperTitle: 'Modo Tamper (Teste de Adulteração)',
      tamperDescription:
        'Injeta uma modificação determinística de 1 byte no payload do recibo #04 em memória para demonstrar a deteção imediata de adulteração pelo verificador WASM.',
      tamperButton: 'Simular alteração de 1 byte',
      restoreButton: 'Restaurar pacote original',
      metadataTitle: 'Metadados Criptográficos',
      metadataBundleId: 'Bundle ID',
      metadataAlgorithm: 'Algoritmo',
      metadataMmrRoot: 'Raiz MMR',
      invalidFileError: 'Seleccione um ficheiro .ovb ou .zip válido (máx. 32 MB).',
    },
  },
  errors: {
    adapter: {
      ggufUnexpectedShape: 'A resposta da inspecção do modelo não tem a forma declarada.',
      updaterUnexpectedShape:
        'A resposta da verificação de actualizações não tem a forma declarada.',
      updaterUnknownHandle:
        'A actualização seleccionada já não está disponível. Procure actualizações novamente antes de instalar.',
    },
    fallbackDetail: 'Sem detalhes técnicos adicionais.',
    wasm: {
      fetchFailed: {
        summary: 'Não foi possível transferir o módulo de verificação local.',
        hint: 'Verifique a ligação à rede, recarregue a página e tente novamente.',
      },
      unsupported: {
        summary: 'O navegador não conseguiu inicializar o módulo de verificação local.',
        hint: 'Confirme que o WebAssembly está activo no navegador e tente novamente.',
      },
      unknown: {
        summary: 'Ocorreu um erro inesperado ao iniciar o verificador local.',
        hint: 'Tente novamente ou recarregue a página.',
      },
    },
    verification: {
      malformedJson: {
        summary: 'O conteúdo introduzido não é um ficheiro JSON válido.',
        hint: 'Verifique a formatação da atestação e da raiz de confiança e tente novamente.',
      },
      sha256Mismatch: {
        summary: 'O resumo criptográfico do conteúdo não corresponde ao esperado.',
        hint: 'Confirme que o ficheiro ou o conteúdo da atestação não foi alterado.',
      },
      invalidSignature: {
        summary: 'A assinatura digital não pôde ser validada com a raiz de confiança fornecida.',
        hint: 'Verifique se carregou a raiz de confiança correcta para esta atestação.',
      },
      invalidInclusion: {
        summary: 'A prova de inclusão no registo Merkle é inválida.',
        hint: 'A atestação pode estar adulterada ou incompleta; obtenha uma cópia válida.',
      },
      insufficientQuorum: {
        summary: 'A atestação não atingiu o número mínimo de testemunhas válidas.',
        hint: 'Confirme se a atestação inclui assinaturas de testemunhas suficientes e confiáveis.',
      },
      unknown: {
        summary: 'A verificação da atestação não pôde ser concluída.',
        hint: 'Verifique os dados introduzidos ou consulte os detalhes técnicos abaixo.',
      },
    },
    gguf: {
      fileNotFound: {
        summary: 'O ficheiro de modelo não foi encontrado no caminho indicado.',
        hint: 'Confirme o caminho do ficheiro e verifique se o modelo existe no disco.',
      },
      permissionDenied: {
        summary: 'Sem permissão para ler o ficheiro de modelo indicado.',
        hint: 'Verifique as permissões de leitura do ficheiro ou seleccione outro local.',
      },
      invalidHeader: {
        summary: 'O ficheiro não apresenta um cabeçalho GGUF válido.',
        hint: 'Confirme que o ficheiro é um modelo GGUF completo e não está truncado ou corrompido.',
      },
      unexpectedShape: {
        summary: 'A resposta da inspecção do modelo não pôde ser interpretada.',
        hint: 'Reinicie a aplicação de ambiente de trabalho e tente inspeccionar novamente.',
      },
      unknown: {
        summary: 'Não foi possível concluir a inspecção do ficheiro de modelo.',
        hint: 'Verifique se o ficheiro está acessível e tente novamente.',
      },
    },
    updater: {
      networkTimeout: {
        summary: 'Não foi possível contactar o serviço de actualizações.',
        hint: 'Verifique a ligação à internet e tente novamente dentro de momentos.',
      },
      unsupportedPlatform: {
        summary: 'Não existe um pacote de actualização disponível para o seu sistema operativo.',
        hint: 'Consulte a página de publicações para verificar o suporte desta plataforma.',
      },
      invalidManifest: {
        summary: 'O manifesto de actualização recebido é inválido ou não pôde ser verificado.',
        hint: 'Tente novamente mais tarde ou consulte os detalhes técnicos abaixo.',
      },
      unexpectedShape: {
        summary: 'A resposta do serviço de actualizações tem um formato inesperado.',
        hint: 'Tente novamente mais tarde; se o problema persistir, actualize a aplicação manualmente.',
      },
      unknown: {
        summary: 'Não foi possível verificar se existem actualizações.',
        hint: 'Tente novamente ou consulte os detalhes técnicos abaixo.',
      },
    },
  },
} as const;

export type PtPtCatalog = typeof PT_PT;
