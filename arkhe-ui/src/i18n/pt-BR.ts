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
      trustRoots: {
        navLabel: 'Raízes de confiança',
        title: 'Raízes de confiança',
        lede: 'Gerencie perfis locais de chaves públicas Ed25519 sem enviar dados para servidores externos.',
      },
      updates: {
        navLabel: 'Atualizações',
        title: 'Atualizações',
        lede: 'Verifique se existem novas versões publicadas para o seu aplicativo desktop.',
      },
    },
    desktop: {
      brandTitle: 'Arkhe Desktop',
      versionLabel: 'v0.2.3',
      railFooter: 'Ed25519 · Offline',
      activeTrustRootEyebrow: 'Raiz de confiança ativa',
      switchProfileButton: 'Trocar perfil',
      clearButton: 'Limpar',
      cancelButton: 'Cancelar',
      staleBadge: 'desatualizado',
      copyButton: 'Copiar',
      copiedButton: 'Copiado',
      copyAriaLabel: (label: string) => `Copiar ${label}`,
      copiedAnnouncement: (label: string) => `${label} copiado para a área de transferência.`,
      inspectionCancelled: 'Inspeção cancelada.',
      updateCancelled: 'Consulta de atualizações cancelada.',
      verificationTabs: {
        attestation: 'Atestação JSON',
        modelAttestation: 'Modelo + Atestação',
        ovb: 'Pacote .ovb',
        modelAttestationUnavailableNote:
          'A verificação integrada de modelo GGUF com atestação está indisponível fora do aplicativo desktop.',
      },
      modelAttestation: {
        pathLabel: 'Caminho do modelo GGUF',
        pathPlaceholder: 'Informe o caminho local do arquivo .gguf…',
        reportTitle: 'Verificação do modelo e atestação',
        headerCheck: 'Cabeçalho GGUF',
        linkCheck: 'Ligação modelo ↔ atestação',
        pipelineCheck: 'Pipeline da atestação',
        declaredDigest: 'Resumo declarado na atestação',
        failedTitle: 'Verificação não produziu resultado',
        unavailableTitle: 'Verificação de modelo indisponível',
        unavailableDescription:
          'A verificação integrada do modelo exige o aplicativo desktop com acesso ao sistema de arquivos local.',
        verifyLinkedButton: 'Verificar atestação deste modelo',
        linkedSummaryPrefix: 'Ligação modelo-atestação:',
        pipelineStagesCount: (passed: number, total: number) =>
          `Pipeline (${passed}/${total} estágios)`,
      },
      ggufPicker: {
        browseButton: 'Selecionar arquivo…',
        dropTitle: 'Arraste um arquivo .gguf para esta área ou selecione do computador',
        dropSubtitle: 'A leitura ocorre localmente; os bytes do modelo não saem do dispositivo.',
        dropActive: 'Solte o arquivo .gguf para inspecionar',
        selectedBadge: 'Selecionado',
      },
      trustRootUi: {
        sectionLabel: 'Perfis de raiz de confiança',
        validKeysCount: (count: number) =>
          count === 1 ? '1 chave Ed25519 válida' : `${count} chaves Ed25519 válidas`,
        emptyError: 'A raiz de confiança está vazia. Informe ao menos uma chave pública Ed25519.',
        invalidError: (detail: string | null) =>
          detail
            ? `Raiz de confiança inválida (${detail}). Forneça um array JSON de chaves públicas Ed25519 de 32 bytes em hexadecimal.`
            : 'Raiz de confiança inválida. Forneça um array JSON de chaves públicas Ed25519 de 32 bytes em hexadecimal.',
        saveProfileButton: 'Salvar perfil',
        renameButton: 'Renomear',
        deleteButton: 'Excluir',
        importButton: 'Importar JSON',
        importInputAriaLabel: 'Importar raiz de confiança JSON',
        exportButton: 'Exportar JSON',
        profileNamePlaceholder: 'Nome do perfil…',
        saveConfirmButton: 'Salvar',
        renameConfirmButton: 'Confirmar',
      },
      validation: {
        attestationEmpty: 'Informe a atestação em JSON.',
        attestationInvalidJson: 'JSON inválido na atestação.',
        trustRootEmpty: 'Informe a raiz de confiança em JSON (array de chaves públicas em hex).',
        trustRootInvalidJson:
          'JSON inválido na raiz de confiança. Informe um array de chaves públicas em hex.',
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
      navAriaLabel: 'Modos de verificação',
      topbarShieldTitle: 'Verificação criptográfica offline',
      navVerifier: 'Verificador Offline',
      navSwitchMode: 'Alternar Modo',
      title: 'Verificação Offline Arkhe',
      subtitle: 'Verificação criptográfica local em WebAssembly sem chamadas a servidores.',
      wasmReady: 'verificador WASM: pronto',
      wasmLoading: 'verificador WASM: carregando',
      wasmFailed: 'verificador WASM: indisponível',
      pqcBadge: 'ML-DSA-65 + MMR',
      switchToLegacy: 'Atestação JSON legada',
      switchToOvb: 'Voltar ao verificador .ovb',
      bundleCardTitle: 'Pacote de Verificação Offline (.ovb)',
      bundleFormatTag: 'formato v2 · execução local',
      dropHint: 'Arraste outro arquivo .ovb para esta área ou use os controles ao lado',
      receiptsUnit: 'recibos',
      reverifyButton: 'Reverificar pacote',
      loadAnotherButton: 'Carregar outro .ovb',
      resultsTitle: 'Resultado da Verificação',
      verifyingLabel: 'Verificando pacote em Web Worker…',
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
      phasePassed: 'confere',
      phaseFailed: 'falhou',
      phaseRejected: 'rejeitado',
      phaseAfirReceipts: (receiptCount: number) => `8. Recibos AFiR (${receiptCount})`,
      tamperTitle: 'Teste de Adulteração',
      tamperDescription:
        'Injeta uma modificação determinística de 1 byte no conteúdo do recibo #04 em memória para demonstrar a detecção imediata de adulteração pelo verificador WASM.',
      tamperReceiptLabel: (receiptNumber: string) => `recibo #${receiptNumber}`,
      tamperByteAltered: ' (1 byte alterado)',
      tamperFailedError: 'Não foi possível adulterar o recibo alvo neste pacote.',
      tamperButton: 'Simular alteração de 1 byte',
      restoreButton: 'Restaurar pacote original',
      metadataTitle: 'Metadados Criptográficos',
      metadataBundleId: 'Identificador do pacote',
      metadataAlgorithm: 'Algoritmo',
      metadataMmrRoot: 'Raiz MMR',
      invalidFileError: 'Selecione um arquivo .ovb ou .zip válido (máx. 32 MB).',
      legacySubtitle: 'SHA-256 · Ed25519 · RFC 6962 · Quórum',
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
