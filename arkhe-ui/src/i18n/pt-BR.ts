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
      skipToMain: 'Ir para o conteúdo principal',
      searchAriaLabel: 'Pesquisar no registro',
      mobileSearchAriaLabel: 'Pesquisar no sistema',
      searchPlaceholder: 'Pesquisar no registro…',
      closeSearchAriaLabel: 'Fechar pesquisa',
      rootValidated: 'Raiz de confiança validada',
      hitlOverride: 'Controle humano (bloqueio seguro)',
      docsLinkLabel: 'Documentação',
      docsLinkAriaLabel: 'Abrir documentação (abre em nova aba)',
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
    appLauncher: {
      triggerAriaLabel: 'Alternar aplicativo',
      menuAriaLabel: 'Ecossistema Arkhe',
      menuHeading: 'Ecossistema Arkhe',
    },
  },
  surfaces: {
    core: {
      name: 'Arkhe-Intra Core',
      description: 'Núcleo de documentos e evidências',
    },
    enterprise: {
      name: 'Arkhe Enterprise',
      description: 'Governança e conformidade corporativa',
    },
    govtech: {
      name: 'Arkhe GovTech',
      description: 'Conformidade e operações públicas',
    },
  },
  cockpit: {
    tau: {
      CONFIRMADO: 'CONFIRMADO',
      DERIVADO: 'DERIVADO',
      HIPÓTESE: 'HIPÓTESE',
      REPORTADO: 'REPORTADO',
      'NÃO ENCONTRADO': 'NÃO ENCONTRADO',
    },
    tauSrOnlyPrefix: 'Status epistêmico tau:',
    tauDegraded: 'ACAL degradado',
    oodMode: {
      labels: {
        nominal: 'Nominal',
        'ood-hold': 'OOD-HOLD',
        recovering: 'Recuperando',
      },
      nominalSummary: 'Operação nominal dentro do envelope validado.',
      oodHoldTitle: 'OOD-HOLD — ações autônomas pausadas',
      oodHoldSummary:
        'O agente pausou ações autônomas porque o runtime detectou operação fora do envelope validado. Nenhuma ação crítica será executada até a verificação e recuperação do envelope.',
      oodHoldStepsHeading: 'Passos de verificação e recuperação:',
      oodHoldSteps: [
        'Inspecione a telemetria e as evidências do desvio fora do envelope validado.',
        'Confirme o retorno ao domínio validado e a integridade das camadas L0–L9.',
        'Aguarde a transição para Recuperando e nova validação antes de retomar ações autônomas.',
      ],
      recoveringTitle: 'Recuperando — validação intermediária em andamento',
      recoveringSummary:
        'O runtime está retornando ao envelope validado em modo intermediário. O estado epistêmico permanece provisório (HIPÓTESE) até a conclusão integral das verificações.',
      recoveringStepsHeading: 'Verificações em andamento:',
      recoveringSteps: [
        'Acompanhe a revalidação das etapas de prova e do quórum antes de tratar o estado como Nominal.',
      ],
    },
    acalTau: {
      CONFIRMADO: 'CONFIRMADO',
      REPORTADO: 'REPORTADO',
      DERIVADO: 'DERIVADO',
      HIPOTESE: 'HIPÓTESE',
      NAO_ENCONTRADO: 'NÃO ENCONTRADO',
    },
    observationalOnlyNotice:
      'Monitoramento ACAL estritamente observacional (indicadores funcionais; não comprova consciência fenomenal nem senciência).',
    functionalIndicatorNotice:
      'Indicadores funcionais ACAL (GWT+HOT, AST, τ): medidas matemáticas e operacionais — não implicam consciência fenomenal ou senciência.',
    triad: {
      integrity: 'Integridade',
      authority: 'Autoridade',
      availability: 'Disponibilidade',
      gaugeAriaLabel: (title: string, quorum: string, status: string) =>
        `${title} ${quorum}, ${status}`,
    },
    layers: {
      listAriaLabel: 'Pilha de camadas L0 a L9',
      authorityAriaLabel: 'Camada com autoridade',
      blockedBy: (layerId: string) => `Bloqueada por ${layerId}`,
      names: {
        L0: 'Base de execução e cadeia de suprimento',
        L1: 'Primitivas canônicas',
        L2: 'Kernel (TCB)',
        L3: 'Governança',
        L4: 'Evidência',
        L5: 'Verificação pura',
        L6: 'Cognição',
        L7: 'Trabalho e orquestração',
        L8: 'Distribuição',
        L9: 'Interfaces e descoberta',
      },
    },
    proof: {
      optionalBadge: 'opcional',
      stepStatuses: {
        pass: 'Aprovada',
        fail: 'Reprovada',
        pending: 'Pendente',
        skipped: 'Ignorada',
      },
      verdicts: {
        Verified: 'Verificado',
        Rejected: 'Rejeitado',
        Incomplete: 'Incompleto',
      },
      reasons: {
        stepFailed: (stepLabel: string) => `Etapa reprovada: ${stepLabel}`,
        noSteps: 'Nenhuma etapa de verificação informada',
        stepsMissing: (steps: string) => `Etapas pendentes: ${steps}`,
      },
    },
    gate: {
      evidencePresent: 'evidência presente',
      reasons: {
        evidenceMissing: 'Evidência ausente',
        incomplete: (detail: string) => `Evidência incompleta: ${detail}`,
        refuted: (detail: string) => `Evidência refutada: ${detail}`,
        pending: (detail: string) => `Evidência pendente: ${detail}`,
        oodHold: 'Bloqueado em OOD-HOLD: ações autônomas pausadas fora do envelope validado',
      },
    },
    ruleShift: {
      title: 'Mudança de regra em tempo real detectada',
      badge: 'Mudança de regra',
      summary: (fromRule: string, toRule: string) =>
        `Transição de regra ativa de ${fromRule} para ${toRule}. Evidências anteriores exigem revalidação antes da liberação.`,
      holdNotice:
        'Execução mantida em contenção (fail-closed) até que o novo conjunto de regras seja verificado.',
      ariaLabel: 'Alerta de mudança de regra em tempo real',
    },
    abstention: {
      title: 'Abstenção calibrada acionada',
      badge: 'Abstenção calibrada',
      summary: (reason: string) =>
        `O sistema absteve-se de executar a ação por incerteza calibrada (${reason}).`,
      defaultReason: 'evidência fora do envelope calibrado',
      epistemicNotice:
        'Indicador operacional de calibração ACAL; abstenção não implica estado subjetivo ou senciência.',
      ariaLabel: 'Alerta de abstenção calibrada',
    },
    goalShiftParity: {
      parityHeld: 'Paridade mantida',
      frontierRegression: 'Regressão de fronteira sob mudança de objetivo',
      baselineUnavailable: 'Baseline humano indisponível (fail-closed)',
      revisionSummary: (revision: number, current: string, baseline: string) =>
        `rev. ${revision} · atual ${current} vs baseline ${baseline}`,
      baselineUnavailableDetail: (revision: number) =>
        `rev. ${revision} · estado degradado sem baseline humano`,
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
      trustRoots: 'Raízes de Confiança — Arkhe',
      usfStudio: 'USF P7 · Unified Studio — Arkhe',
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
      trustRoots: {
        navLabel: 'Raízes de Confiança',
        title: 'Raízes de Confiança',
        lede: 'Gerencie perfis locais de chaves públicas ML-DSA-65 (.ovb) e Ed25519 (JSON legado) para verificação offline.',
      },
      updates: {
        navLabel: 'Atualizações',
        title: 'Atualizações',
        lede: 'Verifique se existem novas versões publicadas para o seu aplicativo desktop.',
      },
      usfStudio: {
        navLabel: 'USF P7 Studio',
        title: 'USF P7 · Unified Studio',
        lede: 'Bancada de engenharia e governança normativa dos 25 laboratórios, hierarquia /usf/, mediação de política USF-FND-003, artefatos WORM e conformidade. Sem autoridade de segurança própria.',
        authorityBarAriaLabel: 'Contexto normativo e separação de autoridade USF P7',
        viewsNavAriaLabel: 'Visões do USF P7 Unified Studio',
        exportAuditBundleButton: 'Baixar pacote de auditoria P7 (JSON)',
        copyAuditBundleButton: 'Copiar auditoria P7',
        downloadReportButton: 'Baixar relatório JSON',
        copyReportButton: 'Copiar relatório JSON',
        downloadXcfButton: 'Baixar revisão XCF (JSON)',
        copyLinkButton: 'Copiar link do modo Studio',
        openVerifierShortcut: 'Abrir verificador OVB',
        openTrustRootsShortcut: 'Gerenciar raízes de confiança',
        docsLinkLabel: 'Especificação normativa',
        exportedAuditFeedback: 'Pacote de auditoria USF P7 exportado localmente em JSON.',
        copiedFeedback: 'Conteúdo copiado para a área de transferência.',
        copyFailedFeedback: 'Não foi possível copiar para a área de transferência neste navegador.',
      },
      cognitiveComposer: {
        navLabel: 'Composer Cognitivo',
        title: 'Composer Cognitivo Local',
        lede: 'Streaming tipado CognitiveStreamEventV1 em loopback local (BitLLM 127.0.0.1:7778 ou Ollama local), citações RFC 8785 JCS, DPG S1 e WormGraph (NEG).',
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
          count === 1 ? '1 chave válida' : `${count} chaves válidas`,
        emptyError:
          'A raiz de confiança está vazia. Informe ao menos uma chave pública ML-DSA-65 ou Ed25519.',
        invalidError: (detail: string | null) =>
          detail
            ? `Raiz de confiança inválida (${detail}). Forneça um array JSON de chaves públicas ML-DSA-65 (.ovb) ou Ed25519 de 32 bytes (JSON legado) em hexadecimal.`
            : 'Raiz de confiança inválida. Forneça um array JSON de chaves públicas ML-DSA-65 (.ovb) ou Ed25519 de 32 bytes (JSON legado) em hexadecimal.',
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
      copyJsonButton: 'Copiar JSON',
      copiedJsonButton: 'Copiado',
      downloadJsonButton: 'Baixar JSON',
      copyJsonSuccessAnnouncement:
        'Relatório de verificação em JSON copiado para a área de transferência.',
      copyJsonErrorAnnouncement:
        'Não foi possível copiar o relatório de verificação em JSON para a área de transferência.',
      downloadJsonAnnouncement: (filename: string) =>
        `Relatório de verificação baixado como ${filename}.`,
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
      selectFileButton: 'Selecionar arquivo…',
      dropzoneTitle: 'Arraste um arquivo .gguf para esta janela ou selecione do disco',
      dropzoneTitleDragging: 'Solte o arquivo .gguf aqui para inspecionar',
      dropzoneSubtitle:
        'A leitura ocorre localmente no aplicativo desktop — os bytes nunca saem do dispositivo.',
      submitButton: 'Inspecionar',
      inspectingHint: 'Lendo o arquivo…',
      chooseFileButton: 'Escolher arquivo .gguf',
      copyDigestLabel: 'Copiar resumo SHA-256',
      copiedDigestLabel: 'Resumo SHA-256 copiado',
      copyDigestAnnouncement: 'Resumo SHA-256 copiado para a área de transferência.',
      copyFailedAnnouncement: 'Não foi possível copiar o resumo SHA-256.',
    },
    ggufAttestation: {
      title: 'Atestação vinculada do modelo',
      sizeCapNote: 'Suporta verificação de carga vinculada até 256 MiB',
      sizeCapExceededBanner:
        'Este modelo excede o limite de 256 MiB para verificação de atestação vinculada. A inspeção de cabeçalho e SHA-256 acima continua disponível em streaming.',
      verifyButton: 'Verificar atestação vinculada',
      verifyingHint: 'Verificando atestação vinculada…',
      verifyAnotherButton: 'Verificar outra atestação',
      manualJsonToggle: 'Editar JSON manualmente',
      headerLabel: 'Cabeçalho GGUF:',
      linkLabel: 'Vínculo do resumo do modelo:',
      linkMatches: 'confere',
      linkMismatch: 'não confere',
      linkAbsent: 'ausente',
      payloadIsModelLabel: 'Carga corresponde ao modelo:',
      yesLabel: 'sim',
      noLabel: 'não',
      failedTitle: 'Não foi possível verificar a atestação do modelo',
      failedDetailsAriaLabel: 'Detalhes técnicos — atestação do modelo',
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
      staleBadge: 'desatualizado',
      copyButton: 'Copiar',
      copiedButton: 'Copiado',
      copyDigestAriaLabel: (label: string) => `Copiar ${label}`,
      copiedAnnouncement: (label: string) => `${label} copiado para a área de transferência.`,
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
      closeDrawerAriaLabel: 'Fechar painel de atualizações',
      topbarTriggerAriaLabel: 'Abrir painel de atualizações do aplicativo',
      staleBadge: 'desatualizado',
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
      startingDownloadLabel: 'Iniciando download…',
      finalizingInstallLabel: 'Concluindo instalação…',
      progressAriaLabel: 'Progresso do download da atualização',
      installedBadge: 'Instalada',
      installedRestartNotice: (version: string) =>
        `Atualização para a versão ${version} instalada. Reinicie o aplicativo manualmente para executar a nova versão.`,
      restartNowButton: 'Reiniciar agora',
      restartingLabel: 'Reiniciando…',
      restartFailedNotice:
        'Não foi possível reiniciar automaticamente. Reinicie o aplicativo manualmente para executar a nova versão.',
      installFailedTitle: 'Não foi possível instalar a atualização',
      installFailedDetailsAriaLabel: 'Detalhes técnicos — instalação da atualização',
      installUnavailable: 'A instalação de atualizações só está disponível no aplicativo desktop.',
    },
    updatesDrawer: {
      topbarLabel: (version: string) => `v${version}`,
      topbarAvailableLabel: (version: string) => `v${version} · Atualização disponível`,
      topbarAriaLabel: (version: string, available: boolean) =>
        available
          ? `Versão ${version}, atualização disponível. Abrir painel de atualizações`
          : `Versão ${version}. Abrir painel de atualizações`,
      subtitleDesktop: (version: string) => `Aplicativo desktop · v${version}`,
      subtitleBrowser: (version: string) => `Navegador · v${version}`,
      closeAriaLabel: 'Fechar painel de atualizações',
      checkOnStartupLabel: 'Procurar atualizações ao iniciar',
      checkNowButton: 'Verificar agora',
      idleTitle: 'Verificação manual sob demanda',
      idleDescription:
        'Nenhuma conexão de rede é feita automaticamente. Clique em Verificar agora ou ative a opção ao iniciar para consultar novas versões.',
      releaseNotesLabel: 'Notas da versão',
    },
    technicalDetails: {
      toggleLabel: 'Detalhes técnicos',
      troubleshootingLinkLabel: 'Guia de solução de problemas',
      troubleshootingLinkAriaLabel: 'Abrir guia de solução de problemas (abre em nova aba)',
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
      wasmRecovering: 'Verificador local: reiniciando…',
      wasmFailed: 'Verificador local: indisponível',
      pqcBadge: 'ML-DSA-65 + MMR',
      switchToLegacy: 'Atestação JSON legada',
      switchToOvb: 'Voltar ao verificador .ovb',
      bundleCardTitle: 'Pacote de Verificação Offline (.ovb)',
      bundleFormatTag: 'formato v2 · execução local',
      emptyTitle: 'Arraste um pacote .ovb aqui para verificar',
      emptyHint:
        'Selecione um arquivo .ovb local ou carregue o pacote de exemplo para testar a verificação offline.',
      selectBundleButton: 'Selecionar arquivo .ovb',
      trySampleButton: 'Testar pacote de exemplo',
      sampleBadge: 'Pacote de exemplo',
      sampleNotice: (bundleName: string) =>
        `Exibindo pacote de exemplo pré-carregado (${bundleName}). Envie seu próprio arquivo .ovb para auditar dados de produção.`,
      sampleUploadButton: 'Enviar seu .ovb',
      dropHint: 'Arraste outro arquivo .ovb para esta área ou use os controles ao lado',
      receiptsUnit: 'recibos',
      reverifyButton: 'Reverificar pacote',
      loadAnotherButton: 'Carregar outro .ovb',
      cancelButton: 'Cancelar',
      dismissErrorAriaLabel: 'Fechar alerta',
      diagnosticDocsAriaLabel: (code: string) => `Abrir documentação de ${code} (abre em nova aba)`,
      recoveryModal: {
        closeAriaLabel: 'Fechar modal de recuperação',
        timeoutLimitTag: (bundleName: string, timeoutSeconds: number) =>
          `${bundleName} · limite de ${timeoutSeconds}s`,
        crashTag: (bundleName: string) => `${bundleName} · worker isolado`,
        dismissButton: 'Dispensar',
        loadAnotherButton: 'Carregar outro .ovb',
        retryButton: 'Tentar verificação novamente',
      },
      resultsTitle: 'Resultado da Verificação',
      reportLocaleLabel: (locale: string) => `Idioma do relatório: ${locale}`,
      verifyingLabel: 'Verificando pacote localmente…',
      retryButton: 'Tentar novamente',
      restartVerifierButton: 'Reiniciar verificador',
      dismissErrorButton: 'Dispensar',
      verificationFailedBadge: 'Verificação falhou',
      verificationInterruptedBadge: 'Verificação interrompida',
      verificationInterruptedTitle: 'A verificação não foi concluída',
      verificationInterruptedDescription:
        'Tente verificar novamente acima para executar todas as 10 fases criptográficas, incluindo verificações de assinatura ML-DSA-65 e provas de inclusão MMR.',
      checklistUnavailableTitle: 'Lista de verificação indisponível para este pacote',
      checklistUnavailableDescription:
        'Corrija o erro do pacote acima ou carregue outro arquivo .ovb para executar todas as 10 fases de verificação.',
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
        `Formato de arquivo inválido · ${passedPhases}/${totalPhases} fases (${passedChecks}/${totalChecks} passos)`,
      verdictPolicyViolation: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) =>
        `Violação de política · ${passedPhases}/${totalPhases} fases (${passedChecks}/${totalChecks} passos)`,
      verdictUntrustedSigner: (
        passedPhases: number,
        totalPhases: number,
        passedChecks: number,
        totalChecks: number,
      ) =>
        `Signatário não confiável · ${passedPhases}/${totalPhases} fases (${passedChecks}/${totalChecks} passos)`,
      verdicts: {
        verified: {
          title: 'Pacote verificado',
          description:
            'Todas as 10 fases de verificação foram aprovadas. Assinaturas criptográficas, resumos de arquivos e a prova de consistência MMR estão íntegros.',
        },
        invalid_format: {
          title: 'Formato de arquivo inválido (não é adulteração)',
          description:
            'Este arquivo não pôde ser lido como um pacote .ovb válido. Verifique se o arquivo está completo e tente carregá-lo novamente.',
        },
        untrusted_signer: {
          title: 'Signatário não confiável (sem raiz de confiança autorizada)',
          description:
            'A integridade interna do pacote foi verificada, mas a chave pública ML-DSA-65 do signatário não está autorizada por nenhuma raiz de confiança ativa. Configure uma raiz de confiança antes de confiar neste pacote.',
          configureTrustRootButton: 'Configurar raiz de confiança',
          trustSignerButton: 'Confiar neste signatário',
        },
        policy_violation: {
          title: 'Violação de política de execução',
          description:
            'O arquivo pôde ser lido, mas não atende às regras obrigatórias de política de execução ou ao resumo fixado do verificador.',
        },
        integrity_violation: {
          title: 'Adulteração detectada',
          description:
            'Uma ou mais verificações criptográficas falharam. O conteúdo do pacote, as assinaturas ou a prova de consistência MMR não conferem com o manifesto selado.',
        },
      },
      trustSignerModal: {
        title: 'Confiar neste signatário',
        description:
          'Confirme a impressão digital BLAKE3 por um canal independente antes de adicionar esta chave pública ML-DSA-65 a um perfil personalizado de raiz de confiança.',
        closeAriaLabel: 'Fechar diálogo de autorização do signatário',
        fingerprintLabel: 'Impressão digital do signatário (BLAKE3)',
        publicKeyLabel: 'Chave pública ML-DSA-65',
        targetSectionLabel: 'Perfil de destino da raiz de confiança',
        targetAppendOption: (profileName: string) =>
          `Adicionar chave ao perfil personalizado ativo (${profileName})`,
        targetAppendSessionOption: (profileName: string) =>
          `Adicionar chave ao perfil temporário da sessão (${profileName})`,
        targetCreateOption: 'Clonar em um novo perfil personalizado',
        targetReadonlyHint: (presetName: string) =>
          `O perfil predefinido "${presetName}" é somente leitura. Ao confirmar, suas chaves serão clonadas em um novo perfil personalizado que será ativado.`,
        profileNameLabel: 'Nome do novo perfil personalizado',
        profileNamePlaceholder: 'Ex.: Signatários de liberação parceiros',
        profileNameRequiredError: 'Informe um nome para o novo perfil personalizado.',
        defaultClonedProfileName: (baseName: string, shortFingerprint: string) =>
          `${baseName} + ${shortFingerprint}`,
        clonedProfileDescription: (baseName: string, shortFingerprint: string) =>
          `Clonado de ${baseName} com o signatário autorizado ${shortFingerprint}.`,
        outOfBandCheckboxLabel:
          'Verifiquei esta impressão digital BLAKE3 por um canal independente e desejo confiar nesta chave ML-DSA-65.',
        sessionOnlyNotice:
          'O armazenamento local do navegador está indisponível. Este perfil personalizado permanecerá ativo apenas nesta sessão.',
        activeSessionNotice:
          'Esta alteração atualiza o perfil temporário da sessão apenas em memória e não será salva no armazenamento local do navegador.',
        validationFailedFallback:
          'A raiz de confiança atualizada falhou na validação e não foi salva.',
        emptySignerKeyError: 'A chave pública do signatário está vazia.',
        invalidTrustRootJsonError: 'JSON da raiz de confiança inválido.',
        trustRootMustBeArrayError:
          'O JSON da raiz de confiança deve ser uma lista de chaves públicas em formato de texto.',
        cancelButton: 'Cancelar',
        confirmButton: 'Autorizar signatário e reverificar',
        confirmingButton: 'Validando…',
        announceProfileCreated: (profileName: string) =>
          `Perfil personalizado "${profileName}" criado; nova verificação iniciada.`,
        announceProfileUpdated: (profileName: string) =>
          `Perfil personalizado "${profileName}" atualizado; nova verificação iniciada.`,
        announceSessionProfileUpdated: (profileName: string) =>
          `Perfil temporário da sessão "${profileName}" atualizado em memória; nova verificação iniciada.`,
      },
      configureTrustRootButton: 'Configurar raiz de confiança',
      phases: {
        zip_parse: '1. Leitura do arquivo ZIP',
        manifest_cbor: '2. Manifesto CBOR',
        mldsa65_signature: '3. Assinatura ML-DSA-65',
        bundle_id: '4. Identificador do pacote (BLAKE3)',
        file_integrity: '5. Integridade de arquivos',
        wasm_digest: '6. Resumo fixado do verificador',
        execution_policy: '7. Política de execução',
        afir_receipts: '8. Recibos AFiR',
        mmr_consistency: '9. Prova de consistência MMR',
        final_verdict: '10. Veredito final',
      },
      phasePassed: 'confere',
      phaseFailed: 'falhou',
      phaseRejected: 'rejeitado',
      phaseAfirReceipts: (receiptCount: number) => `8. Recibos AFiR (${receiptCount})`,
      checks: {
        '1.1': 'Tamanho do arquivo dentro dos limites (<= 32 MiB)',
        '1.2': 'Cabeçalho e diretório ZIP válidos',
        '1.3': 'Quantidade de entradas ZIP dentro do limite',
        '1.4': 'Caminhos internos seguros sem travessia nem duplicatas',
        '1.5': 'Descompressão dentro dos limites de segurança',
        '1.6': 'Arquivos obrigatórios presentes no pacote',
        '2.1': 'Tamanho do manifesto CBOR dentro do limite',
        '2.2': 'Decodificação CBOR determinística (RFC 8949 §4.2)',
        '2.3': 'Esquema do manifesto v2 e campos obrigatórios',
        '2.4': 'Todos os arquivos declarados no manifesto existem no ZIP',
        '3.1': 'Algoritmo criptográfico declarado é ML-DSA-65 (FIPS 204)',
        '3.2': 'Chave pública ML-DSA-65 válida (1952 bytes)',
        '3.3': 'Tamanho válido da assinatura ML-DSA-65 (3309 bytes)',
        '3.4': 'Carga de assinatura do manifesto com separação de domínio',
        '3.5': 'Assinatura ML-DSA-65 do manifesto válida',
        '3.6': 'Chave pública ML-DSA-65 autorizada na raiz de confiança',
        '4.1': 'Recálculo determinístico do identificador BLAKE3 do pacote',
        '4.2': 'Identificador calculado confere com o manifesto',
        '5.1': 'Integridade BLAKE3 de policy.cbor',
        '5.2': 'Integridade BLAKE3 do módulo de verificação',
        '5.3': 'Recibos presentes e não vazios',
        '5.4': 'Resumos BLAKE3 de todos os recibos conferem',
        '5.5': 'Nenhum arquivo não declarado presente no pacote',
        '5.6': 'Integridade geral da tabela de arquivos',
        '6.1': 'Cabeçalho binário válido do módulo de verificação',
        '6.2': 'Resumo BLAKE3 do módulo confere com o resumo fixado',
        '7.1': 'Decodificação CBOR determinística de policy.cbor',
        '7.2': 'Regras obrigatórias de política presentes',
        '7.3': 'Resumo BLAKE3 de policy.cbor confere com o manifesto',
        '7.4': 'Pacote atende a todas as restrições da política de execução',
        '8.1_empty': 'Recibos AFiR presentes no pacote',
        '9.1': 'Quantidade de folhas confere com o manifesto',
        '9.2': 'Cálculo de picos MMR (BLAKE3)',
        '9.3': 'Picos MMR calculados conferem com o manifesto',
        '9.4': 'Raiz MMR calculada confere com o manifesto',
        '10.1': 'Todas as 9 fases anteriores foram aprovadas',
        '10.2': 'Integridade do pacote offline verificada',
      },
      receiptCheckLabel: (receiptId: string, path: string) =>
        `Recibo ${receiptId} (${path}): CBOR + ML-DSA-65 + BLAKE3`,
      diagnostics: {
        OVB_INVALID_ZIP: () => 'Arquivo ZIP inválido ou corrompido',
        OVB_ARCHIVE_SIZE_OUT_OF_BOUNDS: (p) =>
          p.bytes || p.max_bytes
            ? `Tamanho do pacote (${p.bytes ?? '?'} bytes) fora do limite permitido (máximo ${p.max_bytes ?? '?'} bytes)`
            : 'Tamanho do pacote fora do limite permitido',
        OVB_ENTRY_COUNT_OUT_OF_BOUNDS: (p) =>
          p.count || p.max_entries
            ? `Quantidade de entradas ZIP (${p.count ?? '?'}) fora do limite permitido (1..=${p.max_entries ?? '?'})`
            : 'Quantidade de entradas ZIP fora do limite permitido',
        OVB_ZIP_ENTRY_READ_FAILED: (p) => `Falha ao ler a entrada ZIP #${p.index ?? '?'}`,
        OVB_UNSAFE_ARCHIVE_PATH: (p) => `Caminho interno inseguro no pacote: ${p.path ?? '?'}`,
        OVB_DUPLICATE_ARCHIVE_ENTRY: (p) => `Entrada ZIP duplicada: ${p.path ?? '?'}`,
        OVB_ENTRY_DECOMPRESS_FAILED: (p) => `Falha ao descomprimir ${p.path ?? '?'}`,
        OVB_ENTRY_TOO_LARGE: (p) =>
          `A entrada ${p.path ?? '?'} excede o limite de ${p.max_bytes ?? '?'} bytes`,
        OVB_TOTAL_UNCOMPRESSED_TOO_LARGE: (p) =>
          `Tamanho total descomprimido excede o limite de ${p.max_bytes ?? '?'} bytes`,
        OVB_ZIP_UNAVAILABLE: () => 'Arquivo ZIP indisponível',
        OVB_MISSING_REQUIRED_ENTRIES: () =>
          'Arquivos obrigatórios ausentes no pacote (manifesto, assinatura, política, módulo de verificação ou recibos)',
        OVB_MANIFEST_SIZE_INVALID: () =>
          'manifest.cbor está ausente, vazio ou excede o limite de tamanho',
        OVB_MANIFEST_CBOR_INVALID: () => 'Manifesto CBOR inválido ou fora do padrão determinístico',
        OVB_MANIFEST_MISSING: () => 'manifest.cbor está ausente',
        OVB_MANIFEST_FIELD_MISSING: (p) =>
          `Campo obrigatório ausente no manifesto: ${p.field ?? '?'}`,
        OVB_UNSUPPORTED_MANIFEST_VERSION: (p) =>
          `Versão de manifesto não suportada: ${p.version ?? '?'} (esperada ${p.expected ?? '2'})`,
        OVB_MANIFEST_FIELD_INVALID: (p) => `Campo inválido no manifesto: ${p.field ?? '?'}`,
        OVB_MANIFEST_FILES_KEY_INVALID: () =>
          'Chave de arquivo inválida na tabela de arquivos do manifesto',
        OVB_MANIFEST_FILE_DIGEST_INVALID: (p) =>
          `Resumo BLAKE3 inválido para ${p.path ?? '?'} no manifesto`,
        OVB_MANIFEST_MMR_PEAK_INVALID: (p) => `Pico MMR #${p.index ?? '?'} inválido no manifesto`,
        OVB_MANIFEST_DECODE_UNAVAILABLE: () => 'Manifesto CBOR decodificado indisponível',
        OVB_MANIFEST_FILES_MISSING_IN_ZIP: (p) =>
          `Arquivos declarados no manifesto estão ausentes no ZIP: ${p.paths ?? '?'}`,
        OVB_MANIFEST_UNAVAILABLE: () => 'Manifesto indisponível',
        OVB_ALGORITHM_NOT_MLDSA65: () => 'Algoritmo declarado não é ML-DSA-65',
        OVB_INVALID_PUBLIC_KEY: (p) =>
          `Chave pública ML-DSA-65 inválida (esperados ${p.expected_bytes ?? '1952'} bytes)`,
        OVB_INVALID_SIGNATURE_LENGTH: (p) =>
          `manifest.sig ausente ou com tamanho inválido (esperados ${p.expected_bytes ?? '3309'} bytes)`,
        OVB_MANIFEST_SIGNING_PAYLOAD_UNAVAILABLE: () =>
          'manifest.cbor indisponível para verificação de assinatura',
        OVB_MANIFEST_SIGNATURE_INVALID: () => 'Assinatura ML-DSA-65 do manifesto falhou',
        OVB_UNTRUSTED_SIGNER: () =>
          'Signatário não confiável: chave pública ML-DSA-65 ausente na raiz de confiança',
        OVB_NO_TRUST_ROOT: () =>
          'Signatário não confiável: nenhuma raiz de confiança fornecida para autorizar a chave pública ML-DSA-65',
        OVB_BUNDLE_ID_UNAVAILABLE: () =>
          'Manifesto indisponível para calcular o identificador do pacote',
        OVB_BUNDLE_ID_MISMATCH: () => 'Identificador BLAKE3 calculado não confere com o manifesto',
        OVB_FILE_UNDECLARED_IN_MANIFEST: (p) =>
          `${p.path ?? '?'} não está declarado na tabela de arquivos do manifesto`,
        OVB_FILE_MISSING_IN_ZIP: (p) => `${p.path ?? '?'} está ausente no arquivo ZIP`,
        OVB_DIGEST_MISMATCH: (p) =>
          p.path
            ? `Resumo BLAKE3 divergente em ${p.path}`
            : 'Divergência de resumo BLAKE3 detectada em arquivo do pacote',
        OVB_NO_VALID_RECEIPTS: () => 'Nenhum recibo válido encontrado no pacote',
        OVB_NO_RECEIPTS_TO_VALIDATE: () => 'Nenhum recibo disponível para validar',
        OVB_UNDECLARED_FILES: (p) => `Arquivos não declarados no pacote: ${p.paths ?? '?'}`,
        OVB_FILE_INTEGRITY_FAILED: () =>
          'Adulteração ou inconsistência detectada nos arquivos do pacote',
        OVB_WASM_HEADER_INVALID: () =>
          'O módulo de verificação não possui um cabeçalho binário válido',
        OVB_WASM_DIGEST_MISMATCH: () =>
          'Resumo BLAKE3 do módulo de verificação não confere com o resumo fixado no manifesto',
        OVB_POLICY_CBOR_INVALID: () => 'Política policy.cbor com CBOR inválido',
        OVB_POLICY_MISSING: () => 'policy.cbor está ausente',
        OVB_POLICY_RULES_MISSING: () =>
          'policy.cbor não declara todas as regras obrigatórias da política',
        OVB_POLICY_DIGEST_MISMATCH: () =>
          'Resumo BLAKE3 de policy.cbor não confere com o manifesto',
        OVB_POLICY_VIOLATION: () => 'Restrições da política de execução não foram satisfeitas',
        OVB_NO_AFIR_RECEIPTS: () => 'Nenhum recibo AFiR encontrado no pacote',
        OVB_RECEIPT_FIELD_MISSING: (p) =>
          `Campo obrigatório ${p.field ?? '?'} ausente no recibo${p.path ? ` (${p.path})` : ''}`,
        OVB_RECEIPT_PUBKEY_UNAVAILABLE: () => 'Chave pública do manifesto indisponível',
        OVB_RECEIPT_TAMPERED: (p) =>
          p.receipt_id
            ? `Assinatura ML-DSA-65 inválida no recibo ${p.receipt_id}${p.path ? ` (${p.path})` : ''}`
            : 'Assinatura ML-DSA-65 inválida no recibo',
        OVB_RECEIPT_DIGEST_MISMATCH: (p) =>
          p.receipt_id
            ? `Resumo BLAKE3 do recibo ${p.receipt_id} não confere com o manifesto`
            : 'Resumo BLAKE3 do recibo não confere com o manifesto',
        OVB_RECEIPT_CBOR_INVALID: (p) => `CBOR inválido no recibo ${p.path ?? ''}`.trim(),
        OVB_MMR_LEAF_COUNT_MISMATCH: () => 'Quantidade de recibos não confere com o manifesto',
        OVB_MMR_NO_LEAVES: () => 'Sem folhas disponíveis para construir a MMR',
        OVB_MMR_PEAKS_MISMATCH: () => 'Picos MMR calculados não conferem com o manifesto',
        OVB_MMR_ROOT_MISMATCH: () => 'Raiz MMR calculada não confere com o manifesto',
        OVB_PRIOR_PHASES_FAILED: () => 'Uma ou mais fases anteriores de verificação falharam',
        OVB_BUNDLE_REJECTED: () => 'Pacote rejeitado: integridade ou assinatura inválida',
      },
      tamperTitle: 'Teste de Adulteração',
      tamperCollapsedHint: 'Sandbox opcional · recolhido',
      tamperExpandedHint: 'Sandbox opcional · expandido',
      tamperDescription: (receiptNumber: string) =>
        `Injeta uma modificação determinística de 1 byte no conteúdo do recibo #${receiptNumber} em memória para demonstrar a detecção imediata de adulteração pelo verificador local.`,
      tamperReceiptSelectLabel: 'Recibo alvo',
      tamperNoReceiptsNotice:
        'Este pacote não contém recibos AFiR; a simulação de adulteração de 1 byte está desabilitada.',
      tamperEmptyReceipts:
        'Este pacote não contém recibos AFiR para adulteração. Carregue um pacote com pelo menos um recibo para executar a simulação de 1 byte.',
      tamperLabBundleSummaryLabel: 'Pacote ativo em memória',
      tamperReceiptLabel: (receiptNumber: string) => `recibo #${receiptNumber}`,
      tamperByteAltered: ' (1 byte alterado)',
      tamperFailedError: 'Não foi possível adulterar o recibo alvo neste pacote.',
      tamperButton: 'Simular alteração de 1 byte',
      restoreButton: 'Restaurar pacote original',
      restoreDemoButton: 'Restaurar pacote de demonstração',
      multiFileNotice: (loadedName: string, ignoredCount: number) =>
        `${loadedName} carregado. ${
          ignoredCount === 1
            ? '1 arquivo extra foi ignorado'
            : `${ignoredCount} arquivos extras foram ignorados`
        } porque apenas um pacote .ovb pode ser verificado por vez.`,
      errorDetailsAriaLabel: 'Detalhes técnicos — verificação .ovb',
      metadataTitle: 'Metadados Criptográficos',
      metadataBundleId: 'Identificador do pacote',
      metadataAlgorithm: 'Algoritmo',
      metadataMmrRoot: 'Raiz MMR',
      metadataComputedMmrRoot: 'Raiz MMR calculada',
      metadataComputedMmrMismatch: 'divergente',
      metadataWasmDigest: 'Resumo do módulo',
      metadataPolicyDigest: 'Resumo da política',
      metadataSignerKeyFingerprint: 'Impressão digital do signatário (BLAKE3)',
      metadataSignerPublicKey: 'Chave pública do signatário (ML-DSA-65)',
      metadataFormatVersion: 'Versão do formato',
      metadataReceiptCount: 'Quantidade de recibos',
      metadataArchiveBytes: 'Tamanho do pacote',
      metadataMmrMatchLabel: 'Consistência da Raiz MMR',
      metadataMmrMatched: 'Raiz MMR coincide',
      metadataMmrMismatch: 'Divergência na Raiz MMR',
      metadataMmrUnavailable: 'Raiz MMR indisponível',
      metadataUnavailable: 'Indisponível',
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
      copyErrorAnnouncement: (label: string) =>
        `Não foi possível copiar ${label} para a área de transferência.`,
      revealFullValueAriaLabel: (label: string) => `Exibir valor completo de ${label}`,
      hideFullValueAriaLabel: (label: string) => `Ocultar valor completo de ${label}`,
      invalidFileError: 'Selecione um arquivo .ovb ou .zip válido (máx. 32 MB).',
      legacySubtitle: 'SHA-256 · Ed25519 · RFC 6962 · Quórum',
      tabsAriaLabel: 'Seções do console de auditoria',
      tabPhases: (passedPhases: number, totalPhases: number) =>
        `Fases (${passedPhases}/${totalPhases})`,
      tabReceipts: (receiptCount: number) => `Recibos (${receiptCount})`,
      tabMetadata: 'Metadados',
      tabRawJson: 'JSON Bruto',
      exportCsvButton: 'Exportar CSV',
      exportSarifButton: 'Exportar SARIF',
      printSummaryButton: 'Imprimir resumo',
      copyButton: 'Copiar',
      copiedLabel: 'Copiado',
      copyFieldAriaLabel: (fieldLabel: string) => `Copiar ${fieldLabel}`,
      downloadJsonButton: 'Baixar JSON',
      filterAll: (count: number) => `Todos (${count})`,
      filterPassed: (count: number) => `Conformes (${count})`,
      filterFailed: (count: number) => `Com falha (${count})`,
      phaseFilterAriaLabel: 'Filtrar fases por estado',
      phaseExpandAriaLabel: (phaseLabel: string) => `Alternar passos de ${phaseLabel}`,
      phaseNoChecks: 'Nenhum passo individual registrado para esta fase.',
      phaseEmptyFailed: 'Todas as fases passaram. Não há falhas para exibir.',
      receiptsSearchPlaceholder: 'Filtrar por identificador ou caminho do recibo...',
      receiptsSearchAriaLabel: 'Pesquisar recibos por identificador ou caminho',
      receiptsFilterAriaLabel: 'Filtrar recibos por estado',
      receiptsMmrMismatchWarning: 'Divergência na Raiz MMR detectada',
      receiptsEmpty: 'Nenhum recibo corresponde ao filtro atual.',
      receiptsTableAriaLabel: 'Tabela de recibos AFiR',
      receiptsColIndex: '#',
      receiptsColPath: 'Caminho do Recibo',
      receiptsColId: 'ID do Recibo',
      receiptsColActualDigest: 'Resumo BLAKE3 Atual',
      receiptsColExpectedDigest: 'Resumo BLAKE3 Esperado',
      receiptsColStatus: 'Estado',
      receiptsColActions: 'Ações',
      receiptStatusPassed: 'confere',
      receiptStatusFailed: 'falhou',
      receiptTamperAction: 'Adulterar',
      receiptTamperedBadge: 'Adulterado',
      receiptTamperAriaLabel: (receiptPath: string) =>
        `Adulterar ${receiptPath} (simular adulteração de 1 byte)`,
      rawJsonTitle: 'Relatório JSON compatível com o CLI',
      rawJsonDescription:
        'Relatório canônico em snake_case equivalente à saída JSON da linha de comando local.',
      noReportPlaceholder: 'Aguardando relatório de verificação local…',
      batch: {
        dropzoneTitle: 'Solte arquivos .ovb ou pastas de lançamento aqui',
        dropzoneSubtitle:
          'Suporta auditoria recursiva de pastas e verificação em lote de arquivos CBOR/ZIP assinados totalmente em memória',
        reverifyAllButton: 'Reverificar todos',
        addFilesButton: 'Adicionar arquivos .ovb',
        selectFolderButton: 'Selecionar pasta',
        directoryFallbackNotice:
          'A seleção de pastas não está disponível neste navegador. Use Adicionar arquivos .ovb para selecionar vários pacotes.',
        workersLabel: 'Processadores',
        workersAriaLabel: 'Processadores paralelos de verificação',
        failFastLabel: 'Parar na primeira falha',
        haltedOnFailure: 'Interrompido por falha',
        historyTitle: 'Histórico de Verificação da Sessão',
        historyTableAriaLabel: 'Histórico de verificação da sessão',
        summaryCounts: (
          total: number,
          passed: number,
          failed: number,
          pending: number,
          skipped = 0,
        ) => {
          const bundleLabel = total === 1 ? '1 pacote' : `${total} pacotes`;
          const parts = [bundleLabel, `${passed} verificados`, `${failed} com falha`];
          if (skipped > 0) {
            parts.push(`${skipped} ignorados`);
          }
          if (pending > 0) {
            parts.push(`${pending} pendentes`);
          }
          return parts.join(' · ');
        },
        progressLabel: (completed: number, total: number) =>
          `Verificando ${completed} de ${total} pacotes localmente…`,
        cancelQueueButton: 'Cancelar fila',
        clearHistoryButton: 'Limpar histórico',
        exportJsonButton: 'Exportar JSON',
        exportCsvButton: 'Exportar CSV',
        exportSarifButton: 'Exportar SARIF',
        filtersAriaLabel: 'Filtrar fila de lançamento por situação',
        filterTabsAriaLabel: 'Filtrar pacotes por estado',
        filterAll: (count: number) => `Todos (${count})`,
        filterVerified: (count: number) => `Verificados (${count})`,
        filterPassed: (count: number) => `Aprovados (${count})`,
        filterFailed: (count: number) => `Com falha (${count})`,
        filterSkipped: (count: number) => `Ignorados (${count})`,
        filterPending: (count: number) => `Pendentes (${count})`,
        searchPlaceholder: 'Buscar pacotes por caminho…',
        searchAriaLabel: 'Buscar pacotes por caminho',
        noFilterMatches: 'Nenhum pacote corresponde ao filtro ou à busca atual.',
        intakeLoadedFromFolder: (count: number, rootName: string) =>
          count === 1
            ? `Carregado 1 pacote .ovb de ${rootName}`
            : `Carregados ${count} pacotes .ovb de ${rootName}`,
        intakeLoadedFiles: (count: number) =>
          count === 1 ? 'Carregado 1 pacote .ovb' : `Carregados ${count} pacotes .ovb`,
        intakeIgnoredFiles: (count: number) =>
          count === 1
            ? '1 arquivo que não é .ovb foi ignorado'
            : `${count} arquivos que não são .ovb foram ignorados`,
        intakeTruncatedDepth: (maxDepth: number) =>
          `Subpastas com profundidade maior que ${maxDepth} níveis foram ignoradas`,
        intakeTruncatedCount: (maxFiles: number) =>
          `Limitado aos primeiros ${maxFiles} pacotes .ovb`,
        intakeNoOvbFound: 'Nenhum pacote .ovb foi encontrado na pasta selecionada.',
        staleNotice:
          'A raiz de confiança ativa foi alterada. Os resultados anteriores estão desatualizados — reverifique todos os pacotes para avaliá-los com a raiz de confiança atual.',
        staleBadge: 'Desatualizado',
        emptyHistory:
          'Nenhum pacote .ovb nesta sessão ainda. Arraste ou adicione arquivos acima para verificar.',
        colBundle: 'Pacote',
        colSize: 'Tamanho',
        colReceipts: 'Recibos',
        colVerdict: 'Veredito',
        colPhases: 'Fases',
        colActions: 'Ações',
        statusQueued: 'Na fila',
        statusVerifying: 'Verificando…',
        statusVerified: 'Verificado',
        statusFailed: 'Adulteração detectada',
        statusUntrustedSigner: 'Signatário não confiável',
        statusError: 'Arquivo inválido',
        statusCancelled: 'Cancelado',
        statusSkipped: 'Ignorado',
        actionInspect: 'Inspecionar',
        actionReverify: 'Reverificar',
        actionRemove: 'Remover',
        inspectAriaLabel: (name: string) => `Inspecionar ${name}`,
        reverifyAriaLabel: (name: string) => `Reverificar ${name}`,
        removeAriaLabel: (name: string) => `Remover ${name} do histórico da sessão`,
        evictedBytesHint:
          'Os bytes brutos do pacote foram liberados para respeitar o limite de memória do navegador. Envie este arquivo novamente para reverificar.',
        announceBatchStart: (count: number) =>
          count === 1
            ? 'Iniciada a verificação de 1 pacote.'
            : `Iniciada a verificação em lote de ${count} pacotes.`,
        announceItemComplete: (index: number, total: number, name: string, verdict: string) =>
          `Verificado ${index} de ${total}: ${name} — ${verdict}.`,
        announceBatchComplete: (total: number, passed: number, failed: number) =>
          `Verificação em lote concluída: ${passed} verificados, ${failed} com falha de ${total} pacotes.`,
        announceQueueCancelled: (cancelledCount: number) =>
          cancelledCount === 1
            ? '1 pacote restante na fila foi cancelado.'
            : `${cancelledCount} pacotes restantes na fila foram cancelados.`,
        announceHistoryCleared: 'Histórico de verificação da sessão limpo.',
        announceExportedJson: (filename: string) =>
          `Relatório JSON em lote exportado como ${filename}.`,
        announceExportedCsv: (filename: string) => `Resumo CSV em lote exportado como ${filename}.`,
        announceExportedSarif: (filename: string) =>
          `Relatório SARIF em lote exportado como ${filename}.`,
        sarifBundleError: 'Erro na verificação do pacote',
      },
    },
    ggufWorkbench: {
      sidebarTitle: 'Modelos da sessão',
      sidebarEmpty: 'Nenhum modelo inspecionado nesta sessão.',
      clearModelsButton: 'Limpar',
      clearModelsAriaLabel: 'Limpar todos os modelos da sessão',
      removeModelAriaLabel: (name: string) => `Remover ${name} da sessão`,
      dialogFilterName: 'Modelo GGUF',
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
      statusStale: 'Desatualizado',
      statusHeaderValid: 'Cabeçalho válido',
      statusAttention: 'Atenção',
      statusCalibratedAbstention: 'Abstenção calibrada',
      statusRuntimeError: 'Erro técnico',
      statusFailed: 'Falhou',
      abstentionBannerTitle: 'Abstenção Calibrada',
      abstentionRuleLabel: (ruleId: string, version?: string) =>
        version ? `Regra alterada: ${ruleId} (${version})` : `Regra alterada: ${ruleId}`,
      abstentionConfirmAction: 'Confirmar e reavaliar',
      runtimeErrorBannerTitle: 'Erro Técnico',
      runtimeErrorCodeLabel: (code: string) => `Código diagnóstico: ${code}`,
      runtimeErrorRetryAction: 'Tentar novamente',
      staleBannerText:
        'A raiz de confiança ativa ou o JSON de atestação foi alterado. Verifique novamente para atualizar o veredito.',
      reverifyNowButton: 'Verificar novamente',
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
      quantizationSummaryTitle: 'Resumo de quantização e memória',
      quantizationDominantLabel: 'Quantização predominante',
      quantizationParametersLabel: 'Parâmetros',
      quantizationWeightsMemoryLabel: 'Memória estimada dos pesos',
      quantizationContextLengthLabel: 'Comprimento de contexto',
      quantizationBreakdownLabel: 'Distribuição de tipos ggml_type',
      quantizationUnknown: 'Não declarada',
      quantizationWeightsOnlyNote:
        'Estimativa referente apenas aos pesos dos tensores; o uso real de VRAM inclui cache KV e sobrecarga do runtime.',
      quantizationPartialPrefixNotice:
        'Estimativa parcial (cabeçalho/prefixo): baseada nos metadados e tensores presentes no prefixo inspecionado; refere-se apenas aos pesos, sem cache KV.',
      quantizationPartialTensorsNotice: (inspected: number, declared: number) =>
        `Estimativa parcial (prefixo): calculada sobre ${inspected} de ${declared} tensores presentes no cabeçalho/prefixo inspecionado (apenas pesos, sem cache KV).`,
      quantizationTensorCountLabel: (count: number) =>
        count === 1 ? '1 tensor' : `${count} tensores`,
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
      overrideLabel: (source: string) => `Sobrescrita da raiz de confiança deste modelo: ${source}`,
      overrideFallbackSource: 'arquivo carregado',
      overrideRevertButton: 'Reverter para o perfil ativo',
      overrideSaveButton: 'Salvar em Raízes de Confiança',
      overrideGlobalMutedLabel: 'Perfil global (sobrescrito):',
      attestationStaleNotice:
        'Os dados de entrada ou a raiz de confiança mudaram desde a última verificação.',
      attestationReverifyButton: 'Reverificar agora',
      footerLocalOnly: 'Verificação 100% local · Zero bytes enviados pela rede',
      footerSessionOnly: 'Histórico mantido apenas em memória nesta sessão',
      footerChunkInfo: 'Leitura em streaming de 64 KiB',
      footerWebChunkInfo: 'Leitura em streaming WASM de 4 MiB',
      streamingProgressLabel: (processed: string, total: string, percent: number) =>
        `Calculando SHA-256 em streaming… ${processed} / ${total} (${percent}%)`,
      cancelStreamingButton: 'Cancelar',
      loadSampleModelButton: 'Carregar modelo de exemplo',
      exportToolbarAriaLabel: 'Exportar relatório GGUF',
      exportJsonButton: 'Exportar JSON',
      exportCsvButton: 'Exportar CSV',
      exportSarifButton: 'Exportar SARIF',
      exportPrintButton: 'Imprimir',
      exportStaleHint: 'Reverifique antes de exportar JSON, CSV ou SARIF.',
      replicationPanelTitle: 'Comparação de replicação independente',
      replicationPanelDescription:
        'Importe um pacote JSON de replicação de terceiro (manifestHash, seed, modelSha256 e métricas) para comparar contra esta rodada local.',
      replicationVerifyButton: 'Verificar Replicação Independente',
      replicationClearButton: 'Limpar pacote',
      replicationVerdictReplicated:
        'Replicação confirmada — hashes, seed e métricas dentro da tolerância.',
      replicationVerdictDrift:
        'Degradação detectada — divergência de hashes, seed ou métricas acima da tolerância.',
      replicationVerdictInvalid:
        'Pacote de replicação inválido — não foi possível auditar a replicação.',
      replicationDegradationWarningTitle: 'Aviso explícito de degradação',
      replicationDiffTableAriaLabel:
        'Tabela comparativa entre rodada local e pacote externo de replicação',
      replicationColumnField: 'Campo / Métrica',
      replicationColumnLocal: 'Rodada local',
      replicationColumnExternal: 'Pacote externo',
      replicationColumnDelta: 'Delta (tolerância)',
      replicationColumnStatus: 'Status',
      replicationStatusMatched: 'Confere',
      replicationStatusDivergent: 'Divergente',
      replicationStatusWithinTolerance: 'Dentro da tolerância',
      replicationStatusDrift: 'Drift',
      replicationSourceLabel: (source: string) => `Pacote externo: ${source}`,
      sarif: {
        headerInvalidShortDescription: 'Cabeçalho GGUF v2/v3 inválido',
        headerInvalidFallback: 'Cabeçalho GGUF inválido.',
        metadataErrorShortDescription: 'Erro na análise de metadados GGUF',
        digestMismatchShortDescription: 'Resumo SHA-256 do modelo diverge da atestação',
        digestMismatchFallback: (expectedHex: string, computedHex: string) =>
          `Esperado ${expectedHex}, calculado ${computedHex}`,
        stageFailed: {
          sha256: 'Falha na verificação do resumo SHA-256 da atestação',
          signature: 'Falha na verificação da assinatura criptográfica da atestação',
          inclusion: 'Falha na verificação da prova de inclusão Merkle da atestação',
          quorum: 'Falha na verificação do quórum de testemunhas da atestação',
        },
        attestationFailedShortDescription: 'Falha na verificação da atestação GGUF',
        attestationFailedFallback: 'Atestação GGUF rejeitada.',
        unattestedShortDescription: 'Modelo GGUF sem atestação criptográfica',
        unattestedMessage:
          'Cabeçalho GGUF inspecionado sem atestação criptográfica verificada (τ: REPORTADO; cryptographically_verified=false).',
      },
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
      officialDescription:
        'Chaves públicas ML-DSA-65 e Ed25519 oficiais de lançamento e testemunhas da Arkhe.',
      devLocalName: 'Desenvolvimento local',
      devLocalDescription:
        'Chaves determinísticas locais (sementes 1–3) para o exemplo de verificação.',
    },
    defaultCustomDescription: 'Perfil personalizado salvo localmente no navegador.',
    defaultSessionDescription: 'Perfil temporário ativo apenas nesta sessão.',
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
    topbar: {
      pillLabel: (profileName: string) => `Raiz de confiança: ${profileName}`,
      pillAriaLabel: (profileName: string) =>
        `Raiz de confiança: ${profileName} — gerenciar perfis de raiz de confiança`,
    },
    summaryBar: {
      label: 'Raiz de confiança ativa:',
      validKeys: (keyCount: number) =>
        keyCount === 1 ? '1 chave válida' : `${keyCount} chaves válidas`,
      invalidProfile: 'JSON de raiz de confiança inválido',
      validating: 'Validando chaves…',
      unverified: 'Não verificado',
      manageButton: 'Gerenciar perfis',
      sessionOnlyBadge: 'Apenas nesta sessão',
      savePermanentlyButton: 'Salvar permanentemente',
      switchBackButton: 'Voltar ao anterior',
      sessionScopeNote: 'Ativo em todas as abas de verificação do aplicativo nesta sessão.',
      exploratoryVerdictOrigin: 'Exploratório / Não Assinado',
      signedPreregVerdictOrigin: 'Pré-registrado Assinado',
    },
    drawer: {
      title: 'Perfis de Raiz de Confiança',
      subtitle: 'Salvos localmente no seu navegador sem nenhuma chamada de rede.',
      closeAriaLabel: 'Fechar painel de perfis de raiz de confiança',
      ovbScopeNote:
        'O perfil ativo de raiz de confiança aplica-se tanto a pacotes .ovb (ML-DSA-65) quanto à verificação de atestações JSON legadas (Ed25519).',
      importButton: 'Importar .json',
      importInputAriaLabel: 'Importar arquivo JSON de raiz de confiança',
      newProfileButton: 'Novo perfil',
      builtInSectionTitle: 'Predefinições integradas',
      sessionSectionTitle: 'Perfis da sessão',
      sessionCount: (count: number) => (count === 1 ? '1 temporário' : `${count} temporários`),
      savePermanentlyButton: 'Salvar permanentemente',
      readOnlyBadge: 'Somente leitura',
      inspectJsonButton: 'Inspecionar JSON',
      hideJsonButton: 'Ocultar JSON',
      readOnlyNotice: 'Predefinições integradas não podem ser editadas diretamente.',
      readOnlyJsonLabel: (profileName: string) =>
        `JSON somente leitura da raiz de confiança de ${profileName}`,
      duplicateAsCustomButton: 'Duplicar como perfil personalizado',
      duplicateProfileName: (sourceName: string) => `${sourceName} (Personalizado)`,
      customSectionTitle: 'Perfis personalizados',
      savedCount: (count: number) => (count === 1 ? '1 salvo' : `${count} salvos`),
      emptyCustomMessage:
        'Nenhum perfil personalizado salvo ainda. Importe um arquivo .json ou crie um novo perfil.',
      keyCount: (count: number) => (count === 1 ? '1 chave' : `${count} chaves`),
      activeWithKeys: (keyCount: number) =>
        keyCount === 1 ? 'Ativo · 1 chave válida' : `Ativo · ${keyCount} chaves válidas`,
      activeInvalid: 'Ativo · JSON inválido',
      activeValidating: 'Ativo · Validando…',
      useProfileButton: 'Usar perfil',
      editJsonButton: 'Editar JSON',
      renameButton: 'Renomear',
      exportButton: 'Exportar .json',
      deleteButton: 'Excluir',
      fingerprintsLabel: 'Impressões digitais das chaves autorizadas (ML-DSA-65 / Ed25519)',
      noFingerprints: 'Nenhuma chave nesta raiz de confiança.',
      editor: {
        createTitle: 'Novo perfil personalizado',
        importTitle: 'Revisar perfil importado',
        editTitle: (profileName: string) => `Editar JSON · ${profileName}`,
        nameLabel: 'Nome do perfil',
        namePlaceholder: 'Ex.: Chaves da Equipe de Auditoria',
        descriptionLabel: 'Descrição (opcional)',
        descriptionPlaceholder: 'Nota breve sobre estas chaves de testemunhas',
        jsonLabel: 'JSON da raiz de confiança (chaves públicas ML-DSA-65 ou Ed25519 em hex)',
        jsonPlaceholder: '["<chave pública ML-DSA-65 ou Ed25519 de 64 caracteres em hex>"]',
        validationPending: 'Validando com o verificador WASM local…',
        validationUnavailable: 'O verificador WASM local ainda não está pronto.',
        validationValid: (keyCount: number) =>
          keyCount === 1 ? 'Válido · 1 chave' : `Válido · ${keyCount} chaves`,
        validationInvalidPrefix: 'Erro de validação:',
        nameRequiredError: 'Informe um nome para o perfil antes de salvar.',
        saveButton: 'Salvar alterações',
        saveAndActivateButton: 'Salvar e usar perfil',
        cancelButton: 'Cancelar',
      },
      rename: {
        inputAriaLabel: 'Novo nome do perfil',
        saveButton: 'Salvar',
        cancelButton: 'Cancelar',
      },
    },
    picker: {
      profileLabel: 'Perfil de raiz de confiança',
      builtInBadge: 'Padrão · Somente leitura',
      customBadge: 'Personalizado',
      sessionBadge: 'Apenas nesta sessão',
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
        count === 1 ? '1 chave válida' : `${count} chaves válidas`,
      invalidTrustRoot: 'Raiz de confiança inválida',
      importValidationFailed:
        'O arquivo importado não é uma raiz de confiança ML-DSA-65 ou Ed25519 válida.',
      emptyNameError: 'Informe um nome para o perfil.',
      dropzoneSavePrompt: (suggestedName: string) =>
        `Raiz de confiança carregada de "${suggestedName}". Salve localmente para reutilizar entre sessões.`,
      expandButton: 'Expandir',
      collapseButton: 'Recolher',
      activeKeysLabel: 'Chaves ativas:',
      scopeNote:
        'Aplica-se aos signatários de pacotes .ovb (ML-DSA-65) e atestações JSON legadas (Ed25519).',
      newProfileButton: 'Novo perfil',
    },
    view: {
      readOnlyNotice:
        'Esta predefinição integrada é somente leitura. Duplique-a para fazer alterações.',
      duplicateButton: 'Duplicar como perfil personalizado',
      duplicateProfileName: (profileName: string) => `${profileName} (Cópia)`,
      sessionNotice:
        'Este perfil temporário fica ativo apenas nesta sessão e suas edições permanecem em memória. Salve-o permanentemente para reutilizá-lo entre sessões.',
      savePermanentlyButton: 'Salvar permanentemente',
    },
    deleteDialog: {
      title: 'Excluir perfil de raiz de confiança?',
      description: (profileName: string) =>
        `O perfil "${profileName}" será removido e esta ação não poderá ser desfeita.`,
      sessionWarning:
        'Se este perfil temporário estiver ativo, o verificador retornará ao perfil anterior ou à predefinição padrão.',
      customWarning:
        'As chaves públicas salvas neste perfil personalizado serão removidas do armazenamento local do dispositivo.',
      closeAriaLabel: 'Fechar diálogo de confirmação de exclusão',
      cancelButton: 'Cancelar',
      confirmButton: 'Excluir perfil',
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
    ovb: {
      fileEmpty: {
        summary: 'O arquivo .ovb selecionado está vazio.',
        hint: 'Selecione um arquivo .ovb ou .zip não vazio (máx. 32 MB) ou restaure o pacote de demonstração para testar a verificação.',
      },
      fileTooLarge: {
        summary: 'O arquivo .ovb selecionado excede o limite de 32 MB.',
        hint: 'Escolha um arquivo .ovb ou .zip menor (até 32 MB) ou restaure o pacote de demonstração para testar a verificação.',
      },
      invalidArchive: {
        summary: 'O arquivo enviado não é um pacote .ovb válido.',
        hint: 'Confirme que o arquivo é um pacote .ovb ou .zip não modificado (máx. 32 MB) ou restaure o pacote de demonstração para testar a verificação.',
      },
      readFailed: {
        summary: 'Não foi possível ler o arquivo .ovb selecionado.',
        hint: 'Verifique as permissões de leitura do arquivo e tente carregá-lo novamente, ou restaure o pacote de demonstração.',
      },
      tamperFailed: {
        summary: 'Não foi possível simular a adulteração neste pacote .ovb.',
        hint: 'Verifique se o pacote contém recibos AFiR válidos ou restaure o pacote de demonstração para testar a detecção de adulteração.',
      },
      workerCrash: {
        summary: 'O worker isolado de verificação foi encerrado inesperadamente',
        hint: 'O worker isolado falhou e foi encerrado automaticamente. Seu espaço de trabalho continua seguro e não foi afetado.',
      },
      workerTimeout: {
        summary: 'A verificação excedeu o tempo limite no worker isolado',
        hint: 'O worker isolado de verificação excedeu o limite de tempo e foi encerrado automaticamente. Seu espaço de trabalho continua seguro e não foi afetado.',
      },
      cancelled: {
        summary: 'Verificação cancelada.',
        hint: 'O worker isolado de verificação foi encerrado imediatamente. Você pode tentar novamente ou carregar outro pacote .ovb.',
      },
      unknown: {
        summary: 'Não foi possível verificar o pacote .ovb.',
        hint: 'Consulte os detalhes técnicos abaixo, carregue outro arquivo .ovb ou restaure o pacote de demonstração.',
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
