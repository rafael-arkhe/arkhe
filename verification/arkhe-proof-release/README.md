# Verificador Arkhe e release de política autenticada

> **Aviso de consolidação do runtime canônico**: o snapshot órfão
> `runtime-reference/` foi descontinuado e removido deste diretório. O binário
> canônico de produção da AGI está consolidado em
> `arkhe-chain/orchestration/arkhe-runtime`.

Snapshot isolado e revisável do código-fonte real do verificador de produção de `D:/arkhe`,
e não a fixture `answer-42` da demonstração do carregador. Isto não substitui o
workspace Cargo raiz existente do repositório.

O novo módulo `policy` é compartilhado pelos testes nativos e pelo WASM de produção. Ele
verifica assinaturas do principal, igualdade exata entre requisição e intenção, autorização
e assinaturas de worker para chave, conteúdo/hash do registro, audiência, digest de política,
limites temporais, teto de gastos e pares módulo/versão. As assinaturas canônicas cobrem
bytes separados por domínio e prefixados por comprimento, incluindo a carga útil completa.
O chamador deve fornecer registros confiáveis, política e relógio; agentes não podem
fornecer autoridade.

Os testes de compatibilidade geram apenas requisições permitidas na v1 e executam 10.000 casos
tanto para expansão compatível quanto para remoção de versão explicitamente justificada.
Motivos de migração são separados das permissões de runtime e não podem relaxar limites de gasto.
Os vetores adversariais incluem um controle positivo e 15 ataques rejeitados, incluindo
o cenário original 10 de digest alterado e a alteração do valor enquanto se reassina
um registro de worker consistente. As sementes de assinatura de teste são credenciais sintéticas
de teste, e não chaves de produção.

O workflow compila o `arkhe-verify-wasm` de produção, assina-o usando OIDC/Cosign do GitHub
e o Rekor público, captura a confiança pública usando o cliente TUF autenticado do Cosign,
verifica offline de forma independente com o Cosign e com o carregador Rust 0.6.6 fixado, e então
executa esses vetores de política dentro do WASM admitido com Wasmtime.
Importações exclusivas de navegador disparam trap se invocadas; nenhuma concede sucesso sintético
de verificação.

A identidade exata do signatário do workflow está vinculada ao seu repositório/caminho/ref. O
carregador também fixa o digest do WASM antes de compilar exatamente os bytes verificados. Um
diretório raiz salvo é configuração confiável do host; nunca confie em uma raiz fornecida apenas
por um pacote não verificado. O caminho de aquisição TUF em Rust 0.6.6 falhou localmente; o
workflow usa deliberadamente o cliente TUF do Cosign em seu lugar, sem contornar verificações.

Integração legada: a fábrica do runtime de produção encapsula o resolvedor existente
com um contexto autenticado configurado pelo operador. As chamadas existentes de admissão e
broker passam então a exigir a requisição assinada, vinculam seu principal, worker, operação,
parâmetros canônicos e política à intenção legada e preservam os requisitos originais de
governança. `AuthenticatedEvidence` transporta bytes de prova não confiáveis;
ela não concede autoridade. Executores devem implementar `execute_authenticated` e usar
a ação tipada verificada; o comportamento padrão recusa a execução. O pacote `host-dispatch`
compila o código-fonte exato da fábrica do runtime; ele não é o serviço HTTP completo do runtime.

O journal SQLite consome atomicamente o nonce do chamador junto com a reserva da operação.
Operações concluídas reproduzem seu recibo salvo. No caminho SQL local, efeito, recibo,
reserva e nonce são confirmados em uma única transação, ou todos são revertidos, inclusive
em caso de pânico. O callback é confiado apenas para executar SQL local.
Para efeitos externos, a reserva é durável antes do despacho. Erro, pânico, encerramento
abrupto do processo ou falha na escrita do recibo deixam o estado em `UNCERTAIN`; a reinicialização
recusa o redespacho e exige reconciliação. Isto não é uma transação atômica com um provedor
externo e não promete execução exatamente-uma-vez no provedor.

Habilite `sqlite-dispatch` no runtime completo e construa sua fábrica autenticada usando
registros/política confiáveis do operador, um caminho de banco de dados durável e um executor
adaptado. Chamadores existentes sem esse resolvedor configurado mantêm seu perfil legado;
nenhuma implantação ativa é alterada por este snapshot. O caminho autenticado de pagamento AP2
recusa o despacho até que o mandato fechado e o consumo de nonce possam ser combinados. Níveis
SLSA e compatibilidade universal permanecem fora desta evidência. O binário do carregador,
o build, a configuração do host e o despachante permanecem confiáveis.

A suíte do journal inclui um subprocesso real saindo com código 86 após um marcador sincronizado
de efeito externo, conexões concorrentes independentes, reinicialização/reexecução, reutilização
de nonce, divergência de parâmetros e rollback SQL. Seu teste filho ignorado é invocado
explicitamente pelo teste pai de falha; não se trata de cobertura ausente.

Os artefatos contêm o WASM real, o pacote, a confiança capturada, metadados de origem/execução/commit
e resultados observados dos testes nativos/WASM. Verifique a conclusão do workflow; a presença
deste código-fonte por si só não é evidência de que a assinatura foi bem-sucedida.
