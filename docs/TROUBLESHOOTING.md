# Guia de Solução de Problemas (`TROUBLESHOOTING.md`)

Este guia documenta as causas e os passos de recuperação para os erros exibidos na interface Arkhe (`arkhe-ui`) durante o carregamento do motor WebAssembly, a verificação de atestações JSON legadas, a inspeção local de modelos GGUF e a consulta de atualizações do aplicativo desktop.

- **Índice de documentação:** [`docs/INDEX.md`](./INDEX.md)
- **Especificação e diagnósticos OVB (`.ovb`, `I-OVB-01..I-OVB-14`):** [`docs/specs/ovb-spec.md`](./specs/ovb-spec.md)

> **Convenção de âncoras:** os títulos `###` abaixo preservam os identificadores técnicos exatos usados em `arkhe-ui/src/app/docs-links.ts` para manter a estabilidade das URLs ancoradas geradas pelo GitHub.

---

## 1. Carregamento do Motor WebAssembly (WASM)

### wasm-fetch-failed

- **Causa:** o navegador não conseguiu baixar o binário WebAssembly do verificador local (por exemplo, resposta HTTP 404/5xx, falha temporária de rede, bloqueio por proxy/CORS ou artefato `pkg-web/` ausente no servidor).
- **Como resolver:**
  1. Verifique a conectividade de rede ou se o servidor local de desenvolvimento está em execução.
  2. Recarregue a página e clique em **Tentar novamente** no cartão de erro.
  3. Em desenvolvimento local, gere novamente o artefato WebAssembly em `arkhe-ui/` com `npm run build:wasm` e reinicie o servidor.

### wasm-unsupported

- **Causa:** o navegador não conseguiu compilar ou instanciar o módulo WebAssembly (WebAssembly desabilitado por política de segurança/CSP, cabeçalho binário inválido ou versão de navegador incompatível).
- **Como resolver:**
  1. Confirme que o WebAssembly está habilitado nas configurações do navegador e em extensões de bloqueio de scripts.
  2. Se a aplicação estiver hospedada por trás de um proxy ou servidor customizado, garanta que o arquivo `.wasm` seja servido com `Content-Type: application/wasm` e que a política CSP permita `wasm-unsafe-eval` quando exigido.
  3. Atualize o navegador para uma versão recente compatível com WebAssembly ou use o aplicativo desktop do Arkhe.

### wasm-troubleshooting

- **Causa:** erro inesperado durante a inicialização do verificador local WebAssembly que não se enquadra em falha de transferência nem em incompatibilidade direta de suporte.
- **Como resolver:**
  1. Expanda **Detalhes técnicos** no cartão de erro para inspecionar a mensagem original.
  2. Clique em **Tentar novamente** ou recarregue a página (limpando o cache do navegador se houver versão antiga em memória).
  3. Em ambiente local, reconstrua o módulo WASM (`npm run build:wasm`) e verifique o console do navegador em busca de erros de inicialização.

---

## 2. Verificação de Atestações JSON Legadas

### verify-malformed-json

- **Causa:** o conteúdo informado para a atestação ou para a raiz de confiança não é um JSON sintaticamente válido, está truncado ou omite campos obrigatórios do esquema esperado.
- **Como resolver:**
  1. Valide a sintaxe JSON da atestação e da raiz de confiança (chaves, aspas duplas e vírgulas finais).
  2. Confirme que a raiz de confiança é um array JSON de chaves públicas Ed25519 em hexadecimal (64 caracteres hex por chave).
  3. Reimporte o arquivo `.json` original sem edições manuais parciais ou carregue o exemplo válido para comparar a estrutura.

### verify-sha256-mismatch

- **Causa:** o resumo criptográfico SHA-256 calculado sobre a carga útil (`payload_b64`) não corresponde ao digest declarado na atestação.
- **Como resolver:**
  1. Confirme que o arquivo de atestação não foi editado, reformatado ou truncado após a assinatura.
  2. Obtenha uma cópia íntegra da atestação junto à fonte emissora e execute a verificação novamente.
  3. Caso esteja testando o botão de simulação de adulteração, restaure o exemplo válido para confirmar o comportamento normal.

### verify-invalid-signature

- **Causa:** a assinatura Ed25519 da atestação é inválida ou foi produzida por uma chave pública não autorizada pela raiz de confiança ativa.
- **Como resolver:**
  1. Abra **Perfis de Raiz de Confiança** e confirme se o perfil ativo contém a chave pública correta para o emissor desta atestação (por exemplo, perfil oficial vs. desenvolvimento local).
  2. Verifique se a atestação não sofreu modificação após ser assinada.
  3. Caso a chave do signatário seja legítima, importe a raiz de confiança correspondente e reverifique.

### verify-invalid-inclusion

- **Causa:** a prova de inclusão Merkle (RFC 6962) presente na atestação falhou ao reconstruir a raiz Merkle esperada.
- **Como resolver:**
  1. Verifique se a atestação não foi adulterada ou combinada com provas de outro registro.
  2. Solicite uma nova atestação completa com prova de inclusão gerada para a mesma raiz Merkle.

### verify-insufficient-quorum

- **Causa:** o número de assinaturas válidas de testemunhas distintas presentes na atestação ficou abaixo do quórum mínimo exigido (pelo menos 2 testemunhas autorizadas).
- **Como resolver:**
  1. Verifique se a raiz de confiança ativa inclui as chaves públicas de todas as testemunhas necessárias para atingir o quórum.
  2. Confirme se a atestação contém assinaturas de testemunhas distintas e não duplicadas.
  3. Obtenha uma atestação com o quórum completo de testemunhas confiáveis antes de aceitá-la.

### verify-troubleshooting

- **Causa:** falha genérica ou estado inesperado durante a verificação da atestação JSON legada.
- **Como resolver:**
  1. Abra **Detalhes técnicos** para consultar a mensagem exata retornada pelo verificador.
  2. Confirme que tanto a atestação quanto a raiz de confiança correspondem ao formato JSON legado (Ed25519) e não a um pacote `.ovb` (ML-DSA-65).
  3. Recarregue o verificador local e tente novamente com os arquivos originais.

---

## 3. Inspeção Local de Modelos GGUF (Aplicativo Desktop)

### gguf-file-not-found

- **Causa:** o caminho informado não corresponde a nenhum arquivo existente no sistema de arquivos local (`[ARKHE_GGUF_FILE_NOT_FOUND]`, `ENOENT`), foi movido ou está em volume desmontado.
- **Como resolver:**
  1. Confirme se o caminho completo do arquivo `.gguf` está correto e sem caracteres extras.
  2. Use o seletor de arquivos (**Selecionar arquivo…**) ou arraste o modelo diretamente para a janela do aplicativo desktop.
  3. Verifique se o disco externo ou compartilhamento onde o modelo está armazenado permanece montado.

### gguf-permission-denied

- **Causa:** o processo do aplicativo desktop não tem permissão de leitura sobre o arquivo `.gguf` informado (`[ARKHE_GGUF_PERMISSION_DENIED]`, `EACCES`/`EPERM`).
- **Como resolver:**
  1. Ajuste as permissões de leitura do arquivo para o usuário atual do sistema operacional.
  2. Se o arquivo estiver em uma pasta protegida pelo sistema (como áreas restritas de sandbox ou de outro usuário), mova-o ou copie-o para um diretório acessível e tente novamente.

### gguf-not-regular-file

- **Causa:** o caminho informado aponta para um diretório, link especial ou dispositivo em vez de um arquivo regular (`[ARKHE_GGUF_NOT_REGULAR_FILE]`).
- **Como resolver:**
  1. Selecione diretamente o arquivo `.gguf` dentro da pasta em vez de apontar para o diretório.
  2. Caso utilize um link simbólico, aponte para o arquivo `.gguf` de destino.

### gguf-file-too-large

- **Causa:** o arquivo selecionado excede o limite de tamanho suportado pela operação solicitada (`[ARKHE_GGUF_FILE_TOO_LARGE]`), como o limite de 256 MiB para verificação de carga vinculada em memória.
- **Como resolver:**
  1. Para modelos acima de 256 MiB, utilize a inspeção de cabeçalho e o vínculo por resumo SHA-256 em streaming, que não carrega o modelo inteiro na memória.
  2. Confirme que o arquivo selecionado é o modelo GGUF esperado e não um arquivo compactado ou imagem de disco acidental.

### gguf-invalid-trust-root

- **Causa:** a raiz de confiança fornecida para verificar a atestação vinculada do modelo GGUF é inválida (`[ARKHE_GGUF_INVALID_TRUST_ROOT]`), malformada ou não contém chaves públicas Ed25519 válidas.
- **Como resolver:**
  1. Revise o JSON da raiz de confiança e confirme que ele forma um array de chaves públicas Ed25519 válidas em hexadecimal (32 bytes / 64 caracteres hex cada).
  2. Selecione um perfil válido em **Perfis de Raiz de Confiança** ou importe novamente o arquivo `.json` da raiz de confiança.

### gguf-invalid-header

- **Causa:** o arquivo não possui assinatura mágica `GGUF` válida, declara versão não suportada ou está truncado/corrompido no cabeçalho (`[ARKHE_GGUF_INVALID_HEADER]`).
- **Como resolver:**
  1. Confirme que o arquivo selecionado está realmente no formato GGUF (não Safetensors, PyTorch `.bin` ou arquivo compactado).
  2. Verifique se o download ou a cópia do modelo foi concluído integralmente comparando o resumo SHA-256 com a origem.
  3. Baixe ou copie novamente o modelo íntegro e repita a inspeção.

### gguf-unexpected-shape

- **Causa:** a resposta IPC retornada pelo backend desktop para a inspeção do modelo não seguiu o contrato de dados esperado pela interface (`[ARKHE_GGUF_UNEXPECTED_SHAPE]`).
- **Como resolver:**
  1. Reinicie o aplicativo desktop e tente inspecionar o arquivo novamente.
  2. Verifique se a interface e o binário desktop pertencem à mesma versão compilada; se necessário, reinstale ou atualize o aplicativo.

### gguf-troubleshooting

- **Causa:** erro não classificado durante a leitura ou inspeção local do modelo GGUF no aplicativo desktop.
- **Como resolver:**
  1. Expanda **Detalhes técnicos** para verificar o código de erro do sistema operacional ou do backend Tauri.
  2. Confirme que o arquivo está acessível em disco local e não bloqueado por outro processo.
  3. Reinicie o aplicativo desktop e repita a inspeção.

---

## 4. Atualizações do Aplicativo Desktop

### updater-network-timeout

- **Causa:** a consulta ao serviço ou aos relays de atualização excedeu o tempo limite ou falhou por erro de DNS, conexão ou ausência de rede.
- **Como resolver:**
  1. Verifique sua conexão com a internet, VPN ou regras de firewall/proxy que bloqueiem conexões WebSocket (`wss://`) ou HTTPS.
  2. Aguarde alguns instantes e clique em **Tentar novamente**.
  3. Se o ambiente operar offline por política de segurança, baixe e verifique a nova versão manualmente pela página de publicações do repositório.

### updater-unsupported-platform

- **Causa:** não foi encontrado um pacote de atualização compatível com o sistema operacional ou arquitetura em execução (`AssetNotFound` / plataforma não suportada).
- **Como resolver:**
  1. Consulte a página de publicações (Releases) do repositório para confirmar se há instalador publicado para o seu sistema operacional e arquitetura.
  2. Caso utilize uma plataforma sem atualização automática, compile ou instale o pacote manualmente.

### updater-invalid-manifest

- **Causa:** o manifesto de atualização recebido está malformado, falhou na desserialização ou teve sua assinatura criptográfica rejeitada (comportamento *fail-closed*).
- **Como resolver:**
  1. Não tente ignorar o erro nem instalar pacotes cuja assinatura não pôde ser validada.
  2. Tente consultar novamente mais tarde para descartar resposta incompleta ou cache intermediário corrompido.
  3. Se o erro persistir, verifique os detalhes técnicos e acompanhe a publicação oficial no repositório.

### updater-unexpected-shape

- **Causa:** a resposta devolvida pelo serviço de atualizações ou pelo comando desktop não corresponde ao formato esperado pela interface.
- **Como resolver:**
  1. Reinicie o aplicativo desktop e execute a verificação de atualizações novamente.
  2. Se o problema continuar, atualize o aplicativo manualmente baixando o instalador oficial da versão mais recente.

### updater-troubleshooting

- **Causa:** erro genérico durante a consulta ou instalação de atualizações no aplicativo desktop.
- **Como resolver:**
  1. Abra **Detalhes técnicos** para inspecionar a mensagem original do mecanismo de atualização.
  2. Confirme que o aplicativo tem permissão para gravar no diretório de instalação e tente novamente.
  3. Caso a falha persista, realize a atualização manualmente com o instalador oficial do repositório.
