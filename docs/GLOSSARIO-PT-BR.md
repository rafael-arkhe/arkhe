<!-- ARQUIVO GERADO AUTOMATICAMENTE — NÃO EDITE MANUALMENTE. -->
<!-- Fonte canônica: governance/ptbr-glossary.v1.json -->
<!-- Regenerar: python3 tools/scripts/generate_ptbr_glossary_doc.py -->

# Glossário Canônico pt-BR — Ecossistema Arkhe

- **Versão do glossário:** `1.0.0`
- **Versão do schema:** `1.0.0`
- **Idioma canônico:** `pt-BR`
- **Fonte única de verdade:** `governance/ptbr-glossary.v1.json` (validada por `governance/ptbr-glossary.schema.json`)

Glossário canônico pt-BR versionado do ecossistema Arkhe (arkhe, arkhe-chain, arkhe-os, arkhe-solana, quadratic-agi) para governança linguística, padronização de interfaces e auditoria automatizada em CI.

## Termos Canônicos em pt-BR

| Conceito | Termo Canônico (`pt-BR`) | Evitar | Descrição |
| --- | --- | --- | --- |
| `attestation` | **atestação** | `atestado` | Comprovante criptográfico de integridade, origem ou execução verificável. |
| `audit_trail` | **trilha de auditoria** | `Audit Trail`, `rasto de auditoria` | Sequência imutável e cronológica de eventos auditáveis do sistema. |
| `baseline` | **linha de base** | `base de referência legada` | Conjunto registrado de dívidas conhecidas usado para bloquear novas regressões. |
| `containment_gate` | **portão de contenção** | `Containment Gate` | Mecanismo fail-closed que impede a progressão quando invariantes falham. |
| `evidence_chain` | **cadeia de evidências** | `Evidence Chain` | Encadeamento criptográfico de provas e artefatos verificáveis. |
| `file` | **arquivo** | `ficheiro` | Unidade de armazenamento em disco ou artefato submetido para verificação. |
| `inclusion_proof` | **prova de inclusão** | `Inclusion Proofs` | Prova criptográfica de pertencimento em uma estrutura MMR ou árvore de Merkle. |
| `ledger` | **registro imutável** | `registo` | Livro-razão somente-acréscimo encadeado por hash criptográfico. |
| `revocation_registry` | **registro de revogação** | `Revocation Registry`, `registo de revogação` | Lista verificável de credenciais, chaves ou artefatos revogados. |
| `screen` | **tela** | `ecrã` | Superfície visual de exibição da interface de usuário. |
| `trust_root` | **raiz de confiança** | `root of trust` | Âncora criptográfica confiável utilizada para validar atestações e assinaturas. |
| `user` | **usuário** | `utilizador` | Pessoa ou operador que interage com a interface ou CLI do ecossistema Arkhe. |

## Vocabulário pt-PT Proibido e Substituições pt-BR

| Termo `pt-PT` proibido | Substituição canônica `pt-BR` |
| --- | --- |
| `a aguardar` | `aguardando` |
| `a auditar` | `auditando` |
| `a carregar` | `carregando` |
| `a consultar` | `consultando` |
| `actualizar` | `atualizar` |
| `actualização` | `atualização` |
| `actualizações` | `atualizações` |
| `acção` | `ação` |
| `acções` | `ações` |
| `artefacto` | `artefato` |
| `artefactos` | `artefatos` |
| `canónica` | `canônica` |
| `canónico` | `canônico` |
| `consola` | `console` |
| `consolas` | `consoles` |
| `controlo` | `controle` |
| `controlos` | `controles` |
| `ecrã` | `tela` |
| `ecrãs` | `telas` |
| `ficheiro` | `arquivo` |
| `ficheiros` | `arquivos` |
| `inspeccione` | `inspecione` |
| `inspecção` | `inspeção` |
| `monotónica` | `monotônica` |
| `monotónico` | `monotônico` |
| `paragem` | `parada` |
| `paragens` | `paradas` |
| `protecção` | `proteção` |
| `registada` | `registrada` |
| `registadas` | `registradas` |
| `registado` | `registrado` |
| `registados` | `registrados` |
| `registo` | `registro` |
| `registos` | `registros` |
| `reproducibilidade` | `reprodutibilidade` |
| `secção` | `seção` |
| `secções` | `seções` |
| `seleccionar` | `selecionar` |
| `seleccione` | `selecione` |
| `utilizador` | `usuário` |
| `utilizadores` | `usuários` |

## Termos Técnicos Preservados

Os termos técnicos, siglas criptográficas e nomes próprios abaixo são preservados sem tradução:

- `ABI`
- `Arkhe Cockpit`
- `Arkhe OS`
- `Arkhe Protocol Engine`
- `BLAKE3`
- `Blossom`
- `C-ABI`
- `Catedral OS`
- `CBOR`
- `Cosign`
- `CRL`
- `DID`
- `Diffoscope`
- `ECDSA`
- `Ed25519`
- `Fail-Closed`
- `FFI`
- `FIPS`
- `Fulcio`
- `GGUF`
- `Hashtree`
- `HSM`
- `ICCID`
- `ISO/IEC`
- `JWT`
- `KMS`
- `MCP`
- `ML-DSA`
- `MMR`
- `NIST`
- `Nix`
- `Nostr`
- `OCSP`
- `OIDC`
- `PCR`
- `PIX`
- `PKCE`
- `Radicle`
- `Rekor`
- `RFC`
- `SEV-SNP`
- `SGX`
- `SHA-256`
- `SHA3`
- `SLSA`
- `SPI`
- `TDX`
- `TEE`
- `TLS`
- `TPM`
- `WASM`
- `WormGraph`
- `Zero-Copy`

## Palavras em Português que Exigem Acentuação

| Forma sem acento | Forma correta `pt-BR` |
| --- | --- |
| `atualizacoes` | `atualizações` |
| `camera` | `câmera` |
| `coerencia` | `coerência` |
| `critico` | `crítico` |
| `disponivel` | `disponível` |
| `grafico` | `gráfico` |
| `integro` | `íntegro` |
| `maximo` | `máximo` |
| `metricas` | `métricas` |
| `minimo` | `mínimo` |
| `padrao` | `padrão` |
| `rolavel` | `rolável` |
| `superficie` | `superfície` |
| `tunel` | `túnel` |

## Rótulos de Interface em Inglês Proibidos

- `Audit Trail`
- `Constitutional Container Runtime`
- `Containment Gate`
- `Copy to clipboard`
- `Download Proof Bundle`
- `Evidence Chain`
- `Export State`
- `Hardware Enclaves`
- `Inclusion Proofs`
- `Maintainer View`
- `Q-Fidelity`
- `Reset View`
- `Revocation Registry`
- `Save & Sign`
- `System Health & State`
- `View Full Immutable Ledger`

## Clareza Epistêmica ACAL e Disciplina τ

Rótulos `τ` canônicos (alinhados a `AcalTauLabel` em `acal-ipc/v2`):

- `CONFIRMADO`
- `REPORTADO`
- `DERIVADO`
- `HIPÓTESE`
- `NÃO ENCONTRADO`

Termos antropomórficos enganosos proibidos em interfaces e catálogos `pt-BR`:

- `compreensão consciente`
- `consciência emergente`
- `consciência fenomenal ativa`
- `CONSCIÊNCIA:`
- `entendimento consciente`
- `experiência subjetiva real`
- `IA senciente`
- `recuperação consciente`
- `senciência ativa`
- `senciência comprovada`
- `sistema senciente`

## Como Atualizar Este Glossário

1. Edite `governance/ptbr-glossary.v1.json` em `rafael-arkhe/arkhe`.
2. Regenere este documento e valide o schema executando:

```bash
python3 tools/scripts/generate_ptbr_glossary_doc.py
python3 tools/scripts/generate_ptbr_glossary_doc.py --check
```

3. Publique uma nova tag/commit e atualize o SHA fixado em `.github/workflows/ptbr-governance.yml` nos repositórios consumidores.
