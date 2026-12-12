# Registro de Premissas Externas — `src/Governance/`

Este documento registra explicitamente as **fronteiras de confiança externas** que **não** podem ser provadas em Lean 4 (`import Init` apenas, sem rede ou axiomas customizados).

Provas formais em `src/Governance/` restringem-se a propriedades estruturais e aritméticas verificáveis em `Init`. Garantias criptográficas, físicas, assintóticas ou de infraestrutura de terceiros vivem neste registro, separadas dos teoremas Lean, para evitar falsa sensação de segurança.

## Tabela de Fronteiras de Confiança

| ID | Módulo Lean | Componente Runtime | Premissa Externa (não provável em `Init`) | Mitigação / Validação em Runtime |
| --- | --- | --- | --- | --- |
| `ASM-01` | `External/ClusterProtocol.lean` | `cluster_client.c` | **Venice E2EE**: prompts e respostas enviados ao provedor `venice` não são registrados em log nem usados para treinamento. | Política contratual do provedor e isolamento de roteamento (`venice_not_phala` garante exclusividade do identificador de provedor no contrato). |
| `ASM-02` | `External/ClusterProtocol.lean` | `cluster_client.c` | **Phala TEE**: inferência no provedor `phala` executa em enclave Intel TDX sem exposição em memória clara. | Atestação remota de hardware e política operacional do provedor externo. |
| `ASM-03` | `External/ClusterProtocol.lean` | `cluster_client.c` | **Liquidação x402**: chamadas pagas via x402 liquidam em USDC na rede Base a US$ 0,003 por chamada. | Verificação de recibos on-chain / resposta HTTP `402` tratada em `cluster_chat_completion`. |
| `ASM-04` | `External/ClusterProtocol.lean` | `cluster_client.c` | **Integridade do campo `usage` da API**: contagens de tokens reportadas pela API correspondem ao consumo real. | `cluster_parse_response` valida em C99 contagens sem sinal (`uint32_t`), `completion_tokens <= total_tokens` e `total_tokens <= max_tokens + 100`, além de extrair `finish_reason`. |
| `ASM-05` | `Randomness/ARPAVerifiable.lean` | `arpa_randcast.c` | **Liveness e imprevisibilidade BLS-TSS**: a rede ARPA Randcast com quórum `>= f + 1` produz aleatoriedade `uint256` não-nula e imprevisível. | `arpa_poll_randomness` rejeita payloads de 32 bytes totalmente zerados (`has_randomness = false`); `seedBits` alinha-se ao runtime extraindo os 53 bits mais significativos (`r / 2 ^ 203`). |
| `ASM-06` | `Statistics/LikelihoodTheorems.lean` | `likelihood_kernel.c`, `likelihood_analysis.py` | **Teorema de Wilks e limite de Gross-Vitells**: sob H0, a estatística `-2 Δ log L` segue assintoticamente χ² com 1 grau de liberdade e o fator de tentativas é aproximado por Monte Carlo de 256 toys. | Runtime impõe `chi2 >= 0`, aplica clamp `p_global >= p_value_local` (e `<= 1.0`) antes de calcular `significance_global`, e exige portão duplo (`significance_global > 2.5` e `mu_hat > 0.1`) espelhado em `IsSignal`. |
| `ASM-07` | `Integrity/ToonLedgerTheorems.lean` | `toon_ledger.py` | **Resistência a colisão e pré-imagem do SHA-256**: o modelo Lean usa um hash polinomial determinístico (`block_hash`) para provar propriedades estruturais da cadeia. | `toon_ledger.py` calcula `hashlib.sha256` sobre índice, `prev_hash` e JSON ordenado e verifica a cadeia inteira em `verify_chain()`. |
| `ASM-08` | `Metatron/CubeTheorems.lean` | `metatron_unitary_kernel.c` | **Unitariedade física e conservação de norma em ponto flutuante**: a evolução unitária em C preserva norma unitária e domínio de probabilidade `[0, 1]` dentro da precisão IEEE-754. | `MetatronCube` exige prova construtiva dos campos refinados no modelo inteiro; o kernel C realiza testes unitários de conservação de norma. |
| `ASM-09` | `Thermodynamics/ExactInequalities.lean` | Blocos termodinâmicos | **Limite físico de Landauer**: apagar 1 bit de informação dissipa energia física mínima `k_B T ln 2`. | `Workbench` embute `energyCut >= bitsErased` como pré-condição de entrada; Lean prova apenas consequências aritméticas exatas sobre `Nat` e somas de listas. |

## Política de Auditoria no CI

O workflow `.github/workflows/governance-lean.yml` bloqueia automaticamente:

1. Qualquer ocorrência de `axiom`, `sorry` ou `admit` fora de comentários/strings em `src/Governance/**/*.lean`.
2. Qualquer declaração `theorem` ou `lemma` cujo tipo de retorno seja `: True`.
3. Qualquer axioma fora do conjunto padrão do kernel Lean (`propext`, `Classical.choice`, `Quot.sound`) via `#print axioms`.
