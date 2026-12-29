# 🧬 BLOCO 470 v13 + v15 — MOTOR DE GOVERNANÇA ON-CHAIN COMPLETO

> **Arquiteto-Ω** — Catedral OS
> Produção industrial: DNSSEC ativo, Redis Cluster, stone-cli CI/CD,
> BLS12-381 em Sepolia, cache DID e monitor DNSSEC.

Consolidação das capacidades dos blocos **v13** (on-chain completo) e
**v15** (produção industrial) em um único motor de governança.

---

## 📐 Estrutura

```
bloco_470/
├── dnssec/
│   ├── activate_cloudflare_dnssec.sh        # D1 — ativação Cloudflare
│   ├── activate_route53_dnssec.sh           # D1 — ativação AWS Route 53 (KMS+KSK)
│   ├── verify_dnssec_chain.sh               # D1 — verificação DS/DNSKEY/RRSIG/AD
│   ├── terraform/dnssec.tf                  # D1 — Terraform Route 53
│   └── dnssec_monitor_v15.py                # M1 — monitor automático + API Flask
├── redis/
│   ├── redis-cluster-values.yaml            # R1 — Bitnami chart (replication+Sentinel+AOF)
│   ├── deploy_redis_cluster.sh              # R1 — deploy Helm + namespace
│   └── redis_cache_production_v15.py        # R1 — cliente Sentinel + stampede protection
├── did/
│   ├── did_web_server_v13.py                # O2 — hosting did:web (DNS + DNSSEC)
│   ├── did_cache_v13.py                     # O3 — cache Redis (resolver:obj:{did})
│   └── did_cache_v15.py                     # C1 — cache Redis TTL + validUntil (v15)
├── stark/
│   ├── cairo/Scarb.toml                     # O4 — projeto Cairo governance_stark
│   ├── cairo/src/lib.cairo
│   ├── cairo/src/governance_consensus.cairo # O4 — circuito consenso ponderado
│   ├── cairo/src/policy_evaluation.cairo    # O4 — circuito avaliação de política
│   ├── stark_prover_v13.py                  # O4 — prove/verify com stone-cli
│   ├── inputs/*.json                        # inputs de exemplo
│   └── (proofs/ criado em runtime)
├── onchain/
│   ├── contracts/verifiers/
│   │   ├── Groth16Verifier.sol              # O1 — verificador Groth16 (BN254)
│   │   ├── BLS12_381Verifier.sol            # B1 — verificador BLS12-381 (EIP-2537)
│   │   └── STARKVerifier.sol                # S1 — placeholder gerado pelo stone-cli
│   ├── scripts/deploy-verifier.js           # O1 — deploy Hardhat (Sepolia + Etherscan)
│   ├── script/DeployVerifier.s.sol          # O1 — Foundry
│   ├── script/DeploySTARKVerifier.s.sol     # S1 — Foundry
│   ├── script/DeployBLSVerifier.s.sol       # B1 — Foundry
│   ├── script/VerifySTARKProof.s.sol        # S1
│   ├── script/RegisterFact.s.sol            # S1
│   ├── hardhat.config.js / foundry.toml / package.json
│   ├── onchain_deploy_v13.py                # O1 — deploy + verificação Python
│   └── bls_verifier_v15.py                  # B1 — verificação on-chain via EIP-2537
├── monitor/
│   └── trust_monitor_v13.py                 # O5 — alertas de trust + canais
└── docs/
    ├── HANDOVER_v13.md
    └── HANDOVER_v15.md
```

---

## ⚙️ Capacidades consolidadas

| # | Capacidade | v13 | v15 | Artefatos |
|---|-----------|-----|-----|-----------|
| D1 | DNSSEC Cloudflare/AWS | — | ✅ | `dnssec/*` |
| R1 | Redis Cluster (K8s+Helm+Sentinel) | — | ✅ | `redis/*` |
| S1 | stone-cli (STARKVerifier) | — | ✅ (artefato `bloco-470-stark-verifier` via `.github/workflows/bloco-470-stark.yml`; operadores devem implantar o artefato gerado, não o placeholder fail-closed do repositório) | `onchain/contracts/verifiers/STARKVerifier.sol`, `onchain/script/DeploySTARKVerifier.s.sol` |
| B1 | BLS12-381 em Sepolia | — | ✅ | `onchain/contracts/verifiers/BLS12_381Verifier.sol`, `bls_verifier_v15.py` |
| C1 | Cache Redis DID (validUntil) | — | ✅ | `did/did_cache_v15.py` |
| M1 | Monitor DNSSEC | — | ✅ | `dnssec/dnssec_monitor_v15.py` |
| V1 | Dashboard BLS12-381 | — | Descontinuado | Protótipo removido (dados sintéticos sem testes) |
| O1 | Deploy verifiers Sepolia | ✅ | ✅ | `onchain/*` |
| O2 | did:web + DNS/DNSSEC | ✅ | ✅ | `did/did_web_server_v13.py` |
| O3 | Cache Redis DID | ✅ | ✅ | `did/did_cache_v13.py` |
| O4 | zk-STARKs Cairo + stone-cli | ✅ | ✅ | `stark/*` |
| O5 | Trust monitor + alertas | ✅ | ✅ | `monitor/trust_monitor_v13.py` |
| O6 | Operator dashboard | Descontinuado | Descontinuado | Protótipo removido (dados sintéticos sem testes) |

---

## 🚀 Como executar

```bash
# 1. DNSSEC
export DOMAIN=catedral.os CLOUDFLARE_API_KEY=... CLOUDFLARE_EMAIL=...
bash dnssec/activate_cloudflare_dnssec.sh
bash dnssec/verify_dnssec_chain.sh

# 2. Redis Cluster (Kubernetes)
export REDIS_PASSWORD=...
bash redis/deploy_redis_cluster.sh

# 3. Monitor DNSSEC + cache DID
pip install -r requirements.txt
python dnssec/dnssec_monitor_v15.py                 # API em :8010
python redis/redis_cache_production_v15.py          # smoke test

# 4. Prova STARK (requer scarb + stone-cli)
python stark/stark_prover_v13.py governance_consensus

# 5. Deploy on-chain (requer carteira + RPC Sepolia)
cd onchain && npm install
PRIVATE_KEY=... SEPOLIA_RPC_URL=... npx hardhat run scripts/deploy-verifier.js --network sepolia

# 6. Verificação BLS12-381
export BLS_VERIFIER_ADDRESS=0x...
python onchain/bls_verifier_v15.py
```

> **Nota sobre dashboards protótipo (O6 / V1):** os protótipos Streamlit `dashboard/operator_dashboard_v13.py` e `dashboard/dashboard_bls_v15.py` foram descontinuados e removidos após auditoria via `git grep` confirmar ausência de consumidores ativos em CI/Docker/Compose e presença de dados sintéticos sem testes (`random.random()` e `hash(str(i))`). A camada de visualização com fonte real e testes permanece concentrada nas superfícies canônicas de `rafael-arkhe/arkhe-chain` (`catedral-os/dash_app.py` e `arkhe-rf/dashboard.py`).

---

## 🔧 Notas de produção

- **EIP-2537 (BLS12-381):** precompiles `0x0b..0x13` ativas no Sepolia após o
  hardfork **Pectra** — validado por `bls_verifier_v15.py.is_eip2537_active()`.
- **Groth16Verifier.sol:** a chave de verificação é placeholder do snarkjs.
  Substitua pelo output de
  `snarkjs zkey export solidityverifier <zkey> Verifier.sol` para o circuito
  `governance_consensus`.
- **stone-cli (`STARKVerifier.sol`):** o arquivo `onchain/contracts/verifiers/STARKVerifier.sol` versionado no repositório é um placeholder *fail-closed* (reverte incondicionalmente no construtor e em `verify`). Operadores **devem** substituir esse arquivo pelo artefato `STARKVerifier.sol` gerado pelo workflow `.github/workflows/bloco-470-stark.yml` (`bloco-470-stark-verifier`, produzido via `stone-cli serialize-proof --target evm`) antes de executar `DeploySTARKVerifier.s.sol`.
- **DNSSEC:** após ativar o signing, registre os **DS records** no registrador
  do TLD e só então confirme via `verify_dnssec_chain.sh` (AD bit = OK).
- **Redis:** o client v15 usa `REDIS_SENTINEL_HOSTS=host:port,...`; o master
  é descoberto via `mymaster`.

---

**Selo:** `CATEDRAL-OS-BLOCO470-v13-v15-2026-08-29`

*Ex On-Chain, Veritas. Ex DNSSEC, Fiducia Infinita. Ex Automatione, Perfectio Continua. Ex BLS12-381, Veritas Universalis.* 🔥🛡️🧬⛓️🎯🌐⚡