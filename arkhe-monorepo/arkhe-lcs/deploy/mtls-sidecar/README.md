# Sidecar mTLS para `udm-bridge`

Este diretório fornece a configuração de proxy sidecar Envoy (`envoy.yaml`) para expor o `udm-bridge` atrás de mTLS com lista de permissão por SAN (*Subject Alternative Name*), mantendo o binário Go restrito à interface de loopback (`127.0.0.1`).

## Arquitetura

- **GMLC HTTP (`0.0.0.0:8443` → `127.0.0.1:8080`)**: o Envoy encerra TLS 1.3 com certificado de cliente obrigatório (`require_client_certificate: true`), valida o SAN do par contra a lista autorizada (`spiffe://arkhe.mesh/ns/core/sa/gmlc`, `gmlc.core.arkhe.mesh`), sobrescreve o cabeçalho `Authorization` com o token Bearer configurado e encaminha apenas `/v1/subscriber/` e `/v1/vectors/` para `127.0.0.1:8080`.
- **Diameter TCP (`0.0.0.0:5868` → `127.0.0.1:3868`)**: o Envoy encerra TLS 1.3 na porta Diameter-sobre-TLS (RFC 6733), valida o certificado de cliente contra os SANs permitidos de DRA/AMF (`spiffe://arkhe.mesh/ns/core/sa/dra`, `spiffe://arkhe.mesh/ns/core/sa/amf`, `dra.core.arkhe.mesh`, `amf.core.arkhe.mesh`) e encaminha o tráfego autorizado via `tcp_proxy` para `127.0.0.1:3868`.

## Execução

1. Monte os certificados da malha em `/etc/envoy/certs/`:
   - `/etc/envoy/certs/udm-bridge.crt`
   - `/etc/envoy/certs/udm-bridge.key`
   - `/etc/envoy/certs/mesh-ca.crt`
2. Injete o segredo compartilhado no arquivo `envoy.yaml` (substituindo `REPLACE_WITH_UDM_BRIDGE_AUTH_TOKEN`) e defina a mesma credencial em `UDM_BRIDGE_AUTH_TOKEN`.
3. Inicie o `udm-bridge` no mesmo namespace de rede do sidecar (escutando apenas em loopback por padrão):

```bash
export UDM_BRIDGE_AUTH_TOKEN="<token-gerado>"
./udm-bridge -listen 127.0.0.1:3868 -gmlc 127.0.0.1:8080
```

4. Inicie o Envoy com a configuração do sidecar:

```bash
envoy -c deploy/mtls-sidecar/envoy.yaml
```

## Guardrails de segurança

- Não habilite `-allow-non-loopback` em produção sem garantia externa equivalente de mTLS e isolamento de rede.
- Se `UDM_BRIDGE_AUTH_TOKEN` (ou `-auth-token`) não for informado, o `udm-bridge` falha fechado (*fail-closed*) e responde HTTP `401` a todas as requisições na API GMLC.
- O endpoint `/v1/vectors/{imsi}` limita o parâmetro `n` ao intervalo `1..16` (`api.MaxAuthVectors`).
