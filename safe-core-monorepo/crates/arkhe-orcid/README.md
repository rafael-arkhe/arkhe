# arkhe-orcid

Parsing de ORCID iD, validação de dígito verificador e verificação contra a API pública do ORCID — usado pelo `AgiCoordinator` de `arkhe-agi` para atestar o registro de proveniência de cada turno a uma identidade de pesquisador verificada.

## Duas metades

`OrcidId` é puro e offline: `OrcidId::parse` valida o formato (`XXXX-XXXX-XXXX-XXXX`, hifens opcionais na entrada) **e** o caractere verificador ISO 7064 mod 11-2, garantindo que um valor desse tipo possa corresponder a um ORCID iD real. A grafia canônica é o que `Display` emite e o que `serde` escreve — analisar `0000000218250097` produz `"0000-0002-1825-0097"` em wire nos dois sentidos.

`OrcidClient` é a metade de rede. `OrcidClient::new()` aponta para `https://pub.orcid.org/v3.0`; `OrcidClient::with_base_url(..)` redireciona para outro endereço (testes, espelhos, proxies). `verify` emite:

```
GET {base_url}/{orcid}/person
Accept: application/json
```

e converte o registro de pessoa em um `OrcidVerification` (`display_name`, `id`, além de `given_names`/`family_name` brutos) — exatamente o formato que o endpoint `/person` do ORCID retorna:

```json
{"name":{"given-names":{"value":"Josiah"},"family-name":{"value":"Carberry"}}}
```

Uma resposta `2xx` cujo corpo não contenha nome algum resulta em `OrcidError::UnexpectedResponse` em vez de uma verificação com nome em branco: atestar turnos a ninguém enquanto reporta sucesso seria pior do que retornar erro.

## Mapeamento de status

| Resposta | Erro |
|---|---|
| `2xx` | analisada; JSON inválido ou sem nome → `UnexpectedResponse` |
| `404` | `NotFound { orcid }` |
| `429` | `RateLimited` |
| `5xx` | `Provider { status }` |
| outro não-`2xx` | `UnexpectedResponse { reason }` |
| sem resposta (DNS/TLS/timeout) | `Transport(String)` |

O *corpo* de erro do provedor é deliberadamente omitido em `Provider` — páginas de erro do ORCID são grandes e não estruturadas, tornando `Display` ilegível.

## Testes

```
cargo test -p arkhe-orcid
```

16 testes unitários (algoritmo do dígito verificador, canonização, serde, URL da requisição, composição de `display_name`), 10 testes de integração contra um servidor HTTP local real via `mockito` (caminho e cabeçalho `Accept` verificados, cada ramo de status, JSON sem nome, porta inacessível) e 4 doctests. Um teste adicional está marcado com `#[ignore]` porque consulta a API real do ORCID:

```
cargo test -p arkhe-orcid -- --ignored
```
