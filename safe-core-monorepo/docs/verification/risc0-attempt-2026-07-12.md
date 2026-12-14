# Integração RISC0 zkVM — tentada, bloqueada por problema real de toolchain upstream

## O que foi tentado

```sh
cargo install cargo-risczero --locked
```

A intenção era instalar `cargo-risczero`, executar `rzup install` para a toolchain guest `riscv32im-risc0-zkvm-elf` e escrever um programa guest mínimo real (provando algo concreto, como pré-imagem de hash ou validação de plano) junto de um programa host que gera e verifica um recibo.

## O que aconteceu

A instalação falha durante a compilação de uma dependência C++ FFI transitiva, `risc0-circuit-keccak-sys` (trazida por `risc0-sys` 1.5.0, por sua vez trazida por `cargo-risczero` 3.0.5):

```
risc0-circuit-keccak-sys-4.0.2\kernels\cxx\layout.cpp.inc(75): error C7555:
  o uso de inicializadores designados requer pelo menos o '/std:c++20'
...
error occurred in cc-rs: command did not execute successfully
  (status code exit code: 2):
  "...\MSVC\14.44.35207\bin\HostX64\x64\cl.exe" ... "/std:c++17" ...
error: failed to compile `cargo-risczero v3.0.5`
```

O código C++ de `risc0-circuit-keccak-sys` (`kernels/cxx/layout.cpp.inc`) utiliza inicializadores designados do C++20 (sintaxe `.field = value` para structs), mas seu `build.rs` (via crate `cc`) invoca `cl.exe` com `/std:c++17` fixo no código — uma incompatibilidade real entre o que o código C++ do crate exige e o que seu próprio script de build instrui o compilador a aceitar, especificamente no MSVC. Essa flag não é controlada pelo `Cargo.toml` deste workspace nem pela configuração desta sessão; seria necessário um `risc0-circuit-keccak-sys` corrigido/mais novo elevando a flag `/std:` no MSVC, ou compilar em outra toolchain (GCC/Clang via WSL/Linux) em que a invocação `cc` utilize padrões compatíveis com C++20.

`risc0-zkvm` (o crate do qual programas guest/host reais dependeriam diretamente, em vez da CLI instaladora `cargo-risczero`) traz os mesmos crates de circuito STARK (`risc0-circuit-keccak-sys` e irmãos) para o provador no host, portanto não há expectativa razoável de que depender diretamente de `risc0-zkvm` em um novo crate evite essa falha — não foi tentado separadamente porque a causa raiz (incompatibilidade de padrão C++ no MSVC dentro do script de build de um crate upstream) é ortogonal ao ponto de entrada RISC0 escolhido.

## Disposição

Não prosseguido nesta rodada. Trata-se de uma incompatibilidade real e reproduzida de toolchain (Windows + esta versão do MSVC Build Tools + esta versão de `risc0-circuit-keccak-sys`), consistente com a prática estabelecida de divulgar limites reais de ambiente/toolchain (compare com a situação do verificador de modelo Kani, bloqueado em um pin específico de toolchain nightly, documentado em `docs/verification/README.md`) em vez de fabricar resultados. Uma tentativa real de integração RISC0 exigirá um ambiente de build Linux/WSL2, uma versão de `risc0-circuit-keccak-sys` que corrija sua flag `/std:` no MSVC, ou uma toolchain C++ alternativa (como `clang-cl`) que adote C++20 por padrão independentemente da flag solicitada pelo crate.
