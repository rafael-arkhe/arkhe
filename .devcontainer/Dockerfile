# Imagem de desenvolvimento Arkhe fixada por digest OCI imutável.
# Base: mcr.microsoft.com/devcontainers/rust:1-bookworm
FROM mcr.microsoft.com/devcontainers/rust:1-bookworm@sha256:99196945fec17043ebd2d802b01c9700a68e51722a009612fbc3ab31c1cf325d

ARG RUST_VERSION=1.100.1
ARG WASM_BINDGEN_VERSION=0.2.126
ARG NODE_VERSION=24.21.0

# Dependências de sistema (Python 3, pkg-config, libssl-dev, xz-utils para Node)
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        curl \
        pkg-config \
        libssl-dev \
        python3 \
        python3-pip \
        python3-venv \
        ripgrep \
        xz-utils \
    && rm -rf /var/lib/apt/lists/*

# Instalar Node 24.21.0 (mesma versão fixada em .github/workflows/arkhe-ui-ci.yml)
RUN ARCH="$(dpkg --print-architecture)" \
    && case "${ARCH}" in \
        amd64) NODE_ARCH="x64" ;; \
        arm64) NODE_ARCH="arm64" ;; \
        *) echo "Arquitetura não suportada para Node.js: ${ARCH}" >&2; exit 1 ;; \
    esac \
    && curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz" -o /tmp/node.tar.xz \
    && curl -fsSL "https://nodejs.org/dist/v${NODE_VERSION}/SHASUMS256.txt" -o /tmp/SHASUMS256.txt \
    && grep " node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz\$" /tmp/SHASUMS256.txt \
        | sed "s|node-v${NODE_VERSION}-linux-${NODE_ARCH}.tar.xz|/tmp/node.tar.xz|" \
        | sha256sum --check --strict - \
    && tar -xJf /tmp/node.tar.xz -C /usr/local --strip-components=1 \
    && rm -f /tmp/node.tar.xz /tmp/SHASUMS256.txt

# Fixar toolchain Rust, alvos WASM e wasm-bindgen-cli exato de safe-core-monorepo/Cargo.lock
USER vscode
RUN rustup toolchain install "${RUST_VERSION}" --profile minimal --component rustfmt --component clippy \
    && rustup default "${RUST_VERSION}" \
    && rustup target add wasm32-unknown-unknown wasm32-wasip1 \
    && cargo install wasm-bindgen-cli --version "${WASM_BINDGEN_VERSION}" --locked
