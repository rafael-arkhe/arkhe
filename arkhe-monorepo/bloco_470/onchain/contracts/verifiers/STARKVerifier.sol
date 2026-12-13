// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.24;

// =============================================================================
// STARKVerifier.sol — gerado automaticamente por:
//
//   stone-cli serialize-proof \
//     --proof bloco_470/stark/proofs/governance_consensus_proof.json \
//     --output contracts/verifiers/STARKVerifier.sol \
//     --target evm
//
// Este arquivo é um placeholder fail-closed de compilação. Ele reverte
// incondicionalmente no construtor e em `verify` para impedir implantação ou
// aceitação acidental de provas. Substitua pelo Solidity gerado pelo stone-cli
// (stark-evm-adapter) usando o comando serialize-proof acima ou o artefato
// `bloco-470-stark-verifier` produzido pelo CI.
// =============================================================================

contract STARKVerifier {
    /// @notice Marca este contrato como placeholder não inicializado.
    bool public constant IS_PLACEHOLDER = true;

    constructor() {
        revert("STARKVerifier: uninitialized placeholder");
    }

    function verify(bytes calldata, bytes calldata)
        external
        pure
        returns (bool)
    {
        revert("STARKVerifier: uninitialized placeholder");
    }
}