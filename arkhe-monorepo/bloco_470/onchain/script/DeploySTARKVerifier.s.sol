// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.24;

import "forge-std/Script.sol";
import {FactRegistry} from "../contracts/FactRegistry.sol";
import {STARKVerifier} from "../contracts/verifiers/STARKVerifier.sol";

/// @title Deploy do STARKVerifier e do FactRegistry (v15, S1) — contrato gerado pelo stone-cli.
contract DeploySTARKVerifier is Script {
    /// @notice Rejeita placeholders e verificadores fail-open que aceitem provas forjadas.
    function validateVerifier(STARKVerifier verifier) public view {
        (bool hasPlaceholderFlag, bytes memory flagData) = address(verifier).staticcall(
            abi.encodeWithSignature("IS_PLACEHOLDER()")
        );
        if (hasPlaceholderFlag && flagData.length >= 32 && abi.decode(flagData, (bool))) {
            revert("DeploySTARKVerifier: refusing to deploy placeholder STARKVerifier");
        }

        try verifier.verify(hex"01", hex"") returns (bool forgedSingleByteAccepted) {
            require(!forgedSingleByteAccepted, "DeploySTARKVerifier: verifier accepted forged proof");
        } catch {
            // Reverter em prova inválida/forjada é comportamento fail-closed aceitável.
        }

        try verifier.verify(hex"", hex"") returns (bool emptyProofAccepted) {
            require(!emptyProofAccepted, "DeploySTARKVerifier: verifier accepted empty proof");
        } catch {
            // Reverter em prova vazia é comportamento fail-closed aceitável.
        }
    }

    function run() external {
        // Guarda pré-implantação: simula a instanciação e valida fail-closed antes de transmitir.
        STARKVerifier dryRun = new STARKVerifier();
        validateVerifier(dryRun);

        uint256 deployerPrivateKey = vm.envUint("DEPLOYER_PRIVATE_KEY");

        vm.startBroadcast(deployerPrivateKey);

        STARKVerifier verifier = new STARKVerifier();
        validateVerifier(verifier);
        console.log("STARK Verifier deployed at:", address(verifier));

        address authorizedVerifier = vm.envOr("AUTHORIZED_VERIFIER", address(verifier));
        FactRegistry registry = new FactRegistry(authorizedVerifier);
        console.log("FactRegistry deployed at:", address(registry));
        console.log("Authorized verifier:", authorizedVerifier);

        vm.stopBroadcast();
    }
}