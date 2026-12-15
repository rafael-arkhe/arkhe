// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.24;

import "forge-std/Script.sol";
import {FactRegistry} from "../contracts/FactRegistry.sol";

/// @title Script de registro de fact (hash) on-chain após verificação bem-sucedida (v15, S1)
contract RegisterFact is Script {
    function run() external {
        uint256 deployerPrivateKey = vm.envUint("VERIFIER_PRIVATE_KEY");
        address registrar = vm.addr(deployerPrivateKey);

        // fact = keccak(proof_public_inputs); em produção derivado da prova STARK
        bytes32 fact = vm.envOr("FACT", bytes32(0));

        vm.startBroadcast(deployerPrivateKey);

        address registryAddress = vm.envOr("FACT_REGISTRY_ADDRESS", address(0));
        FactRegistry registry;
        if (registryAddress == address(0)) {
            address authorizedVerifier = vm.envOr("AUTHORIZED_VERIFIER", registrar);
            registry = new FactRegistry(authorizedVerifier);
            console.log("FactRegistry deployed at:", address(registry));
            console.log("Authorized verifier:", authorizedVerifier);
        } else {
            registry = FactRegistry(registryAddress);
        }

        if (fact == bytes32(0)) {
            console.log("FACT not provided; skipping zero-fact registration");
        } else {
            registry.registerFact(fact);
            console.logBytes32(fact);
            console.log("Fact registered by:", registrar);
        }

        vm.stopBroadcast();
    }
}
