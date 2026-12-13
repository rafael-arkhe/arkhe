// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.24;

import "forge-std/Script.sol";
import {FactRegistry} from "../contracts/FactRegistry.sol";
import {STARKVerifier} from "../contracts/verifiers/STARKVerifier.sol";

/// @title Deploy do STARKVerifier e do FactRegistry (v15, S1) — contrato gerado pelo stone-cli.
contract DeploySTARKVerifier is Script {
    function run() external {
        uint256 deployerPrivateKey = vm.envUint("DEPLOYER_PRIVATE_KEY");

        vm.startBroadcast(deployerPrivateKey);

        STARKVerifier verifier = new STARKVerifier();
        console.log("STARK Verifier deployed at:", address(verifier));

        address authorizedVerifier = vm.envOr("AUTHORIZED_VERIFIER", address(verifier));
        FactRegistry registry = new FactRegistry(authorizedVerifier);
        console.log("FactRegistry deployed at:", address(registry));
        console.log("Authorized verifier:", authorizedVerifier);

        vm.stopBroadcast();
    }
}