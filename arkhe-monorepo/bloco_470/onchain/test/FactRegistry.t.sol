// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.24;

import {FactRegistry} from "../contracts/FactRegistry.sol";

interface Vm {
    function prank(address) external;
    function expectRevert(bytes calldata) external;
    function expectEmit(bool, bool, bool, bool) external;
}

contract FactRegistryTest {
    Vm private constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    address private constant AUTHORIZED_VERIFIER = address(0x1111);
    address private constant ATTACKER = address(0x2222);
    bytes32 private constant SAMPLE_FACT = keccak256("governance_consensus_v15_fact");

    FactRegistry private registry;

    event FactRegistered(bytes32 indexed fact, address indexed registrar);

    function setUp() public {
        registry = new FactRegistry(AUTHORIZED_VERIFIER);
    }

    function testConstructorSetsAuthorizedVerifier() public view {
        require(
            registry.authorizedVerifier() == AUTHORIZED_VERIFIER,
            "authorizedVerifier mismatch"
        );
        require(!registry.isFact(SAMPLE_FACT), "unregistered fact should be false");
        require(!registry.facts(SAMPLE_FACT), "unregistered mapping entry should be false");
    }

    function testConstructorRevertsOnZeroVerifier() public {
        vm.expectRevert(bytes("Invalid verifier"));
        new FactRegistry(address(0));
    }

    function testRegisterFactByAuthorizedVerifier() public {
        vm.expectEmit(true, true, false, true);
        emit FactRegistered(SAMPLE_FACT, AUTHORIZED_VERIFIER);

        vm.prank(AUTHORIZED_VERIFIER);
        registry.registerFact(SAMPLE_FACT);

        require(registry.isFact(SAMPLE_FACT), "isFact should return true");
        require(registry.facts(SAMPLE_FACT), "facts mapping should return true");
    }

    function testRegisterFactRevertsForUnauthorizedCaller() public {
        vm.prank(ATTACKER);
        vm.expectRevert(bytes("Unauthorized registrar"));
        registry.registerFact(SAMPLE_FACT);

        require(!registry.isFact(SAMPLE_FACT), "fabricated fact must not be registered");
    }

    function testRegisterFactRevertsForUnauthorizedCallerEvenWithZeroFact() public {
        vm.prank(ATTACKER);
        vm.expectRevert(bytes("Unauthorized registrar"));
        registry.registerFact(bytes32(0));
    }

    function testRegisterFactRevertsOnZeroFact() public {
        vm.prank(AUTHORIZED_VERIFIER);
        vm.expectRevert(bytes("Invalid fact"));
        registry.registerFact(bytes32(0));

        require(!registry.isFact(bytes32(0)), "zero fact must not be registered");
    }

    function testRegisterFactRevertsOnDuplicateFact() public {
        vm.prank(AUTHORIZED_VERIFIER);
        registry.registerFact(SAMPLE_FACT);

        vm.prank(AUTHORIZED_VERIFIER);
        vm.expectRevert(bytes("Fact already registered"));
        registry.registerFact(SAMPLE_FACT);
    }
}
