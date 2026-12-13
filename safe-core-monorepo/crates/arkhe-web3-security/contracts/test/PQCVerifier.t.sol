// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../src/PQCVerifier.sol";

contract PQCVerifierTest is Test {
    uint256 internal constant ORACLE_PK = 0xA11CE;
    uint256 internal constant CLASSICAL_PK = 0xB0B;
    uint256 internal constant ATTACKER_PK = 0xBAD;

    address internal oracle;
    address internal alice;
    address internal classicalSigner;
    address internal attacker;
    bytes32 internal commitment;

    PQCVerifier internal verifier;

    function setUp() public {
        oracle = vm.addr(ORACLE_PK);
        alice = address(0x1111);
        classicalSigner = vm.addr(CLASSICAL_PK);
        attacker = vm.addr(ATTACKER_PK);
        commitment = keccak256("alice-mldsa-65-pubkey");

        verifier = new PQCVerifier(oracle);
    }

    function test_constructorRevertsOnZeroOracle() public {
        vm.expectRevert(PQCVerifier.InvalidAddress.selector);
        new PQCVerifier(address(0));
    }

    function test_registerAccountSucceedsForSelf() public {
        vm.expectEmit(true, false, false, true);
        emit PQCVerifier.AccountRegistered(alice, classicalSigner, commitment);

        vm.prank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        (address storedSigner, bytes32 storedCommitment, bool registered) = verifier.accounts(alice);
        assertEq(storedSigner, classicalSigner);
        assertEq(storedCommitment, commitment);
        assertTrue(registered);
    }

    function test_registerAccountRevertsForUnauthorizedCaller() public {
        vm.prank(attacker);
        vm.expectRevert(PQCVerifier.UnauthorizedCaller.selector);
        verifier.registerAccount(alice, classicalSigner, commitment);

        (, , bool registered) = verifier.accounts(alice);
        assertFalse(registered);
    }

    function test_registerAccountRevertsWhenUnauthorizedCallerTriesToOverwrite() public {
        vm.prank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        bytes32 attackerCommitment = keccak256("attacker-mldsa-65-pubkey");
        vm.prank(attacker);
        vm.expectRevert(PQCVerifier.UnauthorizedCaller.selector);
        verifier.registerAccount(alice, attacker, attackerCommitment);

        (address storedSigner, bytes32 storedCommitment, bool registered) = verifier.accounts(alice);
        assertEq(storedSigner, classicalSigner);
        assertEq(storedCommitment, commitment);
        assertTrue(registered);
    }

    function test_registerAccountRevertsOnDuplicateRegistration() public {
        vm.startPrank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        bytes32 newCommitment = keccak256("alice-new-mldsa-65-pubkey");
        vm.expectRevert(PQCVerifier.AlreadyRegistered.selector);
        verifier.registerAccount(alice, attacker, newCommitment);
        vm.stopPrank();

        (address storedSigner, bytes32 storedCommitment, bool registered) = verifier.accounts(alice);
        assertEq(storedSigner, classicalSigner);
        assertEq(storedCommitment, commitment);
        assertTrue(registered);
    }

    function test_registerAccountRevertsOnZeroClassicalSigner() public {
        vm.prank(alice);
        vm.expectRevert(PQCVerifier.InvalidAddress.selector);
        verifier.registerAccount(alice, address(0), commitment);
    }

    function test_registerAccountRevertsOnZeroCommitment() public {
        vm.prank(alice);
        vm.expectRevert(PQCVerifier.InvalidCommitment.selector);
        verifier.registerAccount(alice, classicalSigner, bytes32(0));
    }

    function test_verifyHybridSucceedsWithValidSignatures() public {
        vm.prank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        bytes32 messageHash = keccak256("arkhe-hybrid-message");
        (uint8 cV, bytes32 cR, bytes32 cS) = vm.sign(CLASSICAL_PK, messageHash);

        bytes32 attestationHash = keccak256(abi.encode(messageHash, commitment));
        (uint8 oV, bytes32 oR, bytes32 oS) = vm.sign(ORACLE_PK, attestationHash);

        vm.expectEmit(true, true, false, true);
        emit PQCVerifier.HybridSignatureVerified(alice, messageHash);

        bool ok = verifier.verifyHybrid(alice, messageHash, cV, cR, cS, oV, oR, oS);
        assertTrue(ok);
    }

    function test_verifyHybridRevertsWhenNotRegistered() public {
        bytes32 messageHash = keccak256("unregistered-message");
        (uint8 cV, bytes32 cR, bytes32 cS) = vm.sign(CLASSICAL_PK, messageHash);
        bytes32 attestationHash = keccak256(abi.encode(messageHash, commitment));
        (uint8 oV, bytes32 oR, bytes32 oS) = vm.sign(ORACLE_PK, attestationHash);

        vm.expectRevert(PQCVerifier.NotRegistered.selector);
        verifier.verifyHybrid(alice, messageHash, cV, cR, cS, oV, oR, oS);
    }

    function test_verifyHybridRevertsOnInvalidClassicalSignature() public {
        vm.prank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        bytes32 messageHash = keccak256("bad-classical-sig");
        (uint8 cV, bytes32 cR, bytes32 cS) = vm.sign(ATTACKER_PK, messageHash);
        bytes32 attestationHash = keccak256(abi.encode(messageHash, commitment));
        (uint8 oV, bytes32 oR, bytes32 oS) = vm.sign(ORACLE_PK, attestationHash);

        vm.expectRevert(PQCVerifier.ClassicalSignatureInvalid.selector);
        verifier.verifyHybrid(alice, messageHash, cV, cR, cS, oV, oR, oS);
    }

    function test_verifyHybridRevertsOnZeroRecoveredOracle() public {
        vm.prank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        bytes32 messageHash = keccak256("zero-oracle-sig");
        (uint8 cV, bytes32 cR, bytes32 cS) = vm.sign(CLASSICAL_PK, messageHash);

        // Invalid signature parameters cause ecrecover to return address(0).
        vm.expectRevert(PQCVerifier.OracleAttestationInvalid.selector);
        verifier.verifyHybrid(alice, messageHash, cV, cR, cS, 0, bytes32(0), bytes32(0));
    }

    function test_verifyHybridRevertsOnWrongOracleSigner() public {
        vm.prank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        bytes32 messageHash = keccak256("wrong-oracle-signer");
        (uint8 cV, bytes32 cR, bytes32 cS) = vm.sign(CLASSICAL_PK, messageHash);
        bytes32 attestationHash = keccak256(abi.encode(messageHash, commitment));
        (uint8 oV, bytes32 oR, bytes32 oS) = vm.sign(ATTACKER_PK, attestationHash);

        vm.expectRevert(PQCVerifier.OracleAttestationInvalid.selector);
        verifier.verifyHybrid(alice, messageHash, cV, cR, cS, oV, oR, oS);
    }
}
