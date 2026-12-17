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

        (,, bool registered) = verifier.accounts(alice);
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

    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    function _malleate(uint8 v, bytes32 s) internal pure returns (uint8 vMalleated, bytes32 sMalleated) {
        vMalleated = v == 27 ? 28 : 27;
        sMalleated = bytes32(SECP256K1_N - uint256(s));
    }

    function test_verifyHybridSucceedsWithValidSignatures() public {
        vm.prank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        bytes32 messageHash = keccak256("arkhe-hybrid-message");
        (uint8 cV, bytes32 cR, bytes32 cS) = vm.sign(CLASSICAL_PK, messageHash);

        bytes32 attestationHash = verifier.computeAttestationHash(alice, messageHash, commitment);
        (uint8 oV, bytes32 oR, bytes32 oS) = vm.sign(ORACLE_PK, attestationHash);

        vm.expectEmit(true, true, false, true);
        emit PQCVerifier.HybridSignatureVerified(alice, messageHash);

        bool ok = verifier.verifyHybrid(alice, messageHash, cV, cR, cS, oV, oR, oS);
        assertTrue(ok);
    }

    function test_verifyHybridRevertsWhenNotRegistered() public {
        bytes32 messageHash = keccak256("unregistered-message");
        (uint8 cV, bytes32 cR, bytes32 cS) = vm.sign(CLASSICAL_PK, messageHash);
        bytes32 attestationHash = verifier.computeAttestationHash(alice, messageHash, commitment);
        (uint8 oV, bytes32 oR, bytes32 oS) = vm.sign(ORACLE_PK, attestationHash);

        vm.expectRevert(PQCVerifier.NotRegistered.selector);
        verifier.verifyHybrid(alice, messageHash, cV, cR, cS, oV, oR, oS);
    }

    function test_verifyHybridRevertsOnInvalidClassicalSignature() public {
        vm.prank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        bytes32 messageHash = keccak256("bad-classical-sig");
        (uint8 cV, bytes32 cR, bytes32 cS) = vm.sign(ATTACKER_PK, messageHash);
        bytes32 attestationHash = verifier.computeAttestationHash(alice, messageHash, commitment);
        (uint8 oV, bytes32 oR, bytes32 oS) = vm.sign(ORACLE_PK, attestationHash);

        vm.expectRevert(PQCVerifier.ClassicalSignatureInvalid.selector);
        verifier.verifyHybrid(alice, messageHash, cV, cR, cS, oV, oR, oS);
    }

    function test_verifyHybridRevertsOnZeroRecoveredOracle() public {
        vm.prank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        bytes32 messageHash = keccak256("zero-oracle-sig");
        (uint8 cV, bytes32 cR, bytes32 cS) = vm.sign(CLASSICAL_PK, messageHash);

        // Invalid signature parameters cause _recoverCanonical to return address(0).
        vm.expectRevert(PQCVerifier.OracleAttestationInvalid.selector);
        verifier.verifyHybrid(alice, messageHash, cV, cR, cS, 0, bytes32(0), bytes32(0));
    }

    function test_verifyHybridRevertsOnWrongOracleSigner() public {
        vm.prank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        bytes32 messageHash = keccak256("wrong-oracle-signer");
        (uint8 cV, bytes32 cR, bytes32 cS) = vm.sign(CLASSICAL_PK, messageHash);
        bytes32 attestationHash = verifier.computeAttestationHash(alice, messageHash, commitment);
        (uint8 oV, bytes32 oR, bytes32 oS) = vm.sign(ATTACKER_PK, attestationHash);

        vm.expectRevert(PQCVerifier.OracleAttestationInvalid.selector);
        verifier.verifyHybrid(alice, messageHash, cV, cR, cS, oV, oR, oS);
    }

    function test_verifyClassicalRejectsHighSMalleatedSignature() public view {
        bytes32 messageHash = keccak256("malleated-classical");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(CLASSICAL_PK, messageHash);
        assertTrue(verifier.verifyClassical(messageHash, v, r, s, classicalSigner));

        (uint8 vMalleated, bytes32 sMalleated) = _malleate(v, s);
        assertFalse(verifier.verifyClassical(messageHash, vMalleated, r, sMalleated, classicalSigner));

        // Reject s == 0 and non-canonical v values outside {27, 28}.
        assertFalse(verifier.verifyClassical(messageHash, v, r, bytes32(0), classicalSigner));
        assertFalse(verifier.verifyClassical(messageHash, 0, r, s, classicalSigner));
        assertFalse(verifier.verifyClassical(messageHash, 1, r, s, classicalSigner));
        assertFalse(verifier.verifyClassical(messageHash, 26, r, s, classicalSigner));
        assertFalse(verifier.verifyClassical(messageHash, 29, r, s, classicalSigner));
    }

    function test_verifyHybridRevertsOnHighSClassicalOrOracleSignature() public {
        vm.prank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        bytes32 messageHash = keccak256("malleated-hybrid");
        (uint8 cV, bytes32 cR, bytes32 cS) = vm.sign(CLASSICAL_PK, messageHash);
        bytes32 attestationHash = verifier.computeAttestationHash(alice, messageHash, commitment);
        (uint8 oV, bytes32 oR, bytes32 oS) = vm.sign(ORACLE_PK, attestationHash);

        (uint8 cVMalleated, bytes32 cSMalleated) = _malleate(cV, cS);
        vm.expectRevert(PQCVerifier.ClassicalSignatureInvalid.selector);
        verifier.verifyHybrid(alice, messageHash, cVMalleated, cR, cSMalleated, oV, oR, oS);

        (uint8 oVMalleated, bytes32 oSMalleated) = _malleate(oV, oS);
        vm.expectRevert(PQCVerifier.OracleAttestationInvalid.selector);
        verifier.verifyHybrid(alice, messageHash, cV, cR, cS, oVMalleated, oR, oSMalleated);
    }

    function test_verifyHybridRevertsOnCrossChainOrCrossContractReplay() public {
        vm.prank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        bytes32 messageHash = keccak256("cross-domain-replay");
        (uint8 cV, bytes32 cR, bytes32 cS) = vm.sign(CLASSICAL_PK, messageHash);
        bytes32 attestationHash = verifier.computeAttestationHash(alice, messageHash, commitment);
        (uint8 oV, bytes32 oR, bytes32 oS) = vm.sign(ORACLE_PK, attestationHash);

        // Cross-contract replay against a second PQCVerifier deployment with the same oracle.
        PQCVerifier otherVerifier = new PQCVerifier(oracle);
        vm.prank(alice);
        otherVerifier.registerAccount(alice, classicalSigner, commitment);

        vm.expectRevert(PQCVerifier.OracleAttestationInvalid.selector);
        otherVerifier.verifyHybrid(alice, messageHash, cV, cR, cS, oV, oR, oS);

        // Cross-chain replay on the same verifier after a chain ID change (e.g. hard fork).
        vm.chainId(999);
        vm.expectRevert(PQCVerifier.OracleAttestationInvalid.selector);
        verifier.verifyHybrid(alice, messageHash, cV, cR, cS, oV, oR, oS);
    }

    function test_verifyHybridRevertsOnCrossAccountAttestationReplay() public {
        address bob = address(0x2222);

        vm.prank(alice);
        verifier.registerAccount(alice, classicalSigner, commitment);

        // Bob registers with the same classicalSigner and ML-DSA commitment.
        vm.prank(bob);
        verifier.registerAccount(bob, classicalSigner, commitment);

        bytes32 messageHash = keccak256("cross-account-replay");
        (uint8 cV, bytes32 cR, bytes32 cS) = vm.sign(CLASSICAL_PK, messageHash);

        // Oracle signs an attestation bound specifically to Alice.
        bytes32 aliceAttestationHash = verifier.computeAttestationHash(alice, messageHash, commitment);
        (uint8 oV, bytes32 oR, bytes32 oS) = vm.sign(ORACLE_PK, aliceAttestationHash);

        // Valid for Alice...
        assertTrue(verifier.verifyHybrid(alice, messageHash, cV, cR, cS, oV, oR, oS));

        // ...but replaying Alice's oracle attestation for Bob must revert.
        vm.expectRevert(PQCVerifier.OracleAttestationInvalid.selector);
        verifier.verifyHybrid(bob, messageHash, cV, cR, cS, oV, oR, oS);
    }
}
