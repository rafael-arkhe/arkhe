// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

import "forge-std/Test.sol";
import "../src/FederatedIdentityVerifier.sol";

contract FederatedIdentityVerifierTest is Test {
    uint256 internal constant ORACLE_PK = 0xA11CE;
    uint256 internal constant ATTACKER_PK = 0xBAD;
    uint256 internal constant SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

    address internal oracle;
    address internal smartAccount;
    address internal entryPoint;
    address internal easContract;
    address internal attester;
    address internal recipient;
    address internal attacker;
    bytes32 internal didHash;

    FederatedIdentityVerifier internal verifier;

    function setUp() public {
        oracle = vm.addr(ORACLE_PK);
        smartAccount = address(0x1111);
        entryPoint = address(0x5FF137D4b0FDCD49DcA30c7CF57E578a026d2789);
        easContract = address(0x4200000000000000000000000000000000000021);
        attester = address(0x4444);
        recipient = address(0x5555);
        attacker = vm.addr(ATTACKER_PK);
        didHash = keccak256("did:arkhe:fixture-01");

        verifier = new FederatedIdentityVerifier(oracle);
    }

    function test_constructorRevertsOnZeroOracle() public {
        vm.expectRevert(FederatedIdentityVerifier.InvalidAddress.selector);
        new FederatedIdentityVerifier(address(0));
    }

    function test_registerAndVerifyErc4337BindingSucceeds() public {
        uint256 expiresAt = block.timestamp + 1 days;
        bytes32 digest =
            verifier.computeErc4337BindingDigest(didHash, smartAccount, entryPoint, 1, 2, 1 hours, expiresAt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ORACLE_PK, digest);

        verifier.registerErc4337Binding(didHash, smartAccount, entryPoint, 1, 2, 2, 1 hours, expiresAt, v, r, s);
        assertTrue(verifier.verifyErc4337Binding(smartAccount));

        vm.warp(expiresAt);
        assertFalse(verifier.verifyErc4337Binding(smartAccount));
    }

    function test_registerErc4337RevertsOnWeakRecoveryTimelock() public {
        uint256 expiresAt = block.timestamp + 1 days;
        bytes32 digest =
            verifier.computeErc4337BindingDigest(didHash, smartAccount, entryPoint, 1, 2, 59 minutes, expiresAt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ORACLE_PK, digest);

        vm.expectRevert(FederatedIdentityVerifier.InvalidRecoveryPolicy.selector);
        verifier.registerErc4337Binding(didHash, smartAccount, entryPoint, 1, 2, 2, 59 minutes, expiresAt, v, r, s);
    }

    function test_registerErc4337RevertsOnNonMonotonicNonce() public {
        uint256 expiresAt = block.timestamp + 1 days;
        bytes32 digest =
            verifier.computeErc4337BindingDigest(didHash, smartAccount, entryPoint, 1, 2, 1 hours, expiresAt);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ORACLE_PK, digest);

        verifier.registerErc4337Binding(didHash, smartAccount, entryPoint, 1, 2, 2, 1 hours, expiresAt, v, r, s);

        vm.expectRevert(FederatedIdentityVerifier.NonceNotMonotonic.selector);
        verifier.registerErc4337Binding(didHash, smartAccount, entryPoint, 1, 2, 2, 1 hours, expiresAt, v, r, s);
    }

    function test_verifyAndRevokeEasAttestationSucceeds() public {
        bytes32 uid = keccak256("eas-uid-1");
        bytes32 schemaUid = keccak256("eas-schema-1");
        bytes32 dataHash = keccak256("eas-data-1");
        uint256 issuedAt = block.timestamp;
        uint256 expirationTime = block.timestamp + 7 days;

        bytes32 digest = verifier.computeEasAttestationDigest(
            uid, schemaUid, easContract, attester, recipient, didHash, dataHash, issuedAt, expirationTime
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ORACLE_PK, digest);

        verifier.verifyAndRecordEasAttestation(
            uid, schemaUid, easContract, attester, recipient, didHash, dataHash, issuedAt, expirationTime, true, v, r, s
        );
        assertTrue(verifier.isEasAttestationValid(uid));

        vm.prank(attester);
        verifier.revokeEasAttestation(uid);
        assertFalse(verifier.isEasAttestationValid(uid));
    }

    function test_easAttestationRevertsOnSelfAttestation() public {
        bytes32 uid = keccak256("eas-uid-self");
        bytes32 schemaUid = keccak256("eas-schema-1");
        bytes32 dataHash = keccak256("eas-data-1");
        uint256 issuedAt = block.timestamp;
        uint256 expirationTime = block.timestamp + 7 days;

        bytes32 digest = verifier.computeEasAttestationDigest(
            uid, schemaUid, easContract, attester, attester, didHash, dataHash, issuedAt, expirationTime
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ORACLE_PK, digest);

        vm.expectRevert(FederatedIdentityVerifier.SelfAttestationForbidden.selector);
        verifier.verifyAndRecordEasAttestation(
            uid, schemaUid, easContract, attester, attester, didHash, dataHash, issuedAt, expirationTime, true, v, r, s
        );
    }

    function test_easAttestationRejectsMalleableHighSSignature() public {
        bytes32 uid = keccak256("eas-uid-malleable");
        bytes32 schemaUid = keccak256("eas-schema-1");
        bytes32 dataHash = keccak256("eas-data-1");
        uint256 issuedAt = block.timestamp;
        uint256 expirationTime = block.timestamp + 7 days;

        bytes32 digest = verifier.computeEasAttestationDigest(
            uid, schemaUid, easContract, attester, recipient, didHash, dataHash, issuedAt, expirationTime
        );
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(ORACLE_PK, digest);

        uint8 flippedV = v == 27 ? 28 : 27;
        bytes32 highS = bytes32(SECP256K1_N - uint256(s));

        vm.expectRevert(FederatedIdentityVerifier.OracleSignatureInvalid.selector);
        verifier.verifyAndRecordEasAttestation(
            uid,
            schemaUid,
            easContract,
            attester,
            recipient,
            didHash,
            dataHash,
            issuedAt,
            expirationTime,
            true,
            flippedV,
            r,
            highS
        );
    }
}
