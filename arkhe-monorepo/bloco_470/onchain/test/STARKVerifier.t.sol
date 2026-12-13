// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.24;

import {STARKVerifier} from "../contracts/verifiers/STARKVerifier.sol";

interface Vm {
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function expectRevert(bytes calldata revertData) external;
}

interface ISTARKVerifier {
    function verify(bytes calldata proof, bytes calldata publicInputs) external pure returns (bool);
}

/// @notice Simula um verificador gerado pelo stone-cli que rejeita provas forjadas/vazias.
contract MockGeneratedSTARKVerifier is ISTARKVerifier {
    bytes32 private constant EXPECTED_PROOF_HASH = keccak256(hex"deadbeef");
    bytes32 private constant EXPECTED_INPUTS_HASH = keccak256(hex"cafebabe");

    function verify(bytes calldata proof, bytes calldata publicInputs)
        external
        pure
        override
        returns (bool)
    {
        if (proof.length == 0) {
            return false;
        }
        return keccak256(proof) == EXPECTED_PROOF_HASH && keccak256(publicInputs) == EXPECTED_INPUTS_HASH;
    }
}

/// @notice Simula um verificador fail-open (comportamento vulnerável anterior).
contract MockFailOpenSTARKVerifier is ISTARKVerifier {
    function verify(bytes calldata proof, bytes calldata)
        external
        pure
        override
        returns (bool)
    {
        return proof.length > 0;
    }
}

/// @notice Simula um verificador que expõe IS_PLACEHOLDER = true sem reverter no construtor.
contract MockFlaggedPlaceholderVerifier is ISTARKVerifier {
    bool public constant IS_PLACEHOLDER = true;

    function verify(bytes calldata, bytes calldata)
        external
        pure
        override
        returns (bool)
    {
        return false;
    }
}

/// @notice Simula um verificador gerado que reverte em provas inválidas (fail-closed).
contract MockRevertingGeneratedVerifier is ISTARKVerifier {
    function verify(bytes calldata, bytes calldata)
        external
        pure
        override
        returns (bool)
    {
        revert("invalid STARK proof");
    }
}

/// @notice Espelha a validação de implantação de DeploySTARKVerifier sem depender de forge-std.
contract DeploymentGuardHarness {
    function validateVerifier(address verifier) external view {
        (bool hasPlaceholderFlag, bytes memory flagData) = verifier.staticcall(
            abi.encodeWithSignature("IS_PLACEHOLDER()")
        );
        if (hasPlaceholderFlag && flagData.length >= 32 && abi.decode(flagData, (bool))) {
            revert("DeploySTARKVerifier: refusing to deploy placeholder STARKVerifier");
        }

        try ISTARKVerifier(verifier).verify(hex"01", hex"") returns (bool forgedSingleByteAccepted) {
            require(!forgedSingleByteAccepted, "DeploySTARKVerifier: verifier accepted forged proof");
        } catch {
            // Reverter em prova inválida/forjada é comportamento fail-closed aceitável.
        }

        try ISTARKVerifier(verifier).verify(hex"", hex"") returns (bool emptyProofAccepted) {
            require(!emptyProofAccepted, "DeploySTARKVerifier: verifier accepted empty proof");
        } catch {
            // Reverter em prova vazia é comportamento fail-closed aceitável.
        }
    }
}

contract STARKVerifierTest {
    Vm private constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);
    address private constant ETCHED_PLACEHOLDER = address(0x470001);

    DeploymentGuardHarness private guard;

    function setUp() public {
        guard = new DeploymentGuardHarness();
    }

    function testPlaceholderConstructorReverts() public {
        vm.expectRevert(bytes("STARKVerifier: uninitialized placeholder"));
        new STARKVerifier();
    }

    function testPlaceholderVerifySingleByteProofReverts() public {
        bytes memory runtime = type(STARKVerifier).runtimeCode;
        require(runtime.length > 0, "placeholder runtime bytecode unexpectedly empty");
        vm.etch(ETCHED_PLACEHOLDER, runtime);

        vm.expectRevert(bytes("STARKVerifier: uninitialized placeholder"));
        STARKVerifier(ETCHED_PLACEHOLDER).verify(hex"01", hex"");
    }

    function testPlaceholderVerifyEmptyProofReverts() public {
        bytes memory runtime = type(STARKVerifier).runtimeCode;
        require(runtime.length > 0, "placeholder runtime bytecode unexpectedly empty");
        vm.etch(ETCHED_PLACEHOLDER, runtime);

        vm.expectRevert(bytes("STARKVerifier: uninitialized placeholder"));
        STARKVerifier(ETCHED_PLACEHOLDER).verify(hex"", hex"");
    }

    function testPlaceholderFlagIsTrue() public {
        bytes memory runtime = type(STARKVerifier).runtimeCode;
        require(runtime.length > 0, "placeholder runtime bytecode unexpectedly empty");
        vm.etch(ETCHED_PLACEHOLDER, runtime);

        require(STARKVerifier(ETCHED_PLACEHOLDER).IS_PLACEHOLDER(), "IS_PLACEHOLDER must be true");
    }

    function testGeneratedVerifierRejectsForgedAndEmptyProofs() public {
        MockGeneratedSTARKVerifier verifier = new MockGeneratedSTARKVerifier();

        require(!verifier.verify(hex"01", hex""), "forged single-byte proof must be rejected");
        require(!verifier.verify(hex"", hex""), "empty proof must be rejected");
        require(!verifier.verify(hex"deadbeef", hex"00"), "wrong public inputs must be rejected");
        require(verifier.verify(hex"deadbeef", hex"cafebabe"), "valid proof must be accepted");
    }

    function testDeploymentGuardRejectsFailOpenVerifier() public {
        MockFailOpenSTARKVerifier failOpen = new MockFailOpenSTARKVerifier();

        vm.expectRevert(bytes("DeploySTARKVerifier: verifier accepted forged proof"));
        guard.validateVerifier(address(failOpen));
    }

    function testDeploymentGuardRejectsFlaggedPlaceholder() public {
        MockFlaggedPlaceholderVerifier flagged = new MockFlaggedPlaceholderVerifier();

        vm.expectRevert(bytes("DeploySTARKVerifier: refusing to deploy placeholder STARKVerifier"));
        guard.validateVerifier(address(flagged));
    }

    function testDeploymentGuardAcceptsFailClosedGeneratedVerifiers() public {
        MockGeneratedSTARKVerifier returningFalse = new MockGeneratedSTARKVerifier();
        MockRevertingGeneratedVerifier reverting = new MockRevertingGeneratedVerifier();

        guard.validateVerifier(address(returningFalse));
        guard.validateVerifier(address(reverting));
    }
}
