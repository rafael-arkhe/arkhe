// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.24;

import {Pairing, Groth16Verifier, GovernanceVerifier} from "../contracts/verifiers/Groth16Verifier.sol";

interface Vm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function expectRevert(bytes calldata) external;
}

/// @dev Subclasse de teste com chave de verificação BN254 conhecida para gerar
///      provas Groth16 matematicamente válidas sem alterar a lógica de verificação.
contract TestableGovernanceVerifier is GovernanceVerifier {
    // Gerador canônico G1 = (1, 2) da curva BN254 (alt_bn128)
    uint256 internal constant G1_X = 1;
    uint256 internal constant G1_Y = 2;

    // Gerador canônico G2 da curva BN254 na ordem EIP-197 (x_im, x_re, y_im, y_re)
    uint256 internal constant G2_X0 = 11559732032986387107991004021392285783925812861821192530917403151452391805634;
    uint256 internal constant G2_X1 = 10857046999023057135944570762232829481370756359578518086990519993285655852781;
    uint256 internal constant G2_Y0 = 4082367875863433681332203403145435568316851327593401208105741076214120093531;
    uint256 internal constant G2_Y1 = 8495653923123431417604973247489272438418190587263600148770280649306958101930;

    function verifyingKey() internal pure override returns (VerifyingKey memory vk) {
        vk.alpha1 = Pairing.G1Point(G1_X, G1_Y);
        vk.beta2 = Pairing.G2Point([G2_X0, G2_X1], [G2_Y0, G2_Y1]);
        vk.gamma2 = Pairing.G2Point([G2_X0, G2_X1], [G2_Y0, G2_Y1]);
        vk.delta2 = Pairing.G2Point([G2_X0, G2_X1], [G2_Y0, G2_Y1]);
        vk.ic = new Pairing.G1Point[](2);
        vk.ic[0] = Pairing.G1Point(G1_X, G1_Y);
        vk.ic[1] = Pairing.G1Point(G1_X, G1_Y);
    }
}

/// @title Testes de regressão do limite do corpo escalar BN254 em Groth16Verifier
contract Groth16VerifierTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    uint256 constant SNARK_SCALAR_FIELD = Pairing.SNARK_SCALAR_FIELD;
    uint256 constant BASE_FIELD_Q = Pairing.Q;
    bytes32 constant VERIFIED_TOPIC = keccak256("Verified(address,bool,uint256)");

    TestableGovernanceVerifier harness;
    GovernanceVerifier prodVerifier;

    function setUp() public {
        harness = new TestableGovernanceVerifier();
        prodVerifier = new GovernanceVerifier();
    }

    function _req(bool cond, string memory reason) internal pure {
        require(cond, reason);
    }

    /// @dev Constrói uma prova Groth16 válida para `phi` na chave de verificação de teste:
    ///      a = (3 + phi) * G1, b = G2, c = G1 satisfaz
    ///      e(a, b) * e(-(1 + phi)*G1, G2) * e(-G1, G2) * e(-G1, G2) == 1.
    function _validProofFor(uint256 phi)
        internal
        view
        returns (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c)
    {
        uint256 scalarA = addmod(3, phi, SNARK_SCALAR_FIELD);
        Pairing.G1Point memory aPoint = Pairing.scalar_mul(Pairing.G1Point(1, 2), scalarA);
        a = [aPoint.X, aPoint.Y];
        b = [
            [
                uint256(11559732032986387107991004021392285783925812861821192530917403151452391805634),
                uint256(10857046999023057135944570762232829481370756359578518086990519993285655852781)
            ],
            [
                uint256(4082367875863433681332203403145435568316851327593401208105741076214120093531),
                uint256(8495653923123431417604973247489272438418190587263600148770280649306958101930)
            ]
        ];
        c = [uint256(1), uint256(2)];
    }

    /// @dev Garante que provas válidas dentro do intervalo [0, 100] continuam sendo aceitas.
    function testAcceptsValidInRangeProofs() public {
        uint256[3] memory validPhis = [uint256(0), uint256(85), uint256(100)];
        for (uint256 i = 0; i < validPhis.length; i++) {
            uint256 phi = validPhis[i];
            (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _validProofFor(phi);

            _req(harness.verifyProof(a, b, c, [phi]), "verifyProof deveria aceitar prova valida");

            vm.recordLogs();
            bool govOk = harness.verifyGovernance(a, b, c, [phi]);
            Vm.Log[] memory logs = vm.getRecordedLogs();
            _req(govOk, "verifyGovernance deveria aceitar prova valida");
            _req(logs.length == 1 && logs[0].topics[0] == VERIFIED_TOPIC, "Verified deveria ser emitido");
            (bool emittedOk, uint256 emittedPhi) = abi.decode(logs[0].data, (bool, uint256));
            _req(emittedOk && emittedPhi == phi, "dados do evento Verified incorretos");

            bool thresholdOk = harness.verifyGovernanceWithThreshold(a, b, c, [phi], 85);
            if (phi >= 85) {
                _req(thresholdOk, "verifyGovernanceWithThreshold deveria aceitar phi >= threshold");
            } else {
                _req(!thresholdOk, "verifyGovernanceWithThreshold deveria rejeitar phi < threshold");
            }
        }
    }

    /// @dev Regressão: input[0] == SNARK_SCALAR_FIELD (alias de 0) deve ser rejeitado em todos os pontos de entrada.
    function testRejectsSnarkScalarFieldAliasOfZero() public {
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _validProofFor(0);
        uint256[1] memory aliased = [SNARK_SCALAR_FIELD];

        // Prova legítima para phi = 0 é válida, mas falha no threshold 85
        _req(harness.verifyProof(a, b, c, [uint256(0)]), "prova base para phi=0 deveria ser valida");
        _req(!harness.verifyGovernanceWithThreshold(a, b, c, [uint256(0)], 85), "phi=0 deve falhar no threshold 85");

        // Alias phi + r (SNARK_SCALAR_FIELD < Q) deve retornar false em todos os métodos
        _req(!harness.verifyProof(a, b, c, aliased), "verifyProof deve rejeitar SNARK_SCALAR_FIELD");

        vm.recordLogs();
        _req(!harness.verifyGovernance(a, b, c, aliased), "verifyGovernance deve rejeitar SNARK_SCALAR_FIELD");
        _req(vm.getRecordedLogs().length == 0, "verifyGovernance nao deve emitir Verified para entrada fora do limite");

        _req(
            !harness.verifyGovernanceWithThreshold(a, b, c, aliased, 85),
            "verifyGovernanceWithThreshold deve rejeitar SNARK_SCALAR_FIELD"
        );
    }

    /// @dev Regressão: input[0] == SNARK_SCALAR_FIELD + 1 (alias de 1) deve ser rejeitado.
    function testRejectsSnarkScalarFieldPlusOne() public {
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _validProofFor(1);
        uint256[1] memory aliased = [SNARK_SCALAR_FIELD + 1];

        _req(harness.verifyProof(a, b, c, [uint256(1)]), "prova base para phi=1 deveria ser valida");
        _req(!harness.verifyProof(a, b, c, aliased), "verifyProof deve rejeitar SNARK_SCALAR_FIELD + 1");

        vm.recordLogs();
        _req(!harness.verifyGovernance(a, b, c, aliased), "verifyGovernance deve rejeitar SNARK_SCALAR_FIELD + 1");
        _req(vm.getRecordedLogs().length == 0, "verifyGovernance nao deve emitir Verified para SNARK_SCALAR_FIELD + 1");

        _req(
            !harness.verifyGovernanceWithThreshold(a, b, c, aliased, 85),
            "verifyGovernanceWithThreshold deve rejeitar SNARK_SCALAR_FIELD + 1"
        );
    }

    /// @dev Regressão: input[0] == Pairing.Q - 1 (maior valor < Q, ainda >= r) deve ser rejeitado.
    function testRejectsBaseFieldMinusOne() public {
        uint256 reducedPhi = (BASE_FIELD_Q - 1) % SNARK_SCALAR_FIELD;
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _validProofFor(reducedPhi);
        uint256[1] memory aliased = [BASE_FIELD_Q - 1];

        _req(harness.verifyProof(a, b, c, [reducedPhi]), "prova base para (Q - 1) mod r deveria ser valida");
        _req(!harness.verifyProof(a, b, c, aliased), "verifyProof deve rejeitar Pairing.Q - 1");

        vm.recordLogs();
        _req(!harness.verifyGovernance(a, b, c, aliased), "verifyGovernance deve rejeitar Pairing.Q - 1");
        _req(vm.getRecordedLogs().length == 0, "verifyGovernance nao deve emitir Verified para Pairing.Q - 1");

        _req(
            !harness.verifyGovernanceWithThreshold(a, b, c, aliased, 85),
            "verifyGovernanceWithThreshold deve rejeitar Pairing.Q - 1"
        );
    }

    /// @dev Fronteira do corpo escalar: SNARK_SCALAR_FIELD - 1 é aceito por verifyProof, mas rejeitado por GovernanceVerifier.
    function testScalarFieldUpperBoundary() public {
        uint256 maxScalar = SNARK_SCALAR_FIELD - 1;
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _validProofFor(maxScalar);

        _req(harness.verifyProof(a, b, c, [maxScalar]), "verifyProof deve aceitar SNARK_SCALAR_FIELD - 1");

        vm.recordLogs();
        _req(!harness.verifyGovernance(a, b, c, [maxScalar]), "verifyGovernance deve rejeitar > 100");
        _req(vm.getRecordedLogs().length == 0, "verifyGovernance nao deve emitir Verified para > 100");
        _req(
            !harness.verifyGovernanceWithThreshold(a, b, c, [maxScalar], 85),
            "verifyGovernanceWithThreshold deve rejeitar > 100"
        );
    }

    /// @dev Fronteira percentual: input[0] == 101 é rejeitado em GovernanceVerifier sem emitir Verified.
    function testRejectsPercentageAbove100InGovernanceVerifier() public {
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _validProofFor(101);

        // Para Groth16 genérico, 101 < SNARK_SCALAR_FIELD é um escalar válido
        _req(harness.verifyProof(a, b, c, [uint256(101)]), "verifyProof deve aceitar escalar canonico 101");

        // GovernanceVerifier deve limitar phi <= 100
        vm.recordLogs();
        _req(!harness.verifyGovernance(a, b, c, [uint256(101)]), "verifyGovernance deve rejeitar phi == 101");
        _req(vm.getRecordedLogs().length == 0, "verifyGovernance nao deve emitir Verified para phi == 101");
        _req(
            !harness.verifyGovernanceWithThreshold(a, b, c, [uint256(101)], 85),
            "verifyGovernanceWithThreshold deve rejeitar phi == 101"
        );
    }

    /// @dev Garante que o requisito threshold <= 100 em verifyGovernanceWithThreshold é preservado.
    function testRevertsWhenThresholdExceeds100() public {
        (uint256[2] memory a, uint256[2][2] memory b, uint256[2] memory c) = _validProofFor(85);
        vm.expectRevert(bytes("Threshold must be <= 100"));
        harness.verifyGovernanceWithThreshold(a, b, c, [uint256(85)], 101);
    }

    /// @dev Verifica diretamente no contrato GovernanceVerifier não modificado que entradas >= r retornam false.
    function testProductionVerifierRejectsOutOfScalarFieldInputs() public {
        uint256[2] memory a = [uint256(1), uint256(2)];
        uint256[2][2] memory b = [
            [
                uint256(11559732032986387107991004021392285783925812861821192530917403151452391805634),
                uint256(10857046999023057135944570762232829481370756359578518086990519993285655852781)
            ],
            [
                uint256(4082367875863433681332203403145435568316851327593401208105741076214120093531),
                uint256(8495653923123431417604973247489272438418190587263600148770280649306958101930)
            ]
        ];
        uint256[2] memory c = [uint256(1), uint256(2)];

        uint256[3] memory invalidInputs = [SNARK_SCALAR_FIELD, SNARK_SCALAR_FIELD + 1, BASE_FIELD_Q - 1];
        for (uint256 i = 0; i < invalidInputs.length; i++) {
            uint256[1] memory inp = [invalidInputs[i]];
            _req(!prodVerifier.verifyProof(a, b, c, inp), "prodVerifier.verifyProof deve retornar false");
            _req(!prodVerifier.verifyGovernance(a, b, c, inp), "prodVerifier.verifyGovernance deve retornar false");
            _req(
                !prodVerifier.verifyGovernanceWithThreshold(a, b, c, inp, 85),
                "prodVerifier.verifyGovernanceWithThreshold deve retornar false"
            );
        }
    }
}
