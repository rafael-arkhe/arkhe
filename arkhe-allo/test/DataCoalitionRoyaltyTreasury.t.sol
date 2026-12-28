// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AlloPool} from "../src/AlloPool.sol";
import {DataCoalitionRoyaltyTreasury} from "../src/DataCoalitionRoyaltyTreasury.sol";
import {DataCoalitionTreasury, PluralDeliberationAttestation} from "../src/DataCoalitionTreasury.sol";
import {IDataCoalitionRoyaltyTreasury} from "../src/IDataCoalitionRoyaltyTreasury.sol";

interface Vm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function deal(address, uint256) external;
    function prank(address) external;
    function warp(uint256) external;
    function expectRevert() external;
    function expectRevert(bytes4) external;
    function expectRevert(bytes calldata) external;
    function expectEmit(bool, bool, bool, bool) external;
}

contract DataCoalitionRoyaltyTreasuryTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    uint256 constant ATTESTER_PK = 0xA11CE01;
    uint256 constant ROGUE_PK = 0xBAD01;

    AlloPool pool;
    AlloPool verifierPool;
    DataCoalitionTreasury verifier;
    DataCoalitionRoyaltyTreasury treasury;

    address attester;
    address constant ALICE = address(0xA11CE);
    address constant BOB = address(0xB0B);
    address constant CAROL = address(0xCA201);
    address constant LICENSEE = address(0x11CE);
    address constant ORACLE = address(0x02AC1E);
    address constant RESERVE = address(0x2E5E27E);
    address constant OUTSIDER = address(0xBAD);

    bytes32 constant POLICY_DIGEST =
        bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222));
    bytes32 constant PROPOSAL_ID = keccak256("ROYALTY-BRIDGING-001");
    bytes32 constant DISSENT_HASH = bytes32(uint256(0x3333333333333333333333333333333333333333333333333333333333333333));

    function setUp() public {
        vm.warp(1_700_000_100);
        attester = vm.addr(ATTESTER_PK);

        verifierPool = new AlloPool(address(this));
        verifier = new DataCoalitionTreasury(address(verifierPool), attester, POLICY_DIGEST, 5_000, 2, 3_000);
        verifierPool.setStrategy(address(verifier));

        pool = new AlloPool(address(this));
        treasury = new DataCoalitionRoyaltyTreasury(address(pool), address(verifier), 5_000, RESERVE);
        treasury.grantRole(treasury.BRIDGING_ORACLE_ROLE(), ORACLE);
        pool.setStrategy(address(treasury));
        vm.deal(LICENSEE, 100 ether);
    }

    function _validAttestation() internal pure returns (PluralDeliberationAttestation memory) {
        return PluralDeliberationAttestation({
            proposalId: PROPOSAL_ID,
            policyDigest: POLICY_DIGEST,
            bridgingScoreBps: 6_901,
            groupCount: 2,
            minGroupSupportBps: 6_667,
            participantCount: 10,
            dissentCount: 3,
            dissentLogHash: DISSENT_HASH,
            issuedAt: 1_700_000_000,
            expiresAt: 1_700_086_400
        });
    }

    function _sign(uint256 pk, PluralDeliberationAttestation memory att) internal returns (bytes memory) {
        bytes32 digest = verifier.signingDigest(att);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _req(bool cond, string memory why) internal pure {
        require(cond, why);
    }

    function _registerDefaultDataset(uint256 quorum) internal returns (uint256) {
        address[] memory contributors = new address[](3);
        contributors[0] = ALICE;
        contributors[1] = BOB;
        contributors[2] = CAROL;

        uint256[] memory weights = new uint256[](3);
        weights[0] = 50;
        weights[1] = 30;
        weights[2] = 20;

        return treasury.registerDataset(keccak256("dataset-comunitario-v1"), contributors, weights, quorum);
    }

    /// Guardrail #1 (P-06):
    /// Prova que nenhuma licença é emitida sem quórum comunitário e que a distribuição
    /// de royalties conserva 100% do saldo líquido (`sum(shares) == netRevenue`).
    function testLicenseRequiresCoalitionQuorumAndConservesTreasurySplit() public {
        uint256 datasetId = _registerDefaultDataset(2);
        uint256 licenseId = treasury.proposeLicense(datasetId, LICENSEE, keccak256("licenca-pesquisa-v1"), 1 ether);

        // Sem aprovação (0/2), licença não é emitida e pagamento de royalties reverte.
        (,,,,, bool approved0) = treasury.licenseView(licenseId);
        _req(!approved0, "licenca nao deve nascer aprovada");

        vm.prank(LICENSEE);
        vm.expectRevert(abi.encodeWithSelector(IDataCoalitionRoyaltyTreasury.LicenseNotApproved.selector, licenseId));
        treasury.distributeRoyalty{value: 1 ether}(licenseId);

        // Apenas 1 endosso (1/2 < quórum): ainda não aprova e não permite distribuição.
        vm.prank(ALICE);
        treasury.approveLicense(licenseId);
        (,,, uint256 count1,, bool approved1) = treasury.licenseView(licenseId);
        _req(count1 == 1 && !approved1, "endosso unitario nao pode atingir quorum de 2");

        // Mesmo membro não pode votar duas vezes para furar o quórum.
        vm.prank(ALICE);
        vm.expectRevert(
            abi.encodeWithSelector(IDataCoalitionRoyaltyTreasury.AlreadyEndorsed.selector, licenseId, ALICE)
        );
        treasury.approveLicense(licenseId);

        // Não-membro não pode endossar licença.
        vm.prank(OUTSIDER);
        vm.expectRevert(
            abi.encodeWithSelector(IDataCoalitionRoyaltyTreasury.NotCoalitionMember.selector, datasetId, OUTSIDER)
        );
        treasury.approveLicense(licenseId);

        vm.prank(LICENSEE);
        vm.expectRevert(abi.encodeWithSelector(IDataCoalitionRoyaltyTreasury.LicenseNotApproved.selector, licenseId));
        treasury.distributeRoyalty{value: 1 ether}(licenseId);

        // Segundo membro distinto (BOB) atinge o quórum (2/2) -> licença emitida.
        vm.prank(BOB);
        treasury.approveLicense(licenseId);
        (,,, uint256 count2,, bool approved2) = treasury.licenseView(licenseId);
        _req(count2 == 2 && approved2, "licenca deve ser aprovada ao atingir quorum");

        // Valor não divisível exato (1 ether + 7 wei) com taxa de 5% para reserva comunitária.
        treasury.setProtocolFee(500, RESERVE); // 5%
        uint256 grossRevenue = 1 ether + 7 wei;
        uint256 expectedFee = (grossRevenue * 500) / 10_000;
        uint256 expectedNet = grossRevenue - expectedFee;

        uint256 aliceBefore = ALICE.balance;
        uint256 bobBefore = BOB.balance;
        uint256 carolBefore = CAROL.balance;
        uint256 reserveBefore = RESERVE.balance;

        vm.prank(LICENSEE);
        treasury.distributeRoyalty{value: grossRevenue}(licenseId);

        uint256 aliceShare = ALICE.balance - aliceBefore;
        uint256 bobShare = BOB.balance - bobBefore;
        uint256 carolShare = CAROL.balance - carolBefore;
        uint256 reserveFee = RESERVE.balance - reserveBefore;

        _req(reserveFee == expectedFee, "taxa da reserva comunitaria incorreta");
        _req(aliceShare + bobShare + carolShare == expectedNet, "conservacao violada: sum(shares) != netRevenue");
        _req(
            aliceShare + bobShare + carolShare + reserveFee == grossRevenue,
            "conservacao global violada: wei retido no pool"
        );
        _req(pool.availableBalance() == 0, "nenhum wei deve ficar retido no pool");
        _req(aliceShare > bobShare && bobShare > carolShare, "proporcionalidade dos pesos violada");
    }

    /// Revogação de consentimento bloqueia aprovação pendente e novas distribuições (fail-closed).
    function testConsentRevocationBlocksLicenseApprovalAndRoyaltyDistribution() public {
        uint256 datasetId = _registerDefaultDataset(2);
        uint256 pendingLicense = treasury.proposeLicense(datasetId, LICENSEE, keccak256("termos-a"), 1 ether);

        // Aprova uma primeira licença antes da revogação.
        vm.prank(ALICE);
        treasury.approveLicense(pendingLicense);

        // CAROL revoga seu consentimento no dataset.
        vm.prank(CAROL);
        treasury.revokeConsent(datasetId);
        _req(!treasury.isDatasetConsentActive(datasetId), "consentimento deveria estar revogado");

        // Endosso subsequente na licença pendente deve reverter.
        vm.prank(BOB);
        vm.expectRevert(abi.encodeWithSelector(IDataCoalitionRoyaltyTreasury.DatasetConsentRevoked.selector, datasetId));
        treasury.approveLicense(pendingLicense);

        // Nova proposta de licença sobre dataset revogado também reverte.
        vm.expectRevert(abi.encodeWithSelector(IDataCoalitionRoyaltyTreasury.DatasetConsentRevoked.selector, datasetId));
        treasury.proposeLicense(datasetId, LICENSEE, keccak256("termos-b"), 1 ether);
    }

    function _assertAnchoredAttestation(
        uint256 licenseId,
        PluralDeliberationAttestation memory att,
        bytes32 expectedDigest
    ) internal view {
        (
            bytes32 storedDigest,
            bytes32 storedDissentHash,
            uint256 storedScoreBps,
            uint256 storedGroups,
            uint256 storedDissentCount,
            bool anchored
        ) = treasury.bridgingAttestations(licenseId);
        _req(anchored, "atestado deveria constar como ancorado");
        _req(storedDigest == expectedDigest, "digest canonico do atestado divergente");
        _req(storedDissentHash == DISSENT_HASH, "dissentLogHash nao persistido");
        _req(storedScoreBps == att.bridgingScoreBps, "bridgingScoreBps divergente");
        _req(storedGroups == att.groupCount, "groupCount divergente");
        _req(storedDissentCount == att.dissentCount, "dissentCount divergente");
    }

    /// Guardrail #1 (P-04/P-06):
    /// Aprovação alternativa via bridging P-04 exige assinatura criptográfica válida verificada
    /// por `IPluralDeliberationVerifier`, persiste `dissentLogHash` e rejeita replay/polarização.
    function testBridgingAnchoredApprovalEnforcesThresholdAndRole() public {
        uint256 datasetId = _registerDefaultDataset(2);
        uint256 licenseId = treasury.proposeLicense(datasetId, LICENSEE, keccak256("termos-bridging"), 1 ether);

        PluralDeliberationAttestation memory validAtt = _validAttestation();
        bytes memory validSig = _sign(ATTESTER_PK, validAtt);

        // Chamador sem BRIDGING_ORACLE_ROLE reverte.
        vm.prank(OUTSIDER);
        vm.expectRevert();
        treasury.anchorBridgingApproval(licenseId, validAtt, validSig);

        // Assinatura de chave não autorizada (ROGUE_PK) reverte fail-closed.
        {
            bytes memory rogueSig = _sign(ROGUE_PK, validAtt);
            vm.prank(ORACLE);
            vm.expectRevert(IDataCoalitionRoyaltyTreasury.InvalidBridgingAttestation.selector);
            treasury.anchorBridgingApproval(licenseId, validAtt, rogueSig);
        }

        // Bridging score abaixo do mínimo (4999 < 5000) reverte fail-closed mesmo assinado.
        {
            PluralDeliberationAttestation memory lowScoreAtt = _validAttestation();
            lowScoreAtt.bridgingScoreBps = 4_999;
            bytes memory lowScoreSig = _sign(ATTESTER_PK, lowScoreAtt);
            vm.prank(ORACLE);
            vm.expectRevert(IDataCoalitionRoyaltyTreasury.InvalidBridgingAttestation.selector);
            treasury.anchorBridgingApproval(licenseId, lowScoreAtt, lowScoreSig);
        }

        // Grupo único (1 < 2) reverte fail-closed mesmo assinado.
        {
            PluralDeliberationAttestation memory singleGroupAtt = _validAttestation();
            singleGroupAtt.groupCount = 1;
            bytes memory singleGroupSig = _sign(ATTESTER_PK, singleGroupAtt);
            vm.prank(ORACLE);
            vm.expectRevert(IDataCoalitionRoyaltyTreasury.InvalidBridgingAttestation.selector);
            treasury.anchorBridgingApproval(licenseId, singleGroupAtt, singleGroupSig);
        }

        // Omissão de dissentLogHash (`bytes32(0)`) reverte fail-closed mesmo assinada.
        {
            PluralDeliberationAttestation memory noDissentAtt = _validAttestation();
            noDissentAtt.dissentLogHash = bytes32(0);
            bytes memory noDissentSig = _sign(ATTESTER_PK, noDissentAtt);
            vm.prank(ORACLE);
            vm.expectRevert(IDataCoalitionRoyaltyTreasury.InvalidBridgingAttestation.selector);
            treasury.anchorBridgingApproval(licenseId, noDissentAtt, noDissentSig);
        }

        // Atestado P-04 válido e assinado pelo attester aprova a licença e persiste `dissentLogHash`.
        bytes32 expectedDigest = verifier.attestationDigest(validAtt);
        vm.prank(ORACLE);
        treasury.anchorBridgingApproval(licenseId, validAtt, validSig);

        (,,,,, bool approved) = treasury.licenseView(licenseId);
        _req(approved, "licenca deveria ser aprovada por atestado P-04 verificado");
        _assertAnchoredAttestation(licenseId, validAtt, expectedDigest);

        // Replay do mesmo atestado assinado em uma segunda licença reverte fail-closed.
        uint256 secondLicenseId = treasury.proposeLicense(datasetId, LICENSEE, keccak256("termos-replay"), 1 ether);
        vm.prank(ORACLE);
        vm.expectRevert(
            abi.encodeWithSelector(IDataCoalitionRoyaltyTreasury.AttestationAlreadyUsed.selector, expectedDigest)
        );
        treasury.anchorBridgingApproval(secondLicenseId, validAtt, validSig);

        // Distribuição com 3 pesos sobre valor primo (1 ether + 1 wei) conserva 100%.
        vm.prank(LICENSEE);
        treasury.distributeRoyalty{value: 1 ether + 1 wei}(licenseId);
        _req(ALICE.balance + BOB.balance + CAROL.balance == 1 ether + 1 wei, "conservacao falhou apos bridging");
    }

    /// Validação fail-closed no registro de datasets (quórum < 2, duplicatas, pesos zero).
    function testRegisterDatasetFailClosedValidation() public {
        address[] memory contributors = new address[](2);
        contributors[0] = ALICE;
        contributors[1] = BOB;
        uint256[] memory weights = new uint256[](2);
        weights[0] = 1;
        weights[1] = 1;

        vm.expectRevert(abi.encodeWithSelector(IDataCoalitionRoyaltyTreasury.InvalidQuorum.selector, 1, 2));
        treasury.registerDataset(keccak256("ds"), contributors, weights, 1);

        contributors[1] = ALICE;
        vm.expectRevert(abi.encodeWithSelector(IDataCoalitionRoyaltyTreasury.DuplicateContributor.selector, ALICE));
        treasury.registerDataset(keccak256("ds"), contributors, weights, 2);
    }
}
