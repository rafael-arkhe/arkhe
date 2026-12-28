// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AlloPool} from "../src/AlloPool.sol";
import {DataCoalitionRoyaltyTreasury} from "../src/DataCoalitionRoyaltyTreasury.sol";
import {IDataCoalitionRoyaltyTreasury} from "../src/IDataCoalitionRoyaltyTreasury.sol";

interface Vm {
    function deal(address, uint256) external;
    function prank(address) external;
    function expectRevert() external;
    function expectRevert(bytes4) external;
    function expectRevert(bytes calldata) external;
    function expectEmit(bool, bool, bool, bool) external;
}

contract DataCoalitionRoyaltyTreasuryTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    AlloPool pool;
    DataCoalitionRoyaltyTreasury treasury;

    address constant ALICE = address(0xA11CE);
    address constant BOB = address(0xB0B);
    address constant CAROL = address(0xCA201);
    address constant LICENSEE = address(0x11CE);
    address constant ORACLE = address(0x02AC1E);
    address constant RESERVE = address(0x2E5E27E);
    address constant OUTSIDER = address(0xBAD);

    function setUp() public {
        pool = new AlloPool(address(this));
        treasury = new DataCoalitionRoyaltyTreasury(address(pool), 5_000, RESERVE);
        treasury.grantRole(treasury.BRIDGING_ORACLE_ROLE(), ORACLE);
        pool.setStrategy(address(treasury));
        vm.deal(LICENSEE, 100 ether);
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

    /// Aprovação alternativa via bridging P-04 off-chain ancorado exige oráculo autorizado e limiar válido.
    function testBridgingAnchoredApprovalEnforcesThresholdAndRole() public {
        uint256 datasetId = _registerDefaultDataset(2);
        uint256 licenseId = treasury.proposeLicense(datasetId, LICENSEE, keccak256("termos-bridging"), 1 ether);

        // Chamador sem BRIDGING_ORACLE_ROLE reverte.
        vm.prank(OUTSIDER);
        vm.expectRevert();
        treasury.anchorBridgingApproval(licenseId, keccak256("p04-outcome"), 6_500, 3, 1);

        // Bridging score abaixo do mínimo (4999 < 5000) ou grupo único (1 < 2) reverte fail-closed.
        vm.prank(ORACLE);
        vm.expectRevert(IDataCoalitionRoyaltyTreasury.InvalidBridgingAttestation.selector);
        treasury.anchorBridgingApproval(licenseId, keccak256("p04-outcome"), 4_999, 2, 1);

        vm.prank(ORACLE);
        vm.expectRevert(IDataCoalitionRoyaltyTreasury.InvalidBridgingAttestation.selector);
        treasury.anchorBridgingApproval(licenseId, keccak256("p04-outcome"), 8_000, 1, 0);

        // Atestação P-04 válida aprova a licença preservando contagem de grupos dissidentes.
        vm.prank(ORACLE);
        treasury.anchorBridgingApproval(licenseId, keccak256("p04-outcome-valido"), 6_667, 2, 2);

        (,,,,, bool approved) = treasury.licenseView(licenseId);
        _req(approved, "licenca deveria ser aprovada por bridging ancorado");

        // Distribuição com 3 pesos iguais sobre valor primo (1 ether + 1 wei) conserva 100%.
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
