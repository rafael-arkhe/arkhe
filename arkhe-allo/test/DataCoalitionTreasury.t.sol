// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AlloPool} from "../src/AlloPool.sol";
import {
    DataCoalitionTreasury,
    IDataCoalitionTreasury,
    PluralDeliberationAttestation
} from "../src/DataCoalitionTreasury.sol";

interface Vm {
    function addr(uint256 privateKey) external returns (address);
    function sign(uint256 privateKey, bytes32 digest) external returns (uint8 v, bytes32 r, bytes32 s);
    function deal(address, uint256) external;
    function prank(address) external;
    function warp(uint256) external;
    function expectRevert() external;
    function expectRevert(bytes calldata) external;
    function expectEmit(bool, bool, bool, bool) external;
}

contract DataCoalitionTreasuryTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    uint256 constant ATTESTER_PK = 0xA11CE01;
    uint256 constant ROGUE_PK = 0xBAD01;

    address attester;
    address constant LICENSEE = address(0x11CE);
    address constant TREASURY_RECIPIENT = address(0xC0A1);
    address constant ATTACKER = address(0xBADBEEF);
    address constant ALICE = address(0xA11CE);
    address constant BOB = address(0xB0B);
    address constant CAROL = address(0xCA201);
    address constant RESERVE = address(0x2E5E27E);
    bytes32 constant POLICY_DIGEST =
        bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222));
    bytes32 constant DATASET_ID = keccak256("dataset:clinico-comunitario-v1");
    bytes32 constant DATASET_SALT = keccak256("dataset:coalicao-unificada-salt-v1");
    bytes32 constant PROPOSAL_SALT = keccak256("COALITION-LIC-001-SALT");
    bytes32 constant DISSENT_HASH =
        bytes32(uint256(0x3333333333333333333333333333333333333333333333333333333333333333));

    AlloPool pool;
    DataCoalitionTreasury treasury;

    function setUp() public {
        vm.warp(1_700_000_100);
        attester = vm.addr(ATTESTER_PK);
        pool = new AlloPool(address(this));
        treasury = new DataCoalitionTreasury(address(pool), attester, POLICY_DIGEST, 6_000, 2, 5_000);
        pool.setStrategy(address(treasury));
        vm.deal(address(this), 200 ether);
        pool.deposit{value: 100 ether}();
    }

    function _req(bool cond, string memory msg_) internal pure {
        require(cond, msg_);
    }

    function _validAttestation(uint256 releaseAmount) internal view returns (PluralDeliberationAttestation memory) {
        bytes32 proposalId =
            treasury.computeProposalId(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, releaseAmount, PROPOSAL_SALT);
        return PluralDeliberationAttestation({
            proposalId: proposalId,
            policyDigest: POLICY_DIGEST,
            executionDigest: treasury.computeExecutionDigest(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, releaseAmount),
            bridgingScoreBps: 7_500,
            groupCount: 2,
            minGroupSupportBps: 7_500,
            participantCount: 8,
            dissentCount: 2,
            dissentLogHash: DISSENT_HASH,
            issuedAt: 1_700_000_000,
            expiresAt: 1_700_086_400
        });
    }

    function _validAttestationFor(
        bytes32 datasetId,
        address licensee,
        address recipient,
        uint256 amount,
        bytes32 proposalSalt
    ) internal view returns (PluralDeliberationAttestation memory) {
        return PluralDeliberationAttestation({
            proposalId: treasury.computeProposalId(datasetId, licensee, recipient, amount, proposalSalt),
            policyDigest: POLICY_DIGEST,
            executionDigest: treasury.computeExecutionDigest(datasetId, licensee, recipient, amount),
            bridgingScoreBps: 7_500,
            groupCount: 2,
            minGroupSupportBps: 7_500,
            participantCount: 8,
            dissentCount: 2,
            dissentLogHash: DISSENT_HASH,
            issuedAt: 1_700_000_000,
            expiresAt: 1_700_086_400
        });
    }

    function _sign(uint256 pk, PluralDeliberationAttestation memory att) internal returns (bytes memory) {
        bytes32 digest = treasury.signingDigest(att);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    /// Fluxo E2E feliz: atestado P-04 com bridging inter-grupos e hash explícito de dissenso aprova licença e libera tesouraria.
    function testBridgedAttestationWithDissentApprovesAndReleasesTreasury() public {
        PluralDeliberationAttestation memory att = _validAttestation(25 ether);
        bytes memory sig = _sign(ATTESTER_PK, att);

        _req(treasury.verifyAttestation(att, sig), "valid P-04 attestation must verify");

        vm.expectEmit(true, true, true, true);
        emit IDataCoalitionTreasury.LicenseApproved(
            att.proposalId, DATASET_ID, LICENSEE, POLICY_DIGEST, DISSENT_HASH, 7_500, 2, 2
        );
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 25 ether, PROPOSAL_SALT, att, sig);

        _req(TREASURY_RECIPIENT.balance == 25 ether, "treasury recipient not paid");
        _req(pool.availableBalance() == 75 ether, "pool balance mismatch");

        (
            bool approved,
            bool revoked,
            address licensee,
            uint256 releasedAmount,
            bytes32 dissentLogHash,
            uint16 bridgingScoreBps
        ) = treasury.licenseStatus(att.proposalId);
        _req(approved && !revoked, "license status wrong");
        _req(licensee == LICENSEE, "licensee mismatch");
        _req(releasedAmount == 25 ether, "releasedAmount mismatch");
        _req(dissentLogHash == DISSENT_HASH, "dissentLogHash not persisted");
        _req(bridgingScoreBps == 7_500, "bridgingScoreBps not persisted");
    }

    /// Guardrail #1: adulteração de destinatário, valor, licenciado, dataset ou salt DEVE falhar fechado.
    function testTamperedRecipientOrAmountReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(25 ether);
        bytes memory sig = _sign(ATTESTER_PK, att);

        _req(treasury.verifyAttestation(att, sig), "valid P-04 attestation must verify");

        address attacker = address(0xBAD);

        vm.expectRevert(bytes("FAIL_CLOSED: proposal preimage mismatch"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, attacker, 25 ether, PROPOSAL_SALT, att, sig);

        vm.expectRevert(bytes("FAIL_CLOSED: proposal preimage mismatch"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 50 ether, PROPOSAL_SALT, att, sig);

        vm.expectRevert(bytes("FAIL_CLOSED: proposal preimage mismatch"));
        treasury.approveLicenseAndRelease(DATASET_ID, attacker, TREASURY_RECIPIENT, 25 ether, PROPOSAL_SALT, att, sig);

        vm.expectRevert(bytes("FAIL_CLOSED: proposal preimage mismatch"));
        treasury.approveLicenseAndRelease(
            keccak256("dataset:adulterado"), LICENSEE, TREASURY_RECIPIENT, 25 ether, PROPOSAL_SALT, att, sig
        );

        vm.expectRevert(bytes("FAIL_CLOSED: proposal preimage mismatch"));
        treasury.approveLicenseAndRelease(
            DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 25 ether, keccak256("wrong-salt"), att, sig
        );

        _req(attacker.balance == 0, "tampered recipient received funds");
        _req(TREASURY_RECIPIENT.balance == 0, "tampered call released treasury");
        _req(pool.availableBalance() == 100 ether, "tampered call touched pool");
    }

    /// Guardrail #1: atestado P-04 polarizado (ausência de bridging entre grupos) DEVE falhar fechado.
    function testPolarizedAttestationWithoutBridgingReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(25 ether);
        att.bridgingScoreBps = 0;
        att.minGroupSupportBps = 0;
        bytes memory sig = _sign(ATTESTER_PK, att);

        _req(!treasury.verifyAttestation(att, sig), "polarized attestation must fail verifyAttestation");

        vm.expectRevert(bytes("FAIL_CLOSED: polarized deliberation"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 25 ether, PROPOSAL_SALT, att, sig);

        _req(TREASURY_RECIPIENT.balance == 0, "polarized vote released treasury");
        _req(pool.availableBalance() == 100 ether, "polarized vote touched pool");
    }

    /// Guardrail #1: omissão do hash do registro de dissenso (`bytes32(0)`) DEVE falhar fechado.
    function testMissingDissentLogHashReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(25 ether);
        att.dissentLogHash = bytes32(0);
        bytes memory sig = _sign(ATTESTER_PK, att);

        _req(!treasury.verifyAttestation(att, sig), "missing dissent hash must fail verifyAttestation");

        vm.expectRevert(bytes("FAIL_CLOSED: missing dissent log hash"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 25 ether, PROPOSAL_SALT, att, sig);

        _req(TREASURY_RECIPIENT.balance == 0, "missing dissent hash released treasury");
        _req(pool.availableBalance() == 100 ether, "missing dissent hash touched pool");
    }

    function testSingleGroupEchoChamberReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(10 ether);
        att.groupCount = 1;
        bytes memory sig = _sign(ATTESTER_PK, att);

        vm.expectRevert(bytes("FAIL_CLOSED: insufficient opinion groups"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, PROPOSAL_SALT, att, sig);
    }

    function testGroupSupportBelowFloorReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(10 ether);
        att.bridgingScoreBps = 6_200;
        att.minGroupSupportBps = 4_000; // abaixo do piso de 5_000 bps
        bytes memory sig = _sign(ATTESTER_PK, att);

        vm.expectRevert(bytes("FAIL_CLOSED: group support below floor"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, PROPOSAL_SALT, att, sig);
    }

    function testPolicyDigestMismatchReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(10 ether);
        att.policyDigest = keccak256("wrong-policy");
        bytes memory sig = _sign(ATTESTER_PK, att);

        vm.expectRevert(bytes("FAIL_CLOSED: policy digest mismatch"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, PROPOSAL_SALT, att, sig);
    }

    function testInvalidSignatureAndReplayReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(10 ether);
        bytes memory rogueSig = _sign(ROGUE_PK, att);

        vm.expectRevert(bytes("FAIL_CLOSED: invalid attester signature"));
        treasury.approveLicenseAndRelease(
            DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, PROPOSAL_SALT, att, rogueSig
        );

        bytes memory validSig = _sign(ATTESTER_PK, att);
        treasury.approveLicenseAndRelease(
            DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, PROPOSAL_SALT, att, validSig
        );

        vm.expectRevert(bytes("FAIL_CLOSED: proposal already approved"));
        treasury.approveLicenseAndRelease(
            DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, PROPOSAL_SALT, att, validSig
        );
    }

    function testExpiredAndFutureAttestationReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(10 ether);
        bytes memory sig = _sign(ATTESTER_PK, att);

        vm.warp(att.expiresAt + 1);
        vm.expectRevert(bytes("FAIL_CLOSED: attestation expired or future"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, PROPOSAL_SALT, att, sig);

        vm.warp(att.issuedAt - 1);
        vm.expectRevert(bytes("FAIL_CLOSED: attestation expired or future"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, PROPOSAL_SALT, att, sig);
    }

    function testAdminThresholdsCannotDropBelowFailClosedFloors() public {
        vm.expectRevert(bytes("FAIL_CLOSED: invalid bridging threshold"));
        treasury.setThresholds(4_999, 2, 5_000);

        vm.expectRevert(bytes("FAIL_CLOSED: minGroupCount < 2"));
        treasury.setThresholds(6_000, 1, 5_000);

        vm.expectRevert(bytes("FAIL_CLOSED: invalid group support floor"));
        treasury.setThresholds(6_000, 2, 2_999);
    }

    /// Guardrail #1: adulterar `executionDigest` (forjado, divergente ou nulo) DEVE falhar fechado (anti-front-running v2).
    function testTamperedExecutionDigestReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(25 ether);
        bytes memory sig = _sign(ATTESTER_PK, att);

        // 1. Atacante altera `proposalId` e `executionDigest` para casar com os parâmetros adulterados sem nova assinatura do attester:
        //    falha na assinatura porque `executionDigest` integra o `attestationDigest` assinado.
        PluralDeliberationAttestation memory forged = _validAttestation(25 ether);
        forged.proposalId = treasury.computeProposalId(DATASET_ID, LICENSEE, ATTACKER, 100 ether, PROPOSAL_SALT);
        forged.executionDigest = treasury.computeExecutionDigest(DATASET_ID, LICENSEE, ATTACKER, 100 ether);
        vm.expectRevert(bytes("FAIL_CLOSED: invalid attester signature"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, ATTACKER, 100 ether, PROPOSAL_SALT, forged, sig);

        // 2. Atestado assinado pelo attester com `proposalId` compatível, mas `executionDigest` divergente, falha fechado.
        PluralDeliberationAttestation memory mismatched = _validAttestation(25 ether);
        mismatched.executionDigest = treasury.computeExecutionDigest(DATASET_ID, LICENSEE, ATTACKER, 25 ether);
        bytes memory mismatchedSig = _sign(ATTESTER_PK, mismatched);
        vm.expectRevert(bytes("FAIL_CLOSED: execution digest mismatch"));
        treasury.approveLicenseAndRelease(
            DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 25 ether, PROPOSAL_SALT, mismatched, mismatchedSig
        );

        // 3. `executionDigest` nulo (`bytes32(0)`) falha fechado em `verifyAttestation` e `approveLicenseAndRelease`.
        PluralDeliberationAttestation memory zeroed = _validAttestation(25 ether);
        zeroed.executionDigest = bytes32(0);
        bytes memory zeroSig = _sign(ATTESTER_PK, zeroed);
        _req(!treasury.verifyAttestation(zeroed, zeroSig), "zero executionDigest must fail verifyAttestation");
        vm.expectRevert(bytes("FAIL_CLOSED: zero execution digest"));
        treasury.approveLicenseAndRelease(
            DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 25 ether, PROPOSAL_SALT, zeroed, zeroSig
        );

        _req(ATTACKER.balance == 0, "attacker drained funds");
        _req(TREASURY_RECIPIENT.balance == 0, "tampered call released treasury");
        _req(pool.availableBalance() == 100 ether, "tampered call touched pool");
    }

    /// Paridade criptográfica cross-camada: digest canônico idêntico ao vetor de ouro em Rust (`arkhe-reputation` e `arkhe-governance`).
    function testCanonicalDigestMatchesRustGoldenVector() public view {
        PluralDeliberationAttestation memory att = PluralDeliberationAttestation({
            proposalId: bytes32(uint256(0x1111111111111111111111111111111111111111111111111111111111111111)),
            policyDigest: bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222)),
            executionDigest: bytes32(uint256(0x4444444444444444444444444444444444444444444444444444444444444444)),
            bridgingScoreBps: 7_500,
            groupCount: 3,
            minGroupSupportBps: 6_500,
            participantCount: 12,
            dissentCount: 2,
            dissentLogHash: bytes32(uint256(0x3333333333333333333333333333333333333333333333333333333333333333)),
            issuedAt: 1_700_000_000,
            expiresAt: 1_700_086_400
        });
        bytes32 digest = treasury.attestationDigest(att);
        bytes32 expected = 0x0929a2da8e9527184d6bdab31e46346009f0c9720ef7f2f4bccfe7f17c83e909;
        _req(digest == expected, "canonical digest mismatch with Rust emitter");
    }

    function _registerDefaultCoalitionDataset(bytes32 salt) internal returns (bytes32) {
        address[] memory contributors = new address[](3);
        contributors[0] = ALICE;
        contributors[1] = BOB;
        contributors[2] = CAROL;

        uint256[] memory weights = new uint256[](3);
        weights[0] = 50;
        weights[1] = 30;
        weights[2] = 20;

        return treasury.registerDataset(keccak256("content:dataset-comunitario-v1"), contributors, weights, salt);
    }

    function _assertRoyaltyDistributionConserves100Percent(bytes32 coalitionDataset, bytes32 coalitionProposalId)
        internal
    {
        treasury.setProtocolFee(500, RESERVE);
        uint256 poolBefore = pool.availableBalance();
        uint256 grossRevenue = 1 ether + 7 wei;

        {
            uint256 expectedFee = (grossRevenue * 500) / 10_000;
            uint256 aliceBefore = ALICE.balance;
            uint256 bobBefore = BOB.balance;
            uint256 carolBefore = CAROL.balance;
            uint256 reserveBefore = RESERVE.balance;

            vm.prank(LICENSEE);
            treasury.distributeRoyalty{value: grossRevenue}(coalitionProposalId);

            uint256 aliceShare = ALICE.balance - aliceBefore;
            uint256 bobShare = BOB.balance - bobBefore;
            uint256 carolShare = CAROL.balance - carolBefore;
            uint256 reserveFee = RESERVE.balance - reserveBefore;

            _req(reserveFee == expectedFee, "taxa da reserva comunitaria incorreta");
            _req(
                aliceShare + bobShare + carolShare == grossRevenue - expectedFee,
                "conservacao violada: sum(shares) != netRevenue"
            );
            _req(
                aliceShare + bobShare + carolShare + reserveFee == grossRevenue,
                "conservacao global violada: wei retido"
            );
            _req(aliceShare > bobShare && bobShare > carolShare, "proporcionalidade dos pesos violada");
        }

        _req(pool.availableBalance() == poolBefore, "nenhum wei de royalty deve ficar retido no pool");
        (bytes32 dsId, uint256 minRoyalty, uint256 totalPaid) = treasury.licenseRoyaltyInfo(coalitionProposalId);
        _req(dsId == coalitionDataset && minRoyalty == 1 ether && totalPaid == grossRevenue, "royalty info incorreto");
    }

    /// Guardrail #1 combinado (P-04 + P-06):
    /// Verifica aprovação de licença comunitária por atestado ECDSA P-04 (sem oráculo cego),
    /// conservação exata de 100% do split proporcional de royalties (`sum(shares) == netRevenue`)
    /// sobre valor indivisível + taxa comunitária, e bloqueio fail-closed por revogação de consentimento.
    function testCombinedEcdsaP04ApprovalProportionalRoyaltyConservationAndConsentRevocation() public {
        bytes32 coalitionDataset = _registerDefaultCoalitionDataset(DATASET_SALT);
        bytes32 coalitionProposalId =
            treasury.computeProposalId(coalitionDataset, LICENSEE, address(0), 1 ether, PROPOSAL_SALT);
        _req(treasury.isDatasetConsentActive(coalitionDataset), "consentimento deve iniciar ativo");

        // Tentativa de distribuir royalties antes de atestado ECDSA P-04 deve reverter.
        vm.deal(LICENSEE, 20 ether);
        vm.prank(LICENSEE);
        vm.expectRevert(bytes("FAIL_CLOSED: license not approved"));
        treasury.distributeRoyalty{value: 1 ether}(coalitionProposalId);

        // Atestado polarizado (bridgingScoreBps = 0) ou assinatura inválida não aprova licença de royalties.
        {
            PluralDeliberationAttestation memory polarized =
                _validAttestationFor(coalitionDataset, LICENSEE, address(0), 1 ether, PROPOSAL_SALT);
            polarized.bridgingScoreBps = 0;
            bytes memory polarizedSig = _sign(ATTESTER_PK, polarized);
            vm.expectRevert(bytes("FAIL_CLOSED: polarized deliberation"));
            treasury.approveCoalitionLicense(
                coalitionDataset, LICENSEE, 1 ether, PROPOSAL_SALT, polarized, polarizedSig
            );

            PluralDeliberationAttestation memory att =
                _validAttestationFor(coalitionDataset, LICENSEE, address(0), 1 ether, PROPOSAL_SALT);
            bytes memory rogueSig = _sign(ROGUE_PK, att);
            vm.expectRevert(bytes("FAIL_CLOSED: invalid attester signature"));
            treasury.approveCoalitionLicense(coalitionDataset, LICENSEE, 1 ether, PROPOSAL_SALT, att, rogueSig);

            // Adulteração de minRoyalty ou proposalSalt falha fechado por divergência de pré-imagem de proposalId.
            bytes memory validSig = _sign(ATTESTER_PK, att);
            vm.expectRevert(bytes("FAIL_CLOSED: proposal preimage mismatch"));
            treasury.approveCoalitionLicense(coalitionDataset, LICENSEE, 1 wei, PROPOSAL_SALT, att, validSig);

            vm.expectRevert(bytes("FAIL_CLOSED: proposal preimage mismatch"));
            treasury.approveCoalitionLicense(
                coalitionDataset, LICENSEE, 1 ether, keccak256("wrong-salt"), att, validSig
            );

            // Atestado assinado pelo attester com proposalId válido mas executionDigest divergente falha fechado.
            PluralDeliberationAttestation memory badExec =
                _validAttestationFor(coalitionDataset, LICENSEE, address(0), 1 ether, PROPOSAL_SALT);
            badExec.executionDigest = treasury.computeExecutionDigest(coalitionDataset, LICENSEE, address(0), 1 wei);
            bytes memory badExecSig = _sign(ATTESTER_PK, badExec);
            vm.expectRevert(bytes("FAIL_CLOSED: execution digest mismatch"));
            treasury.approveCoalitionLicense(coalitionDataset, LICENSEE, 1 ether, PROPOSAL_SALT, badExec, badExecSig);

            // Atestado ECDSA P-04 válido aprova a licença comunitária preservando dissenso.
            treasury.approveCoalitionLicense(coalitionDataset, LICENSEE, 1 ether, PROPOSAL_SALT, att, validSig);
        }

        {
            (bool approved, bool revoked, address licensee,, bytes32 dissentHash, uint16 scoreBps) =
                treasury.licenseStatus(coalitionProposalId);
            _req(approved && !revoked && licensee == LICENSEE, "status da licenca comunitaria incorreto");
            _req(dissentHash == DISSENT_HASH && scoreBps == 7_500, "metadados P-04 nao persistidos");
        }

        // Distribuição com valor não divisível exato (1 ether + 7 wei) e taxa de 5% para reserva comunitária.
        _assertRoyaltyDistributionConserves100Percent(coalitionDataset, coalitionProposalId);

        // Revogação de consentimento por um contribuidor bloqueia novas distribuições e aprovações (fail-closed).
        vm.prank(address(0xBAD));
        vm.expectRevert(bytes("FAIL_CLOSED: not coalition member"));
        treasury.revokeConsent(coalitionDataset);

        vm.prank(CAROL);
        treasury.revokeConsent(coalitionDataset);
        _req(!treasury.isDatasetConsentActive(coalitionDataset), "consentimento deveria estar revogado");

        vm.prank(CAROL);
        vm.expectRevert(bytes("FAIL_CLOSED: consent already revoked"));
        treasury.revokeConsent(coalitionDataset);

        // Distribuição de royalties sobre dataset com consentimento revogado DEVE reverter.
        vm.prank(LICENSEE);
        vm.expectRevert(bytes("FAIL_CLOSED: dataset consent revoked"));
        treasury.distributeRoyalty{value: 1 ether}(coalitionProposalId);

        // Nova aprovação (tanto royalty quanto release) sobre dataset revogado DEVE reverter.
        bytes32 salt2 = keccak256("COALITION-LIC-002-SALT");
        PluralDeliberationAttestation memory att2 =
            _validAttestationFor(coalitionDataset, LICENSEE, address(0), 1 ether, salt2);
        bytes memory sig2 = _sign(ATTESTER_PK, att2);

        vm.expectRevert(bytes("FAIL_CLOSED: dataset consent revoked"));
        treasury.approveCoalitionLicense(coalitionDataset, LICENSEE, 1 ether, salt2, att2, sig2);

        bytes32 salt3 = keccak256("COALITION-LIC-003-SALT");
        PluralDeliberationAttestation memory att3 =
            _validAttestationFor(coalitionDataset, LICENSEE, TREASURY_RECIPIENT, 5 ether, salt3);
        bytes memory sig3 = _sign(ATTESTER_PK, att3);
        vm.expectRevert(bytes("FAIL_CLOSED: dataset consent revoked"));
        treasury.approveLicenseAndRelease(coalitionDataset, LICENSEE, TREASURY_RECIPIENT, 5 ether, salt3, att3, sig3);
    }

    /// Guardrail #1: front-running em `registerDataset` com `[ATTACKER]` gera `datasetId` distinto
    /// e não ocupa, impede nem sequestra a aprovação da licença e os royalties da coalizão legítima.
    function testFrontRunRegisterDatasetCannotHijackCanonicalDatasetId() public {
        bytes32 contentHash = keccak256("content:dataset-comunitario-v1");

        address[] memory legitimateContributors = new address[](3);
        legitimateContributors[0] = ALICE;
        legitimateContributors[1] = BOB;
        legitimateContributors[2] = CAROL;

        uint256[] memory legitimateWeights = new uint256[](3);
        legitimateWeights[0] = 50;
        legitimateWeights[1] = 30;
        legitimateWeights[2] = 20;

        bytes32 canonicalDatasetId =
            treasury.computeDatasetId(contentHash, legitimateContributors, legitimateWeights, DATASET_SALT);

        // 1. Atacante faz front-run com o mesmo contentHash e salt, mas substituindo contributors por [ATTACKER].
        address[] memory attackerContributors = new address[](1);
        attackerContributors[0] = ATTACKER;
        uint256[] memory attackerWeights = new uint256[](1);
        attackerWeights[0] = 100;

        vm.prank(ATTACKER);
        bytes32 attackerDatasetId =
            treasury.registerDataset(contentHash, attackerContributors, attackerWeights, DATASET_SALT);

        _req(attackerDatasetId != canonicalDatasetId, "front-run do atacante nao pode colidir com datasetId canonico");
        _req(!treasury.isDatasetConsentActive(canonicalDatasetId), "datasetId canonico nao deve estar ocupado");

        // 2. Coalizão legítima registra normalmente o dataset canônico e obtém exatamente canonicalDatasetId.
        vm.prank(ALICE);
        bytes32 registeredDatasetId =
            treasury.registerDataset(contentHash, legitimateContributors, legitimateWeights, DATASET_SALT);
        _req(registeredDatasetId == canonicalDatasetId, "datasetId derivado diverge do canonico");
        _req(treasury.isDatasetConsentActive(canonicalDatasetId), "dataset canonico deveria estar ativo");

        // 3. Atestado P-04 vinculado ao datasetId canônico não pode ser sequestrado para attackerDatasetId.
        PluralDeliberationAttestation memory att =
            _validAttestationFor(canonicalDatasetId, LICENSEE, address(0), 1 ether, PROPOSAL_SALT);
        bytes memory sig = _sign(ATTESTER_PK, att);

        vm.expectRevert(bytes("FAIL_CLOSED: proposal preimage mismatch"));
        treasury.approveCoalitionLicense(attackerDatasetId, LICENSEE, 1 ether, PROPOSAL_SALT, att, sig);

        // 4. Coalizão legítima aprova a licença e recebe 100% dos royalties sem qualquer desvio ao atacante.
        treasury.approveCoalitionLicense(canonicalDatasetId, LICENSEE, 1 ether, PROPOSAL_SALT, att, sig);

        uint256 aliceBefore = ALICE.balance;
        uint256 bobBefore = BOB.balance;
        uint256 carolBefore = CAROL.balance;
        uint256 attackerBefore = ATTACKER.balance;

        vm.deal(LICENSEE, 5 ether);
        vm.prank(LICENSEE);
        treasury.distributeRoyalty{value: 1 ether}(att.proposalId);

        _req(ALICE.balance - aliceBefore == 0.5 ether, "ALICE share incorreto");
        _req(BOB.balance - bobBefore == 0.3 ether, "BOB share incorreto");
        _req(CAROL.balance - carolBefore == 0.2 ether, "CAROL share incorreto");
        _req(ATTACKER.balance == attackerBefore, "atacante nao pode receber royalties");
    }

    function testRegisterDatasetAndProtocolFeeFailClosedValidation() public {
        address[] memory contributors = new address[](2);
        contributors[0] = address(0xA11CE);
        contributors[1] = address(0xA11CE); // duplicado
        uint256[] memory weights = new uint256[](2);
        weights[0] = 1;
        weights[1] = 1;

        vm.expectRevert(bytes("FAIL_CLOSED: duplicate contributor"));
        treasury.registerDataset(keccak256("hash"), contributors, weights, keccak256("ds-dup-salt"));

        bytes32 registered = _registerDefaultCoalitionDataset(keccak256("ds-unique-salt"));
        _req(treasury.isDatasetConsentActive(registered), "dataset valido deveria estar registrado");

        vm.expectRevert(bytes("FAIL_CLOSED: dataset already registered"));
        _registerDefaultCoalitionDataset(keccak256("ds-unique-salt"));

        vm.expectRevert(bytes("FAIL_CLOSED: invalid protocol fee"));
        treasury.setProtocolFee(1_001, address(0x2E5E27E));

        vm.expectRevert(bytes("FAIL_CLOSED: zero reserve"));
        treasury.setProtocolFee(500, address(0));
    }
}
