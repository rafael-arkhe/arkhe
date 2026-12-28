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
    bytes32 constant POLICY_DIGEST =
        bytes32(uint256(0x2222222222222222222222222222222222222222222222222222222222222222));
    bytes32 constant DATASET_ID = keccak256("dataset:clinico-comunitario-v1");
    bytes32 constant PROPOSAL_ID = keccak256("COALITION-LIC-001");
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
        return PluralDeliberationAttestation({
            proposalId: PROPOSAL_ID,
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
            PROPOSAL_ID, DATASET_ID, LICENSEE, POLICY_DIGEST, DISSENT_HASH, 7_500, 2, 2
        );
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 25 ether, att, sig);

        _req(TREASURY_RECIPIENT.balance == 25 ether, "treasury recipient not paid");
        _req(pool.availableBalance() == 75 ether, "pool balance mismatch");

        (
            bool approved,
            bool revoked,
            address licensee,
            uint256 releasedAmount,
            bytes32 dissentLogHash,
            uint16 bridgingScoreBps
        ) = treasury.licenseStatus(PROPOSAL_ID);
        _req(approved && !revoked, "license status wrong");
        _req(licensee == LICENSEE, "licensee mismatch");
        _req(releasedAmount == 25 ether, "releasedAmount mismatch");
        _req(dissentLogHash == DISSENT_HASH, "dissentLogHash not persisted");
        _req(bridgingScoreBps == 7_500, "bridgingScoreBps not persisted");
    }

    /// Guardrail #1: atestado P-04 polarizado (ausência de bridging entre grupos) DEVE falhar fechado.
    function testPolarizedAttestationWithoutBridgingReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(25 ether);
        att.bridgingScoreBps = 0;
        att.minGroupSupportBps = 0;
        bytes memory sig = _sign(ATTESTER_PK, att);

        _req(!treasury.verifyAttestation(att, sig), "polarized attestation must fail verifyAttestation");

        vm.expectRevert(bytes("FAIL_CLOSED: polarized deliberation"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 25 ether, att, sig);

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
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 25 ether, att, sig);

        _req(TREASURY_RECIPIENT.balance == 0, "missing dissent hash released treasury");
        _req(pool.availableBalance() == 100 ether, "missing dissent hash touched pool");
    }

    function testSingleGroupEchoChamberReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(10 ether);
        att.groupCount = 1;
        bytes memory sig = _sign(ATTESTER_PK, att);

        vm.expectRevert(bytes("FAIL_CLOSED: insufficient opinion groups"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, att, sig);
    }

    function testGroupSupportBelowFloorReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(10 ether);
        att.bridgingScoreBps = 6_200;
        att.minGroupSupportBps = 4_000; // abaixo do piso de 5_000 bps
        bytes memory sig = _sign(ATTESTER_PK, att);

        vm.expectRevert(bytes("FAIL_CLOSED: group support below floor"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, att, sig);
    }

    function testPolicyDigestMismatchReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(10 ether);
        att.policyDigest = keccak256("wrong-policy");
        bytes memory sig = _sign(ATTESTER_PK, att);

        vm.expectRevert(bytes("FAIL_CLOSED: policy digest mismatch"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, att, sig);
    }

    function testInvalidSignatureAndReplayReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(10 ether);
        bytes memory rogueSig = _sign(ROGUE_PK, att);

        vm.expectRevert(bytes("FAIL_CLOSED: invalid attester signature"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, att, rogueSig);

        bytes memory validSig = _sign(ATTESTER_PK, att);
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, att, validSig);

        vm.expectRevert(bytes("FAIL_CLOSED: proposal already approved"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, att, validSig);
    }

    function testExpiredAndFutureAttestationReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(10 ether);
        bytes memory sig = _sign(ATTESTER_PK, att);

        vm.warp(att.expiresAt + 1);
        vm.expectRevert(bytes("FAIL_CLOSED: attestation expired or future"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, att, sig);

        vm.warp(att.issuedAt - 1);
        vm.expectRevert(bytes("FAIL_CLOSED: attestation expired or future"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 10 ether, att, sig);
    }

    function testAdminThresholdsCannotDropBelowFailClosedFloors() public {
        vm.expectRevert(bytes("FAIL_CLOSED: invalid bridging threshold"));
        treasury.setThresholds(4_999, 2, 5_000);

        vm.expectRevert(bytes("FAIL_CLOSED: minGroupCount < 2"));
        treasury.setThresholds(6_000, 1, 5_000);

        vm.expectRevert(bytes("FAIL_CLOSED: invalid group support floor"));
        treasury.setThresholds(6_000, 2, 2_999);
    }

    /// Guardrail #1: adulterar destinatário, valor, dataset, licenciado ou `executionDigest` DEVE falhar fechado (anti-front-running).
    function testTamperedRecipientOrAmountReverts() public {
        PluralDeliberationAttestation memory att = _validAttestation(25 ether);
        bytes memory sig = _sign(ATTESTER_PK, att);

        // 1. Front-running do destinatário da tesouraria para o atacante.
        vm.expectRevert(bytes("FAIL_CLOSED: execution digest mismatch"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, ATTACKER, 25 ether, att, sig);

        // 2. Front-running do valor liberado para drenar o AlloPool.
        vm.expectRevert(bytes("FAIL_CLOSED: execution digest mismatch"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 100 ether, att, sig);

        // 3. Adulteração de datasetId ou licensee.
        vm.expectRevert(bytes("FAIL_CLOSED: execution digest mismatch"));
        treasury.approveLicenseAndRelease(keccak256("dataset:outro"), LICENSEE, TREASURY_RECIPIENT, 25 ether, att, sig);

        vm.expectRevert(bytes("FAIL_CLOSED: execution digest mismatch"));
        treasury.approveLicenseAndRelease(DATASET_ID, ATTACKER, TREASURY_RECIPIENT, 25 ether, att, sig);

        // 4. Atacante altera `att.executionDigest` para casar com os parâmetros adulterados sem nova assinatura do attester:
        //    falha na assinatura porque `executionDigest` integra o `attestationDigest` assinado.
        PluralDeliberationAttestation memory forged = att;
        forged.executionDigest = treasury.computeExecutionDigest(DATASET_ID, LICENSEE, ATTACKER, 100 ether);
        vm.expectRevert(bytes("FAIL_CLOSED: invalid attester signature"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, ATTACKER, 100 ether, forged, sig);

        // 5. `executionDigest` nulo (`bytes32(0)`) falha fechado em `verifyAttestation` e `approveLicenseAndRelease`.
        PluralDeliberationAttestation memory zeroed = att;
        zeroed.executionDigest = bytes32(0);
        bytes memory zeroSig = _sign(ATTESTER_PK, zeroed);
        _req(!treasury.verifyAttestation(zeroed, zeroSig), "zero executionDigest must fail verifyAttestation");
        vm.expectRevert(bytes("FAIL_CLOSED: zero execution digest"));
        treasury.approveLicenseAndRelease(DATASET_ID, LICENSEE, TREASURY_RECIPIENT, 25 ether, zeroed, zeroSig);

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
}
