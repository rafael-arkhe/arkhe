// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

interface IAlloPool {
    function allocate(address, uint256) external;
    function distribute(address, uint256) external;
    function availableBalance() external view returns (uint256);
}

/// @notice Schema canônico de atestado de deliberação plural (P-04),
///         alinhado byte-a-byte com `arkhe-reputation` e `arkhe-governance`.
struct PluralDeliberationAttestation {
    bytes32 proposalId;
    bytes32 policyDigest;
    uint16 bridgingScoreBps;
    uint16 groupCount;
    uint16 minGroupSupportBps;
    uint32 participantCount;
    uint32 dissentCount;
    bytes32 dissentLogHash;
    uint64 issuedAt;
    uint64 expiresAt;
}

/// @title IPluralDeliberationVerifier — interface verificadora de atestados P-04.
interface IPluralDeliberationVerifier {
    function attestationDigest(PluralDeliberationAttestation calldata attestation) external pure returns (bytes32);
    function signingDigest(PluralDeliberationAttestation calldata attestation) external view returns (bytes32);
    function verifyAttestation(PluralDeliberationAttestation calldata attestation, bytes calldata signature)
        external
        view
        returns (bool);
}

/// @title IDataCoalitionTreasury — interface da tesouraria comunitária de Data Coalitions (P-06).
interface IDataCoalitionTreasury {
    event LicenseApproved(
        bytes32 indexed proposalId,
        bytes32 indexed datasetId,
        address indexed licensee,
        bytes32 policyDigest,
        bytes32 dissentLogHash,
        uint16 bridgingScoreBps,
        uint16 groupCount,
        uint32 dissentCount
    );
    event TreasuryReleased(
        bytes32 indexed proposalId, address indexed treasuryRecipient, uint256 amount, bytes32 attestationDigest
    );
    event PolicyDigestUpdated(bytes32 indexed oldPolicyDigest, bytes32 indexed newPolicyDigest);
    event AttesterUpdated(address indexed oldAttester, address indexed newAttester);
    event ThresholdsUpdated(uint16 minBridgingScoreBps, uint16 minGroupCount, uint16 minGroupSupportBps);
    event LicenseRevoked(bytes32 indexed proposalId, address indexed revokedBy, string reason);

    function computeProposalId(
        bytes32 datasetId,
        address licensee,
        address treasuryRecipient,
        uint256 releaseAmount,
        bytes32 proposalSalt
    ) external pure returns (bytes32);

    function approveLicenseAndRelease(
        bytes32 datasetId,
        address licensee,
        address treasuryRecipient,
        uint256 releaseAmount,
        bytes32 proposalSalt,
        PluralDeliberationAttestation calldata attestation,
        bytes calldata signature
    ) external;

    function licenseStatus(bytes32 proposalId)
        external
        view
        returns (
            bool approved,
            bool revoked,
            address licensee,
            uint256 releasedAmount,
            bytes32 dissentLogHash,
            uint16 bridgingScoreBps
        );
}

/// @title DataCoalitionTreasury — licenciamento comunitário de dados agregados e tesouraria coletiva (P-06).
/// @notice Toda aprovação de contrato de licenciamento e liberação de tesouraria exige um
///         atestado criptográfico de deliberação plural (`P-04`) válido, assinado pelo `attester`
///         autorizado, vinculado ao `activePolicyDigest`, com *bridging* entre grupos divergentes
///         e hash explícito do registro de dissenso (`dissentLogHash != bytes32(0)`).
contract DataCoalitionTreasury is AccessControl, ReentrancyGuard, IPluralDeliberationVerifier, IDataCoalitionTreasury {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    bytes32 public constant ATTESTATION_DOMAIN = keccak256("ARKHE:P04:PLURAL_DELIBERATION:v1");
    bytes32 public constant PROPOSAL_DOMAIN = keccak256("ARKHE:P06:DATA_COALITION_PROPOSAL:v1");
    uint16 public constant BPS_SCALE = 10_000;
    uint16 public constant FLOOR_MIN_BRIDGING_SCORE_BPS = 5_000;
    uint16 public constant FLOOR_MIN_GROUP_COUNT = 2;
    uint16 public constant FLOOR_MIN_GROUP_SUPPORT_BPS = 3_000;

    IAlloPool public immutable pool;
    address public attester;
    bytes32 public activePolicyDigest;
    uint16 public minBridgingScoreBps;
    uint16 public minGroupCount;
    uint16 public minGroupSupportBps;

    struct LicenseRecord {
        bytes32 datasetId;
        address licensee;
        address treasuryRecipient;
        uint256 releasedAmount;
        bytes32 policyDigest;
        bytes32 dissentLogHash;
        bytes32 attestationDigest;
        uint16 bridgingScoreBps;
        uint16 groupCount;
        uint32 dissentCount;
        bool approved;
        bool revoked;
    }

    mapping(bytes32 => bool) public usedAttestations;
    mapping(bytes32 => LicenseRecord) public licenses;

    constructor(
        address _pool,
        address _attester,
        bytes32 _activePolicyDigest,
        uint16 _minBridgingScoreBps,
        uint16 _minGroupCount,
        uint16 _minGroupSupportBps
    ) {
        require(_pool != address(0), "FAIL_CLOSED: zero pool");
        require(_attester != address(0), "FAIL_CLOSED: zero attester");
        require(_activePolicyDigest != bytes32(0), "FAIL_CLOSED: zero policy digest");
        require(
            _minBridgingScoreBps >= FLOOR_MIN_BRIDGING_SCORE_BPS && _minBridgingScoreBps <= BPS_SCALE,
            "FAIL_CLOSED: invalid bridging threshold"
        );
        require(_minGroupCount >= FLOOR_MIN_GROUP_COUNT, "FAIL_CLOSED: minGroupCount < 2");
        require(
            _minGroupSupportBps >= FLOOR_MIN_GROUP_SUPPORT_BPS && _minGroupSupportBps <= BPS_SCALE,
            "FAIL_CLOSED: invalid group support floor"
        );

        pool = IAlloPool(_pool);
        attester = _attester;
        activePolicyDigest = _activePolicyDigest;
        minBridgingScoreBps = _minBridgingScoreBps;
        minGroupCount = _minGroupCount;
        minGroupSupportBps = _minGroupSupportBps;
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }

    /// @notice Computa o digest canônico `keccak256(abi.encode(...))` idêntico a `arkhe-reputation` e `arkhe-governance`.
    function attestationDigest(PluralDeliberationAttestation calldata attestation)
        public
        pure
        override
        returns (bytes32)
    {
        return keccak256(
            abi.encode(
                ATTESTATION_DOMAIN,
                attestation.proposalId,
                attestation.policyDigest,
                attestation.bridgingScoreBps,
                attestation.groupCount,
                attestation.minGroupSupportBps,
                attestation.participantCount,
                attestation.dissentCount,
                attestation.dissentLogHash,
                attestation.issuedAt,
                attestation.expiresAt
            )
        );
    }

    /// @notice Vincula o digest canônico ao contrato e `chainid` atuais (proteção anti-replay cross-chain).
    function signingDigest(PluralDeliberationAttestation calldata attestation) public view override returns (bytes32) {
        bytes32 canonical = attestationDigest(attestation);
        bytes32 scoped = keccak256(abi.encode(canonical, address(this), block.chainid));
        return scoped.toEthSignedMessageHash();
    }

    /// @notice Verifica em modo leitura se o atestado `P-04` e a assinatura satisfazem todos os requisitos fail-closed.
    function verifyAttestation(PluralDeliberationAttestation calldata attestation, bytes calldata signature)
        external
        view
        override
        returns (bool)
    {
        if (attestation.proposalId == bytes32(0)) return false;
        if (attestation.policyDigest != activePolicyDigest) return false;
        if (attestation.dissentLogHash == bytes32(0)) return false;
        if (attestation.bridgingScoreBps > BPS_SCALE || attestation.minGroupSupportBps > BPS_SCALE) return false;
        if (attestation.groupCount < minGroupCount) return false;
        if (attestation.bridgingScoreBps < minBridgingScoreBps) return false;
        if (attestation.minGroupSupportBps < minGroupSupportBps) return false;
        if (attestation.participantCount == 0) return false;
        if (attestation.issuedAt == 0 || attestation.expiresAt <= attestation.issuedAt) return false;
        if (block.timestamp < attestation.issuedAt || block.timestamp > attestation.expiresAt) return false;

        bytes32 digest = attestationDigest(attestation);
        if (usedAttestations[digest]) return false;

        (address recovered, ECDSA.RecoverError err,) = signingDigest(attestation).tryRecover(signature);
        return err == ECDSA.RecoverError.NoError && recovered == attester;
    }

    /// @notice Deriva deterministicamente o `proposalId` a partir dos parâmetros econômicos e do salt.
    function computeProposalId(
        bytes32 datasetId,
        address licensee,
        address treasuryRecipient,
        uint256 releaseAmount,
        bytes32 proposalSalt
    ) public pure override returns (bytes32) {
        return keccak256(
            abi.encode(PROPOSAL_DOMAIN, datasetId, licensee, treasuryRecipient, releaseAmount, proposalSalt)
        );
    }

    /// @notice Aprova contrato de licenciamento comunitário e libera tesouraria mediante atestado `P-04` válido.
    function approveLicenseAndRelease(
        bytes32 datasetId,
        address licensee,
        address treasuryRecipient,
        uint256 releaseAmount,
        bytes32 proposalSalt,
        PluralDeliberationAttestation calldata attestation,
        bytes calldata signature
    ) external override nonReentrant {
        require(datasetId != bytes32(0), "FAIL_CLOSED: zero dataset");
        require(licensee != address(0), "FAIL_CLOSED: zero licensee");
        require(treasuryRecipient != address(0), "FAIL_CLOSED: zero recipient");
        require(releaseAmount > 0, "FAIL_CLOSED: zero amount");
        require(attestation.proposalId != bytes32(0), "FAIL_CLOSED: zero proposal");
        bytes32 expectedProposalId =
            computeProposalId(datasetId, licensee, treasuryRecipient, releaseAmount, proposalSalt);
        require(attestation.proposalId == expectedProposalId, "FAIL_CLOSED: proposal preimage mismatch");
        require(!licenses[attestation.proposalId].approved, "FAIL_CLOSED: proposal already approved");
        require(attestation.policyDigest == activePolicyDigest, "FAIL_CLOSED: policy digest mismatch");
        require(attestation.dissentLogHash != bytes32(0), "FAIL_CLOSED: missing dissent log hash");
        require(
            attestation.bridgingScoreBps <= BPS_SCALE && attestation.minGroupSupportBps <= BPS_SCALE,
            "FAIL_CLOSED: bps out of range"
        );
        require(attestation.groupCount >= minGroupCount, "FAIL_CLOSED: insufficient opinion groups");
        require(attestation.bridgingScoreBps >= minBridgingScoreBps, "FAIL_CLOSED: polarized deliberation");
        require(attestation.minGroupSupportBps >= minGroupSupportBps, "FAIL_CLOSED: group support below floor");
        require(attestation.participantCount > 0, "FAIL_CLOSED: zero participants");
        require(
            attestation.issuedAt > 0 && attestation.expiresAt > attestation.issuedAt,
            "FAIL_CLOSED: invalid attestation window"
        );
        require(
            block.timestamp >= attestation.issuedAt && block.timestamp <= attestation.expiresAt,
            "FAIL_CLOSED: attestation expired or future"
        );

        bytes32 digest = attestationDigest(attestation);
        require(!usedAttestations[digest], "FAIL_CLOSED: attestation already used");

        address signer = signingDigest(attestation).recover(signature);
        require(signer == attester, "FAIL_CLOSED: invalid attester signature");
        require(releaseAmount <= pool.availableBalance(), "FAIL_CLOSED: pool underfunded");

        // Checks-Effects-Interactions
        usedAttestations[digest] = true;
        licenses[attestation.proposalId] = LicenseRecord({
            datasetId: datasetId,
            licensee: licensee,
            treasuryRecipient: treasuryRecipient,
            releasedAmount: releaseAmount,
            policyDigest: attestation.policyDigest,
            dissentLogHash: attestation.dissentLogHash,
            attestationDigest: digest,
            bridgingScoreBps: attestation.bridgingScoreBps,
            groupCount: attestation.groupCount,
            dissentCount: attestation.dissentCount,
            approved: true,
            revoked: false
        });

        pool.allocate(treasuryRecipient, releaseAmount);
        pool.distribute(treasuryRecipient, releaseAmount);

        emit LicenseApproved(
            attestation.proposalId,
            datasetId,
            licensee,
            attestation.policyDigest,
            attestation.dissentLogHash,
            attestation.bridgingScoreBps,
            attestation.groupCount,
            attestation.dissentCount
        );
        emit TreasuryReleased(attestation.proposalId, treasuryRecipient, releaseAmount, digest);
    }

    function setAttester(address newAttester) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(newAttester != address(0), "FAIL_CLOSED: zero attester");
        emit AttesterUpdated(attester, newAttester);
        attester = newAttester;
    }

    function setActivePolicyDigest(bytes32 newPolicyDigest) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(newPolicyDigest != bytes32(0), "FAIL_CLOSED: zero policy digest");
        emit PolicyDigestUpdated(activePolicyDigest, newPolicyDigest);
        activePolicyDigest = newPolicyDigest;
    }

    function setThresholds(uint16 newMinBridgingScoreBps, uint16 newMinGroupCount, uint16 newMinGroupSupportBps)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        require(
            newMinBridgingScoreBps >= FLOOR_MIN_BRIDGING_SCORE_BPS && newMinBridgingScoreBps <= BPS_SCALE,
            "FAIL_CLOSED: invalid bridging threshold"
        );
        require(newMinGroupCount >= FLOOR_MIN_GROUP_COUNT, "FAIL_CLOSED: minGroupCount < 2");
        require(
            newMinGroupSupportBps >= FLOOR_MIN_GROUP_SUPPORT_BPS && newMinGroupSupportBps <= BPS_SCALE,
            "FAIL_CLOSED: invalid group support floor"
        );
        minBridgingScoreBps = newMinBridgingScoreBps;
        minGroupCount = newMinGroupCount;
        minGroupSupportBps = newMinGroupSupportBps;
        emit ThresholdsUpdated(newMinBridgingScoreBps, newMinGroupCount, newMinGroupSupportBps);
    }

    function revokeLicense(bytes32 proposalId, string calldata reason) external onlyRole(DEFAULT_ADMIN_ROLE) {
        LicenseRecord storage rec = licenses[proposalId];
        require(rec.approved, "FAIL_CLOSED: unknown license");
        require(!rec.revoked, "FAIL_CLOSED: already revoked");
        rec.revoked = true;
        emit LicenseRevoked(proposalId, msg.sender, reason);
    }

    function licenseStatus(bytes32 proposalId)
        external
        view
        override
        returns (
            bool approved,
            bool revoked,
            address licensee,
            uint256 releasedAmount,
            bytes32 dissentLogHash,
            uint16 bridgingScoreBps
        )
    {
        LicenseRecord storage rec = licenses[proposalId];
        return (rec.approved, rec.revoked, rec.licensee, rec.releasedAmount, rec.dissentLogHash, rec.bridgingScoreBps);
    }
}
