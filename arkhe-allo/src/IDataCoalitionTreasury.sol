// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Schema canônico de atestado de deliberação plural (P-04),
///         alinhado byte-a-byte com `arkhe-reputation` e `arkhe-governance`.
struct PluralDeliberationAttestation {
    bytes32 proposalId;
    bytes32 policyDigest;
    bytes32 executionDigest;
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

/// @title IDataCoalitionTreasury — interface unificada da tesouraria comunitária de Data Coalitions (P-06).
/// @notice Consolida em uma única fonte de verdade:
///         1. Aprovação de licenciamento comunitário e liberação de tesouraria condicionadas a
///            atestado criptográfico ECDSA `PluralDeliberationAttestation` (`P-04`), sem oráculo cego;
///         2. Registro de datasets comunitários e revogação de consentimento fail-closed;
///         3. Distribuição proporcional de royalties com conservação exata (`sum(shares) == netRevenue`).
interface IDataCoalitionTreasury {
    // -------------------------------------------------------------------------
    // Structs
    // -------------------------------------------------------------------------
    struct Dataset {
        bytes32 contentHash;
        bytes32 datasetCommitment;
        address registrar;
        uint256 totalWeight;
        uint256 contributorCount;
        uint256 revokedConsentCount;
        bool exists;
    }

    // -------------------------------------------------------------------------
    // Eventos
    // -------------------------------------------------------------------------
    event DatasetRegistered(
        bytes32 indexed datasetId,
        bytes32 indexed contentHash,
        address indexed registrar,
        uint256 contributorCount,
        uint256 totalWeight
    );
    event ConsentRevoked(bytes32 indexed datasetId, address indexed contributor, uint256 revokedCount);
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
    event RoyaltyDistributed(
        bytes32 indexed proposalId,
        bytes32 indexed datasetId,
        uint256 grossRevenue,
        uint256 protocolFee,
        uint256 netRevenue,
        uint256 distributedSum
    );
    event ProtocolFeeUpdated(uint16 oldFeeBps, uint16 newFeeBps, address communityReserve);
    event PolicyDigestUpdated(bytes32 indexed oldPolicyDigest, bytes32 indexed newPolicyDigest);
    event AttesterUpdated(address indexed oldAttester, address indexed newAttester);
    event ThresholdsUpdated(uint16 minBridgingScoreBps, uint16 minGroupCount, uint16 minGroupSupportBps);
    event LicenseRevoked(bytes32 indexed proposalId, address indexed revokedBy, string reason);

    // -------------------------------------------------------------------------
    // Roles
    // -------------------------------------------------------------------------
    function DATASET_REGISTRAR_ROLE() external view returns (bytes32);

    // -------------------------------------------------------------------------
    // Funções de governança comunitária e tesouraria (P-06)
    // -------------------------------------------------------------------------
    function computeExecutionDigest(
        bytes32 datasetId,
        address licensee,
        address treasuryRecipient,
        uint256 releaseAmount
    ) external pure returns (bytes32);

    function computeCoalitionExecutionDigest(
        bytes32 datasetId,
        bytes32 datasetCommitment,
        address licensee,
        address treasuryRecipient,
        uint256 releaseAmount
    ) external pure returns (bytes32);

    function computeDatasetId(
        bytes32 contentHash,
        address[] calldata contributors,
        uint256[] calldata weights,
        bytes32 salt
    ) external pure returns (bytes32);

    function registerDataset(
        bytes32 contentHash,
        address[] calldata contributors,
        uint256[] calldata weights,
        bytes32 salt
    ) external returns (bytes32 datasetId);

    function revokeConsent(bytes32 datasetId) external;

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

    function approveCoalitionLicense(
        bytes32 datasetId,
        address licensee,
        uint256 minRoyalty,
        bytes32 proposalSalt,
        PluralDeliberationAttestation calldata attestation,
        bytes calldata signature
    ) external;

    function distributeRoyalty(bytes32 proposalId) external payable;

    function setProtocolFee(uint16 newFeeBps, address newCommunityReserve) external;

    function revokeLicense(bytes32 proposalId, string calldata reason) external;

    // -------------------------------------------------------------------------
    // Consultas (view)
    // -------------------------------------------------------------------------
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

    function licenseRoyaltyInfo(bytes32 proposalId)
        external
        view
        returns (bytes32 datasetId, uint256 minRoyalty, uint256 totalRoyaltyPaid);

    function datasetView(bytes32 datasetId)
        external
        view
        returns (
            bytes32 contentHash,
            address registrar,
            uint256 totalWeight,
            uint256 contributorCount,
            uint256 revokedConsentCount,
            bool exists
        );

    function isDatasetConsentActive(bytes32 datasetId) external view returns (bool);

    function getDatasetContributors(bytes32 datasetId) external view returns (address[] memory);
}
