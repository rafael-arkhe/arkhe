// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {PluralDeliberationAttestation} from "./DataCoalitionTreasury.sol";

/// @title IDataCoalitionRoyaltyTreasury — Interface canônica de Data Coalitions (Domínio 7 — P-06).
/// @notice Define eventos, structs e erros fail-closed para registro de datasets comunitários,
///         aprovação de licenças por quórum comunitário ou atestado criptográfico P-04 verificado
///         via `IPluralDeliberationVerifier`, revogação de consentimento e distribuição
///         proporcional com conservação exata (`sum(shares) == netRevenue`).
interface IDataCoalitionRoyaltyTreasury {
    // -------------------------------------------------------------------------
    // Erros customizados (fail-closed)
    // -------------------------------------------------------------------------
    error ZeroAddress();
    error EmptyContributors();
    error ContributorsLengthMismatch();
    error InvalidWeight();
    error DuplicateContributor(address contributor);
    error InvalidQuorum(uint256 quorum, uint256 contributorCount);
    error InvalidContentHash();
    error DatasetNotFound(uint256 datasetId);
    error NotCoalitionMember(uint256 datasetId, address account);
    error ConsentAlreadyRevoked(uint256 datasetId, address contributor);
    error DatasetConsentRevoked(uint256 datasetId);
    error InvalidMinRoyalty();
    error InvalidTermsHash();
    error LicenseNotFound(uint256 licenseId);
    error LicenseAlreadyApproved(uint256 licenseId);
    error AlreadyEndorsed(uint256 licenseId, address member);
    error LicenseNotApproved(uint256 licenseId);
    error UnauthorizedLicensee(uint256 licenseId, address caller);
    error InsufficientRoyalty(uint256 provided, uint256 required);
    error InvalidBridgingAttestation();
    error AttestationAlreadyUsed(bytes32 attestationHash);
    error InvalidProtocolFee(uint256 feeBps);
    error ConservationViolation(uint256 distributedSum, uint256 netRevenue);

    // -------------------------------------------------------------------------
    // Structs
    // -------------------------------------------------------------------------
    struct Dataset {
        bytes32 contentHash;
        address registrar;
        uint256 quorumThreshold;
        uint256 totalWeight;
        uint256 contributorCount;
        uint256 revokedConsentCount;
        bool exists;
    }

    struct BridgingAttestation {
        bytes32 attestationHash;
        bytes32 dissentLogHash;
        uint256 bridgingScoreBps;
        uint256 distinctGroups;
        uint256 dissentCount;
        bool anchored;
    }

    struct LicenseProposal {
        uint256 datasetId;
        address licensee;
        bytes32 termsHash;
        uint256 minRoyalty;
        uint256 approvalCount;
        uint256 totalRoyaltyPaid;
        bool approved;
        bool exists;
    }

    // -------------------------------------------------------------------------
    // Eventos
    // -------------------------------------------------------------------------
    event DatasetRegistered(
        uint256 indexed datasetId,
        bytes32 indexed contentHash,
        address indexed registrar,
        uint256 contributorCount,
        uint256 totalWeight,
        uint256 quorumThreshold
    );

    event ConsentRevoked(uint256 indexed datasetId, address indexed contributor, uint256 revokedCount);

    event LicenseProposed(
        uint256 indexed licenseId,
        uint256 indexed datasetId,
        address indexed licensee,
        bytes32 termsHash,
        uint256 minRoyalty
    );

    event LicenseEndorsed(uint256 indexed licenseId, address indexed member, uint256 approvalCount);

    event LicenseApproved(uint256 indexed licenseId, uint256 indexed datasetId, address indexed licensee);

    event LicenseBridgingAnchored(
        uint256 indexed licenseId,
        bytes32 indexed attestationHash,
        bytes32 indexed dissentLogHash,
        uint256 bridgingScoreBps,
        uint256 distinctGroups,
        uint256 dissentCount
    );

    event RoyaltyDistributed(
        uint256 indexed licenseId,
        uint256 indexed datasetId,
        uint256 grossRevenue,
        uint256 protocolFee,
        uint256 netRevenue,
        uint256 distributedSum
    );

    event ProtocolFeeUpdated(uint256 oldFeeBps, uint256 newFeeBps, address communityReserve);

    // -------------------------------------------------------------------------
    // Funções
    // -------------------------------------------------------------------------
    function registerDataset(
        bytes32 contentHash,
        address[] calldata contributors,
        uint256[] calldata weights,
        uint256 quorumThreshold
    ) external returns (uint256 datasetId);

    function revokeConsent(uint256 datasetId) external;

    function proposeLicense(uint256 datasetId, address licensee, bytes32 termsHash, uint256 minRoyalty)
        external
        returns (uint256 licenseId);

    function approveLicense(uint256 licenseId) external;

    function anchorBridgingApproval(
        uint256 licenseId,
        PluralDeliberationAttestation calldata attestation,
        bytes calldata signature
    ) external;

    function distributeRoyalty(uint256 licenseId) external payable;

    function setProtocolFee(uint256 newFeeBps, address newCommunityReserve) external;

    function datasetView(uint256 datasetId)
        external
        view
        returns (
            bytes32 contentHash,
            uint256 quorumThreshold,
            uint256 totalWeight,
            uint256 contributorCount,
            uint256 revokedConsentCount
        );

    function licenseView(uint256 licenseId)
        external
        view
        returns (
            uint256 datasetId,
            address licensee,
            uint256 minRoyalty,
            uint256 approvalCount,
            uint256 totalRoyaltyPaid,
            bool approved
        );

    function isDatasetConsentActive(uint256 datasetId) external view returns (bool);
}
