// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {IPluralDeliberationVerifier, PluralDeliberationAttestation} from "./DataCoalitionTreasury.sol";
import {IDataCoalitionRoyaltyTreasury} from "./IDataCoalitionRoyaltyTreasury.sol";

interface ICoalitionAlloPool {
    function deposit() external payable;
    function allocate(address recipient, uint256 amount) external;
    function distribute(address recipient, uint256 amount) external;
    function availableBalance() external view returns (uint256);
}

/// @title DataCoalitionRoyaltyTreasury — Tesouraria e licenciamento comunitário de Data Coalitions (P-06).
/// @notice Herda o padrão de custódia/quórum do `arkhe-allo` (`AccessControl`, `ReentrancyGuard`,
///         `AlloPool`), garantindo que:
///         1. Nenhuma licença é emitida sem quórum comunitário (>= 2 membros distintos) ou
///            *bridging* P-04 off-chain ancorado por oráculo autorizado.
///         2. Qualquer contribuidor pode revogar consentimento de forma fail-closed, bloqueando
///            novas aprovações e distribuições sobre o dataset.
///         3. Toda receita líquida é distribuída proporcionalmente com conservação exata
///            (`sum(shares) == netRevenue`, zero wei perdido).
contract DataCoalitionRoyaltyTreasury is AccessControl, ReentrancyGuard, IDataCoalitionRoyaltyTreasury {
    bytes32 public constant BRIDGING_ORACLE_ROLE = keccak256("BRIDGING_ORACLE_ROLE");

    uint256 public constant MIN_QUORUM_THRESHOLD = 2;
    uint256 public constant MIN_BRIDGING_GROUPS = 2;
    uint256 public constant BPS_DENOMINATOR = 10_000;
    uint256 public constant MAX_PROTOCOL_FEE_BPS = 1_000; // 10%

    ICoalitionAlloPool public immutable pool;
    IPluralDeliberationVerifier public immutable verifier;
    uint256 public immutable minBridgingScoreBps;
    uint256 public protocolFeeBps;
    address public communityReserve;

    uint256 public nextDatasetId = 1;
    uint256 public nextLicenseId = 1;

    mapping(uint256 => Dataset) public datasets;
    mapping(uint256 => address[]) private datasetContributors;
    mapping(uint256 => mapping(address => uint256)) public contributorWeight;
    mapping(uint256 => mapping(address => bool)) public consentRevoked;

    mapping(uint256 => LicenseProposal) public licenses;
    mapping(uint256 => mapping(address => bool)) public hasEndorsedLicense;
    mapping(uint256 => BridgingAttestation) public bridgingAttestations;
    mapping(bytes32 => bool) public usedAttestations;

    constructor(address _pool, address _verifier, uint256 _minBridgingScoreBps, address _communityReserve) {
        if (_pool == address(0) || _verifier == address(0)) revert ZeroAddress();
        if (_minBridgingScoreBps == 0 || _minBridgingScoreBps > BPS_DENOMINATOR) {
            revert InvalidBridgingAttestation();
        }
        pool = ICoalitionAlloPool(_pool);
        verifier = IPluralDeliberationVerifier(_verifier);
        minBridgingScoreBps = _minBridgingScoreBps;
        communityReserve = _communityReserve;
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }

    /// @notice Registra um dataset comunitário com partilha proporcional e quórum mínimo (>= 2).
    function registerDataset(
        bytes32 contentHash,
        address[] calldata contributors,
        uint256[] calldata weights,
        uint256 quorumThreshold
    ) external override returns (uint256 datasetId) {
        if (contentHash == bytes32(0)) revert InvalidContentHash();
        uint256 len = contributors.length;
        if (len == 0) revert EmptyContributors();
        if (len != weights.length) revert ContributorsLengthMismatch();
        if (quorumThreshold < MIN_QUORUM_THRESHOLD || quorumThreshold > len) {
            revert InvalidQuorum(quorumThreshold, len);
        }

        datasetId = nextDatasetId++;
        uint256 totalWeight = 0;

        for (uint256 i = 0; i < len; i++) {
            address contributor = contributors[i];
            uint256 weight = weights[i];
            if (contributor == address(0)) revert ZeroAddress();
            if (weight == 0) revert InvalidWeight();
            if (contributorWeight[datasetId][contributor] != 0) {
                revert DuplicateContributor(contributor);
            }
            contributorWeight[datasetId][contributor] = weight;
            datasetContributors[datasetId].push(contributor);
            totalWeight += weight;
        }

        datasets[datasetId] = Dataset({
            contentHash: contentHash,
            registrar: msg.sender,
            quorumThreshold: quorumThreshold,
            totalWeight: totalWeight,
            contributorCount: len,
            revokedConsentCount: 0,
            exists: true
        });

        emit DatasetRegistered(datasetId, contentHash, msg.sender, len, totalWeight, quorumThreshold);
    }

    /// @notice Revoga o consentimento do contribuidor no dataset (fail-closed para novas licenças e royalties).
    function revokeConsent(uint256 datasetId) external override {
        Dataset storage d = datasets[datasetId];
        if (!d.exists) revert DatasetNotFound(datasetId);
        if (contributorWeight[datasetId][msg.sender] == 0) {
            revert NotCoalitionMember(datasetId, msg.sender);
        }
        if (consentRevoked[datasetId][msg.sender]) {
            revert ConsentAlreadyRevoked(datasetId, msg.sender);
        }

        consentRevoked[datasetId][msg.sender] = true;
        uint256 revokedCount = ++d.revokedConsentCount;

        emit ConsentRevoked(datasetId, msg.sender, revokedCount);
    }

    /// @notice Propõe licença para um dataset comunitário sem tocar o pool.
    function proposeLicense(uint256 datasetId, address licensee, bytes32 termsHash, uint256 minRoyalty)
        external
        override
        returns (uint256 licenseId)
    {
        Dataset storage d = datasets[datasetId];
        if (!d.exists) revert DatasetNotFound(datasetId);
        if (d.revokedConsentCount > 0) revert DatasetConsentRevoked(datasetId);
        if (licensee == address(0)) revert ZeroAddress();
        if (termsHash == bytes32(0)) revert InvalidTermsHash();
        if (minRoyalty == 0) revert InvalidMinRoyalty();

        licenseId = nextLicenseId++;
        licenses[licenseId] = LicenseProposal({
            datasetId: datasetId,
            licensee: licensee,
            termsHash: termsHash,
            minRoyalty: minRoyalty,
            approvalCount: 0,
            totalRoyaltyPaid: 0,
            approved: false,
            exists: true
        });

        emit LicenseProposed(licenseId, datasetId, licensee, termsHash, minRoyalty);
    }

    /// @notice Endossa proposta de licença; emite licença somente ao atingir o quórum comunitário.
    function approveLicense(uint256 licenseId) external override {
        LicenseProposal storage license = licenses[licenseId];
        if (!license.exists) revert LicenseNotFound(licenseId);
        if (license.approved) revert LicenseAlreadyApproved(licenseId);

        Dataset storage d = datasets[license.datasetId];
        if (d.revokedConsentCount > 0) revert DatasetConsentRevoked(license.datasetId);
        if (contributorWeight[license.datasetId][msg.sender] == 0) {
            revert NotCoalitionMember(license.datasetId, msg.sender);
        }
        if (hasEndorsedLicense[licenseId][msg.sender]) {
            revert AlreadyEndorsed(licenseId, msg.sender);
        }

        hasEndorsedLicense[licenseId][msg.sender] = true;
        uint256 count = ++license.approvalCount;
        emit LicenseEndorsed(licenseId, msg.sender, count);

        if (count >= d.quorumThreshold) {
            license.approved = true;
            emit LicenseApproved(licenseId, license.datasetId, license.licensee);
        }
    }

    /// @notice Aprova licença mediante atestado criptográfico P-04 verificado via `IPluralDeliberationVerifier`.
    function anchorBridgingApproval(
        uint256 licenseId,
        PluralDeliberationAttestation calldata attestation,
        bytes calldata signature
    ) external override onlyRole(BRIDGING_ORACLE_ROLE) {
        LicenseProposal storage license = licenses[licenseId];
        if (!license.exists) revert LicenseNotFound(licenseId);
        if (license.approved) revert LicenseAlreadyApproved(licenseId);

        Dataset storage d = datasets[license.datasetId];
        if (d.revokedConsentCount > 0) revert DatasetConsentRevoked(license.datasetId);

        if (!verifier.verifyAttestation(attestation, signature)) {
            revert InvalidBridgingAttestation();
        }
        if (
            attestation.dissentLogHash == bytes32(0) || attestation.groupCount < MIN_BRIDGING_GROUPS
                || attestation.bridgingScoreBps < minBridgingScoreBps || attestation.bridgingScoreBps > BPS_DENOMINATOR
        ) {
            revert InvalidBridgingAttestation();
        }

        bytes32 digest = verifier.attestationDigest(attestation);
        if (digest == bytes32(0)) revert InvalidBridgingAttestation();
        if (usedAttestations[digest]) revert AttestationAlreadyUsed(digest);

        usedAttestations[digest] = true;
        bridgingAttestations[licenseId] = BridgingAttestation({
            attestationHash: digest,
            dissentLogHash: attestation.dissentLogHash,
            bridgingScoreBps: attestation.bridgingScoreBps,
            distinctGroups: attestation.groupCount,
            dissentCount: attestation.dissentCount,
            anchored: true
        });
        license.approved = true;

        emit LicenseBridgingAnchored(
            licenseId,
            digest,
            attestation.dissentLogHash,
            attestation.bridgingScoreBps,
            attestation.groupCount,
            attestation.dissentCount
        );
        emit LicenseApproved(licenseId, license.datasetId, license.licensee);
    }

    /// @notice Recebe royalties de licença aprovada e distribui proporcionalmente com conservação exata (`sum(shares) == netRevenue`).
    function distributeRoyalty(uint256 licenseId) external payable override nonReentrant {
        LicenseProposal storage license = licenses[licenseId];
        if (!license.exists) revert LicenseNotFound(licenseId);
        if (!license.approved) revert LicenseNotApproved(licenseId);
        if (msg.sender != license.licensee) revert UnauthorizedLicensee(licenseId, msg.sender);

        Dataset storage d = datasets[license.datasetId];
        if (d.revokedConsentCount > 0) revert DatasetConsentRevoked(license.datasetId);
        if (msg.value < license.minRoyalty) revert InsufficientRoyalty(msg.value, license.minRoyalty);

        uint256 protocolFee = (msg.value * protocolFeeBps) / BPS_DENOMINATOR;
        uint256 netRevenue = msg.value - protocolFee;
        license.totalRoyaltyPaid += msg.value;

        pool.deposit{value: msg.value}();

        if (protocolFee > 0) {
            pool.allocate(communityReserve, protocolFee);
            pool.distribute(communityReserve, protocolFee);
        }

        address[] storage contributors = datasetContributors[license.datasetId];
        uint256 len = contributors.length;
        uint256 distributedSum = 0;

        for (uint256 i = 0; i < len; i++) {
            address contributor = contributors[i];
            uint256 share;
            if (i + 1 == len) {
                share = netRevenue - distributedSum;
            } else {
                share = (netRevenue * contributorWeight[license.datasetId][contributor]) / d.totalWeight;
            }
            distributedSum += share;
            if (share > 0) {
                pool.allocate(contributor, share);
                pool.distribute(contributor, share);
            }
        }

        if (distributedSum != netRevenue) {
            revert ConservationViolation(distributedSum, netRevenue);
        }

        emit RoyaltyDistributed(licenseId, license.datasetId, msg.value, protocolFee, netRevenue, distributedSum);
    }

    /// @notice Configura taxa opcional de reserva comunitária sob `DEFAULT_ADMIN_ROLE` (máx. 10%).
    function setProtocolFee(uint256 newFeeBps, address newCommunityReserve)
        external
        override
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        if (newFeeBps > MAX_PROTOCOL_FEE_BPS) revert InvalidProtocolFee(newFeeBps);
        if (newFeeBps > 0 && newCommunityReserve == address(0)) revert ZeroAddress();
        uint256 oldFee = protocolFeeBps;
        protocolFeeBps = newFeeBps;
        communityReserve = newCommunityReserve;
        emit ProtocolFeeUpdated(oldFee, newFeeBps, newCommunityReserve);
    }

    function datasetView(uint256 datasetId)
        external
        view
        override
        returns (
            bytes32 contentHash,
            uint256 quorumThreshold,
            uint256 totalWeight,
            uint256 contributorCount,
            uint256 revokedConsentCount
        )
    {
        Dataset storage d = datasets[datasetId];
        return (d.contentHash, d.quorumThreshold, d.totalWeight, d.contributorCount, d.revokedConsentCount);
    }

    function licenseView(uint256 licenseId)
        external
        view
        override
        returns (
            uint256 datasetId,
            address licensee,
            uint256 minRoyalty,
            uint256 approvalCount,
            uint256 totalRoyaltyPaid,
            bool approved
        )
    {
        LicenseProposal storage license = licenses[licenseId];
        return (
            license.datasetId,
            license.licensee,
            license.minRoyalty,
            license.approvalCount,
            license.totalRoyaltyPaid,
            license.approved
        );
    }

    function isDatasetConsentActive(uint256 datasetId) external view override returns (bool) {
        Dataset storage d = datasets[datasetId];
        return d.exists && d.revokedConsentCount == 0;
    }

    function getDatasetContributors(uint256 datasetId) external view returns (address[] memory) {
        return datasetContributors[datasetId];
    }
}
