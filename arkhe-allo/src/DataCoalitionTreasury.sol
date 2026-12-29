// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";
import {
    IDataCoalitionTreasury,
    IPluralDeliberationVerifier,
    PluralDeliberationAttestation
} from "./IDataCoalitionTreasury.sol";

interface IAlloPool {
    function deposit() external payable;
    function allocate(address, uint256) external;
    function distribute(address, uint256) external;
    function availableBalance() external view returns (uint256);
}

/// @title DataCoalitionTreasury — licenciamento comunitário de dados agregados e tesouraria coletiva (P-06).
/// @notice Fonte única de verdade para Data Coalitions (`P-06`) acopladas à deliberação plural (`P-04`):
///         1. Toda aprovação de contrato de licenciamento e liberação de tesouraria exige um
///            atestado criptográfico ECDSA `PluralDeliberationAttestation` (`P-04`) válido, assinado
///            pelo `attester` autorizado, vinculado ao `activePolicyDigest`, com *bridging* entre
///            grupos divergentes e hash explícito do registro de dissenso (`dissentLogHash != bytes32(0)`).
///         2. Qualquer contribuidor de um dataset registrado pode revogar consentimento em modo
///            fail-closed, bloqueando novas aprovações e distribuições de royalties sobre o dataset.
///         3. Toda receita líquida de royalties é distribuída proporcionalmente com conservação exata
///            (`sum(shares) == netRevenue`, `sum(shares) + protocolFee == grossRevenue`, zero wei retido).
contract DataCoalitionTreasury is AccessControl, ReentrancyGuard, IPluralDeliberationVerifier, IDataCoalitionTreasury {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    bytes32 public constant ATTESTATION_DOMAIN = keccak256("ARKHE:P04:PLURAL_DELIBERATION:v2");
    bytes32 public constant PROPOSAL_DOMAIN = keccak256("ARKHE:P06:DATA_COALITION_PROPOSAL:v1");
    bytes32 public constant DATASET_DOMAIN = keccak256("ARKHE:P06:DATA_COALITION_DATASET:v1");
    bytes32 public constant override DATASET_REGISTRAR_ROLE = keccak256("DATASET_REGISTRAR_ROLE");
    uint16 public constant BPS_SCALE = 10_000;
    uint16 public constant MAX_PROTOCOL_FEE_BPS = 1_000; // 10%
    uint16 public constant FLOOR_MIN_BRIDGING_SCORE_BPS = 5_000;
    uint16 public constant FLOOR_MIN_GROUP_COUNT = 2;
    uint16 public constant FLOOR_MIN_GROUP_SUPPORT_BPS = 3_000;

    IAlloPool public immutable pool;
    address public attester;
    bytes32 public activePolicyDigest;
    uint16 public minBridgingScoreBps;
    uint16 public minGroupCount;
    uint16 public minGroupSupportBps;
    uint16 public protocolFeeBps;
    address public communityReserve;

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

    struct RoyaltyTerms {
        uint256 minRoyalty;
        uint256 totalRoyaltyPaid;
    }

    mapping(bytes32 => bool) public usedAttestations;
    mapping(bytes32 => LicenseRecord) public licenses;
    mapping(bytes32 => RoyaltyTerms) public licenseRoyalties;

    mapping(bytes32 => Dataset) public datasets;
    mapping(bytes32 => address[]) private datasetContributors;
    mapping(bytes32 => mapping(address => uint256)) public contributorWeight;
    mapping(bytes32 => mapping(address => bool)) public consentRevoked;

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
        _grantRole(DATASET_REGISTRAR_ROLE, msg.sender);
    }

    /// @notice Computa o digest canônico dos parâmetros econômicos de execução (`P-06`).
    function computeExecutionDigest(
        bytes32 datasetId,
        address licensee,
        address treasuryRecipient,
        uint256 releaseAmount
    ) public pure override returns (bytes32) {
        return keccak256(abi.encode(datasetId, licensee, treasuryRecipient, releaseAmount));
    }

    /// @notice Computa o digest canônico de execução vinculado ao compromisso criptográfico do dataset (`P-06`).
    function computeCoalitionExecutionDigest(
        bytes32 datasetId,
        bytes32 datasetCommitment,
        address licensee,
        address treasuryRecipient,
        uint256 releaseAmount
    ) public pure override returns (bytes32) {
        return keccak256(abi.encode(datasetId, datasetCommitment, licensee, treasuryRecipient, releaseAmount));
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
                attestation.executionDigest,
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
        if (attestation.executionDigest == bytes32(0)) return false;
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

    /// @notice Deriva deterministicamente o `datasetId` a partir de conteúdo, contribuidores, pesos e salt.
    function computeDatasetId(
        bytes32 contentHash,
        address[] calldata contributors,
        uint256[] calldata weights,
        bytes32 salt
    ) public pure override returns (bytes32) {
        return keccak256(abi.encode(DATASET_DOMAIN, contentHash, contributors, weights, salt));
    }

    /// @notice Registra um dataset comunitário com `datasetId` derivado deterministicamente e partilha proporcional de royalties.
    function registerDataset(
        bytes32 contentHash,
        address[] calldata contributors,
        uint256[] calldata weights,
        bytes32 salt
    ) external override onlyRole(DATASET_REGISTRAR_ROLE) returns (bytes32 datasetId) {
        require(contentHash != bytes32(0), "FAIL_CLOSED: zero content hash");
        uint256 len = contributors.length;
        require(len > 0, "FAIL_CLOSED: empty contributors");
        require(len == weights.length, "FAIL_CLOSED: contributors length mismatch");

        datasetId = computeDatasetId(contentHash, contributors, weights, salt);
        require(!datasets[datasetId].exists, "FAIL_CLOSED: dataset already registered");

        uint256 totalWeight = 0;
        for (uint256 i = 0; i < len; i++) {
            address contributor = contributors[i];
            uint256 weight = weights[i];
            require(contributor != address(0), "FAIL_CLOSED: zero contributor");
            require(weight > 0, "FAIL_CLOSED: zero weight");
            require(contributorWeight[datasetId][contributor] == 0, "FAIL_CLOSED: duplicate contributor");

            contributorWeight[datasetId][contributor] = weight;
            datasetContributors[datasetId].push(contributor);
            totalWeight += weight;
        }

        bytes32 datasetCommitment = keccak256(abi.encode(contentHash, contributors, weights));

        datasets[datasetId] = Dataset({
            contentHash: contentHash,
            datasetCommitment: datasetCommitment,
            registrar: msg.sender,
            totalWeight: totalWeight,
            contributorCount: len,
            revokedConsentCount: 0,
            exists: true
        });

        emit DatasetRegistered(datasetId, contentHash, msg.sender, len, totalWeight);
    }

    /// @notice Revoga o consentimento do contribuidor no dataset (fail-closed para novas licenças e royalties).
    function revokeConsent(bytes32 datasetId) external override {
        Dataset storage d = datasets[datasetId];
        require(d.exists, "FAIL_CLOSED: unknown dataset");
        require(contributorWeight[datasetId][msg.sender] > 0, "FAIL_CLOSED: not coalition member");
        require(!consentRevoked[datasetId][msg.sender], "FAIL_CLOSED: consent already revoked");

        consentRevoked[datasetId][msg.sender] = true;
        uint256 revokedCount = ++d.revokedConsentCount;

        emit ConsentRevoked(datasetId, msg.sender, revokedCount);
    }

    /// @notice Valida e consome atestado criptográfico ECDSA `P-04` em modo fail-closed.
    function _verifyAndConsumeAttestation(
        PluralDeliberationAttestation calldata attestation,
        bytes calldata signature,
        bytes32 expectedExecutionDigest
    ) internal returns (bytes32 digest) {
        require(attestation.proposalId != bytes32(0), "FAIL_CLOSED: zero proposal");
        require(!licenses[attestation.proposalId].approved, "FAIL_CLOSED: proposal already approved");
        require(attestation.policyDigest == activePolicyDigest, "FAIL_CLOSED: policy digest mismatch");
        require(attestation.executionDigest != bytes32(0), "FAIL_CLOSED: zero execution digest");
        require(attestation.executionDigest == expectedExecutionDigest, "FAIL_CLOSED: execution digest mismatch");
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

        digest = attestationDigest(attestation);
        require(!usedAttestations[digest], "FAIL_CLOSED: attestation already used");

        address signer = signingDigest(attestation).recover(signature);
        require(signer == attester, "FAIL_CLOSED: invalid attester signature");

        usedAttestations[digest] = true;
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
        if (datasets[datasetId].exists) {
            require(datasets[datasetId].revokedConsentCount == 0, "FAIL_CLOSED: dataset consent revoked");
        }
        require(releaseAmount <= pool.availableBalance(), "FAIL_CLOSED: pool underfunded");

        bytes32 expectedProposalId =
            computeProposalId(datasetId, licensee, treasuryRecipient, releaseAmount, proposalSalt);
        require(attestation.proposalId == expectedProposalId, "FAIL_CLOSED: proposal preimage mismatch");

        bytes32 expectedExecutionDigest = datasets[datasetId].exists
            ? computeCoalitionExecutionDigest(
                datasetId, datasets[datasetId].datasetCommitment, licensee, treasuryRecipient, releaseAmount
            )
            : computeExecutionDigest(datasetId, licensee, treasuryRecipient, releaseAmount);
        bytes32 digest = _verifyAndConsumeAttestation(attestation, signature, expectedExecutionDigest);

        // Checks-Effects-Interactions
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

    /// @notice Aprova licença comunitária de royalties sobre dataset registrado mediante atestado ECDSA `P-04`.
    function approveCoalitionLicense(
        bytes32 datasetId,
        address licensee,
        uint256 minRoyalty,
        bytes32 proposalSalt,
        PluralDeliberationAttestation calldata attestation,
        bytes calldata signature
    ) external override nonReentrant {
        require(datasets[datasetId].exists, "FAIL_CLOSED: unknown dataset");
        require(datasets[datasetId].revokedConsentCount == 0, "FAIL_CLOSED: dataset consent revoked");
        require(licensee != address(0), "FAIL_CLOSED: zero licensee");
        require(minRoyalty > 0, "FAIL_CLOSED: zero min royalty");

        require(
            attestation.proposalId == computeProposalId(datasetId, licensee, address(0), minRoyalty, proposalSalt),
            "FAIL_CLOSED: proposal preimage mismatch"
        );

        bytes32 digest = _verifyAndConsumeAttestation(
            attestation,
            signature,
            computeCoalitionExecutionDigest(
                datasetId, datasets[datasetId].datasetCommitment, licensee, address(0), minRoyalty
            )
        );

        licenses[attestation.proposalId] = LicenseRecord({
            datasetId: datasetId,
            licensee: licensee,
            treasuryRecipient: address(0),
            releasedAmount: 0,
            policyDigest: attestation.policyDigest,
            dissentLogHash: attestation.dissentLogHash,
            attestationDigest: digest,
            bridgingScoreBps: attestation.bridgingScoreBps,
            groupCount: attestation.groupCount,
            dissentCount: attestation.dissentCount,
            approved: true,
            revoked: false
        });
        licenseRoyalties[attestation.proposalId] = RoyaltyTerms({minRoyalty: minRoyalty, totalRoyaltyPaid: 0});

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
    }

    /// @notice Recebe royalties de licença aprovada e distribui proporcionalmente com conservação exata (`sum(shares) == netRevenue`).
    function distributeRoyalty(bytes32 proposalId) external payable override nonReentrant {
        LicenseRecord storage rec = licenses[proposalId];
        require(rec.approved, "FAIL_CLOSED: license not approved");
        require(!rec.revoked, "FAIL_CLOSED: license revoked");
        require(msg.sender == rec.licensee, "FAIL_CLOSED: unauthorized licensee");

        Dataset storage d = datasets[rec.datasetId];
        RoyaltyTerms storage terms = licenseRoyalties[proposalId];
        require(d.exists, "FAIL_CLOSED: unknown dataset");
        require(d.revokedConsentCount == 0, "FAIL_CLOSED: dataset consent revoked");
        require(msg.value > 0 && msg.value >= terms.minRoyalty, "FAIL_CLOSED: insufficient royalty");

        uint256 protocolFee = (msg.value * protocolFeeBps) / BPS_SCALE;
        uint256 netRevenue = msg.value - protocolFee;
        terms.totalRoyaltyPaid += msg.value;

        pool.deposit{value: msg.value}();

        if (protocolFee > 0) {
            pool.allocate(communityReserve, protocolFee);
            pool.distribute(communityReserve, protocolFee);
        }

        address[] storage contributors = datasetContributors[rec.datasetId];
        uint256 len = contributors.length;
        uint256 distributedSum = 0;

        for (uint256 i = 0; i < len; i++) {
            address contributor = contributors[i];
            uint256 share;
            if (i + 1 == len) {
                share = netRevenue - distributedSum;
            } else {
                share = (netRevenue * contributorWeight[rec.datasetId][contributor]) / d.totalWeight;
            }
            distributedSum += share;
            if (share > 0) {
                pool.allocate(contributor, share);
                pool.distribute(contributor, share);
            }
        }

        require(distributedSum == netRevenue, "FAIL_CLOSED: conservation violation");

        emit RoyaltyDistributed(proposalId, rec.datasetId, msg.value, protocolFee, netRevenue, distributedSum);
    }

    /// @notice Configura taxa opcional de reserva comunitária sob `DEFAULT_ADMIN_ROLE` (máx. 10%).
    function setProtocolFee(uint16 newFeeBps, address newCommunityReserve)
        external
        override
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        require(newFeeBps <= MAX_PROTOCOL_FEE_BPS, "FAIL_CLOSED: invalid protocol fee");
        if (newFeeBps > 0) {
            require(newCommunityReserve != address(0), "FAIL_CLOSED: zero reserve");
        }
        uint16 oldFee = protocolFeeBps;
        protocolFeeBps = newFeeBps;
        communityReserve = newCommunityReserve;
        emit ProtocolFeeUpdated(oldFee, newFeeBps, newCommunityReserve);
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

    function revokeLicense(bytes32 proposalId, string calldata reason) external override onlyRole(DEFAULT_ADMIN_ROLE) {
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

    function licenseRoyaltyInfo(bytes32 proposalId)
        external
        view
        override
        returns (bytes32 datasetId, uint256 minRoyalty, uint256 totalRoyaltyPaid)
    {
        LicenseRecord storage rec = licenses[proposalId];
        RoyaltyTerms storage terms = licenseRoyalties[proposalId];
        return (rec.datasetId, terms.minRoyalty, terms.totalRoyaltyPaid);
    }

    function datasetView(bytes32 datasetId)
        external
        view
        override
        returns (
            bytes32 contentHash,
            address registrar,
            uint256 totalWeight,
            uint256 contributorCount,
            uint256 revokedConsentCount,
            bool exists
        )
    {
        Dataset storage d = datasets[datasetId];
        return (d.contentHash, d.registrar, d.totalWeight, d.contributorCount, d.revokedConsentCount, d.exists);
    }

    function isDatasetConsentActive(bytes32 datasetId) external view override returns (bool) {
        Dataset storage d = datasets[datasetId];
        return d.exists && d.revokedConsentCount == 0;
    }

    function getDatasetContributors(bytes32 datasetId) external view override returns (address[] memory) {
        return datasetContributors[datasetId];
    }
}
