// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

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

    function approveLicenseAndRelease(
        bytes32 datasetId,
        address licensee,
        address treasuryRecipient,
        uint256 releaseAmount,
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
