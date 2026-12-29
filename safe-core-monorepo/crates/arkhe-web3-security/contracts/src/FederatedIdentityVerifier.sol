// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

/// @title FederatedIdentityVerifier
/// @notice Verificador on-chain fail-closed para vínculos ERC-4337 com recuperação social (P-01)
///         e atestações portáteis de reputação EAS (P-03) no Arkhe.
/// @dev A verificação PQC ML-DSA-65 é realizada off-chain em `arkhe-pqc-identity` e ancorada
///      on-chain via ponte de oráculo autorizado com assinatura ECDSA canônica EIP-2 low-`s`
///      e `v in {27, 28}` (mesmo padrão de `PQCVerifier.sol`).
contract FederatedIdentityVerifier {
    struct Erc4337BindingRecord {
        bytes32 didHash;
        address entryPoint;
        uint256 nonce;
        uint256 recoveryThreshold;
        uint256 guardianCount;
        uint256 timelockSecs;
        uint256 expiresAt;
        bool active;
    }

    struct EasAttestationRecord {
        bytes32 schemaUid;
        address easContract;
        address attester;
        address recipient;
        bytes32 subjectDidHash;
        bytes32 dataHash;
        uint256 issuedAt;
        uint256 expirationTime;
        bool revocable;
        bool revoked;
        bool recorded;
    }

    /// @notice Limite superior EIP-2 para `s` canônico em secp256k1 (`floor(n / 2)`).
    uint256 internal constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    uint256 public constant MIN_RECOVERY_TIMELOCK_SECS = 1 hours;
    uint256 public constant MIN_RECOVERY_GUARDIANS = 2;
    uint256 public constant MIN_RECOVERY_THRESHOLD = 2;

    bytes32 public constant ERC4337_BINDING_TYPEHASH = keccak256(
        "ArkheErc4337Binding(uint256 chainId,address verifier,bytes32 didHash,address smartAccount,address entryPoint,uint256 nonce,uint256 recoveryThreshold,uint256 timelockSecs,uint256 expiresAt)"
    );

    bytes32 public constant EAS_ATTESTATION_TYPEHASH = keccak256(
        "ArkheEasAttestation(uint256 chainId,address verifier,bytes32 uid,bytes32 schemaUid,address easContract,address attester,address recipient,bytes32 subjectDidHash,bytes32 dataHash,uint256 issuedAt,uint256 expirationTime)"
    );

    address public immutable authorizedOracle;

    mapping(address => Erc4337BindingRecord) public erc4337Bindings;
    mapping(bytes32 => EasAttestationRecord) public easAttestations;

    event Erc4337BindingRegistered(
        address indexed smartAccount,
        bytes32 indexed didHash,
        address entryPoint,
        uint256 nonce,
        uint256 recoveryThreshold,
        uint256 expiresAt
    );

    event EasAttestationVerified(
        bytes32 indexed uid,
        bytes32 indexed schemaUid,
        address indexed attester,
        address recipient,
        bytes32 subjectDidHash
    );

    event EasAttestationRevoked(bytes32 indexed uid, address indexed revokedBy);

    error InvalidAddress();
    error InvalidCommitment();
    error InvalidRecoveryPolicy();
    error ExpiredPayload();
    error NonceNotMonotonic();
    error SelfAttestationForbidden();
    error AlreadyRecorded();
    error NotFound();
    error AlreadyRevoked();
    error NotRevocable();
    error UnauthorizedCaller();
    error OracleSignatureInvalid();

    constructor(address _authorizedOracle) {
        if (_authorizedOracle == address(0)) revert InvalidAddress();
        authorizedOracle = _authorizedOracle;
    }

    function computeErc4337BindingDigest(
        bytes32 didHash,
        address smartAccount,
        address entryPoint,
        uint256 nonce,
        uint256 recoveryThreshold,
        uint256 timelockSecs,
        uint256 expiresAt
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                ERC4337_BINDING_TYPEHASH,
                block.chainid,
                address(this),
                didHash,
                smartAccount,
                entryPoint,
                nonce,
                recoveryThreshold,
                timelockSecs,
                expiresAt
            )
        );
    }

    function computeEasAttestationDigest(
        bytes32 uid,
        bytes32 schemaUid,
        address easContract,
        address attester,
        address recipient,
        bytes32 subjectDidHash,
        bytes32 dataHash,
        uint256 issuedAt,
        uint256 expirationTime
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                EAS_ATTESTATION_TYPEHASH,
                block.chainid,
                address(this),
                uid,
                schemaUid,
                easContract,
                attester,
                recipient,
                subjectDidHash,
                dataHash,
                issuedAt,
                expirationTime
            )
        );
    }

    function _recoverCanonical(bytes32 digest, uint8 v, bytes32 r, bytes32 s) internal pure returns (address) {
        if (v != 27 && v != 28) {
            return address(0);
        }
        uint256 sVal = uint256(s);
        if (sVal == 0 || sVal > SECP256K1_HALF_N) {
            return address(0);
        }
        return ecrecover(digest, v, r, s);
    }

    /// @notice Registra e valida um vínculo `W3C DID` + conta inteligente `ERC-4337` (controle P-01).
    function registerErc4337Binding(
        bytes32 didHash,
        address smartAccount,
        address entryPoint,
        uint256 nonce,
        uint256 recoveryThreshold,
        uint256 guardianCount,
        uint256 timelockSecs,
        uint256 expiresAt,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        if (didHash == bytes32(0)) revert InvalidCommitment();
        if (smartAccount == address(0) || entryPoint == address(0) || smartAccount == entryPoint) {
            revert InvalidAddress();
        }
        if (
            timelockSecs < MIN_RECOVERY_TIMELOCK_SECS || guardianCount < MIN_RECOVERY_GUARDIANS
                || recoveryThreshold < MIN_RECOVERY_THRESHOLD || recoveryThreshold > guardianCount
        ) {
            revert InvalidRecoveryPolicy();
        }
        if (expiresAt <= block.timestamp) revert ExpiredPayload();

        Erc4337BindingRecord storage existing = erc4337Bindings[smartAccount];
        if (existing.active && nonce <= existing.nonce) {
            revert NonceNotMonotonic();
        }

        bytes32 digest = computeErc4337BindingDigest(
            didHash, smartAccount, entryPoint, nonce, recoveryThreshold, timelockSecs, expiresAt
        );
        address recovered = _recoverCanonical(digest, v, r, s);
        if (recovered == address(0) || recovered != authorizedOracle) {
            revert OracleSignatureInvalid();
        }

        erc4337Bindings[smartAccount] = Erc4337BindingRecord({
            didHash: didHash,
            entryPoint: entryPoint,
            nonce: nonce,
            recoveryThreshold: recoveryThreshold,
            guardianCount: guardianCount,
            timelockSecs: timelockSecs,
            expiresAt: expiresAt,
            active: true
        });

        emit Erc4337BindingRegistered(smartAccount, didHash, entryPoint, nonce, recoveryThreshold, expiresAt);
    }

    /// @notice Verifica se uma conta inteligente `ERC-4337` possui vínculo P-01 ativo e não expirado.
    function verifyErc4337Binding(address smartAccount) external view returns (bool) {
        Erc4337BindingRecord storage record = erc4337Bindings[smartAccount];
        return record.active && record.expiresAt > block.timestamp;
    }

    /// @notice Verifica e ancora uma atestação portátil `EAS` (controle P-03).
    function verifyAndRecordEasAttestation(
        bytes32 uid,
        bytes32 schemaUid,
        address easContract,
        address attester,
        address recipient,
        bytes32 subjectDidHash,
        bytes32 dataHash,
        uint256 issuedAt,
        uint256 expirationTime,
        bool revocable,
        uint8 v,
        bytes32 r,
        bytes32 s
    ) external {
        if (uid == bytes32(0) || schemaUid == bytes32(0) || subjectDidHash == bytes32(0) || dataHash == bytes32(0)) {
            revert InvalidCommitment();
        }
        if (easContract == address(0) || attester == address(0) || recipient == address(0)) {
            revert InvalidAddress();
        }
        if (attester == recipient) revert SelfAttestationForbidden();
        if (easAttestations[uid].recorded) revert AlreadyRecorded();
        if (issuedAt > block.timestamp) revert ExpiredPayload();
        if (expirationTime != 0 && (expirationTime <= issuedAt || expirationTime <= block.timestamp)) {
            revert ExpiredPayload();
        }

        {
            bytes32 digest = computeEasAttestationDigest(
                uid, schemaUid, easContract, attester, recipient, subjectDidHash, dataHash, issuedAt, expirationTime
            );
            address recovered = _recoverCanonical(digest, v, r, s);
            if (recovered == address(0) || recovered != authorizedOracle) {
                revert OracleSignatureInvalid();
            }
        }

        {
            EasAttestationRecord storage record = easAttestations[uid];
            record.schemaUid = schemaUid;
            record.easContract = easContract;
            record.attester = attester;
            record.recipient = recipient;
            record.subjectDidHash = subjectDidHash;
            record.dataHash = dataHash;
            record.issuedAt = issuedAt;
            record.expirationTime = expirationTime;
            record.revocable = revocable;
            record.revoked = false;
            record.recorded = true;
        }

        emit EasAttestationVerified(uid, schemaUid, attester, recipient, subjectDidHash);
    }

    /// @notice Revoga uma atestação `EAS` revogável; permitido apenas ao `attester` ou ao oráculo.
    function revokeEasAttestation(bytes32 uid) external {
        EasAttestationRecord storage record = easAttestations[uid];
        if (!record.recorded) revert NotFound();
        if (!record.revocable) revert NotRevocable();
        if (record.revoked) revert AlreadyRevoked();
        if (msg.sender != record.attester && msg.sender != authorizedOracle) {
            revert UnauthorizedCaller();
        }

        record.revoked = true;
        emit EasAttestationRevoked(uid, msg.sender);
    }

    /// @notice Retorna `true` apenas se a atestação `EAS` estiver registrada, não revogada e vigente.
    function isEasAttestationValid(bytes32 uid) external view returns (bool) {
        EasAttestationRecord storage record = easAttestations[uid];
        if (!record.recorded || record.revoked) {
            return false;
        }
        if (record.expirationTime != 0 && record.expirationTime <= block.timestamp) {
            return false;
        }
        return true;
    }
}
