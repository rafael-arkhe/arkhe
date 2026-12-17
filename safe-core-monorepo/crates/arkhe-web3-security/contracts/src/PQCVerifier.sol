// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity ^0.8.24;

/// @title PQCVerifier
/// @notice Hybrid classical + post-quantum signature verification for Arkhe accounts.
/// @dev IMPORTANT — read before assuming this verifies ML-DSA on-chain: it does not,
/// and cannot affordably. There is no ML-DSA/ML-KEM precompile in the EVM (the audited
/// prior version of this contract referenced `IMLDSA(MLDSA_PRECOMPILE)` at a fabricated
/// address — no such precompile exists on any EVM chain), and a pure-Solidity lattice
/// signature verifier would cost millions of gas per call, which isn't viable. Ed25519
/// (the classical half `arkhe-crypto-pqc::signature::HybridSigningKey` actually pairs
/// with ML-DSA-65) also has no EVM precompile — so this contract does not pretend to
/// verify Ed25519 on-chain either. It verifies only what the EVM natively supports:
/// secp256k1 ECDSA via `ecrecover`, which is what `msg.sender`/account signing already
/// uses. The PQC half is handled as an off-chain-verified attestation: an authorized
/// oracle runs the real ML-DSA-65 verification (e.g. via `arkhe-crypto-pqc`) and
/// submits an ECDSA-signed attestation over a commitment to the result, which this
/// contract *does* verify on-chain. This is the standard "attestation bridge" pattern
/// used whenever a chain needs a result from computation that isn't affordable inside
/// the EVM itself — it is a bridge to an off-chain PQC check, not a way of verifying
/// ML-DSA on-chain, and is documented as such rather than implied otherwise.
contract PQCVerifier {
    /// @notice Per-account record: the account's classical signer address (recovered
    /// via ECDSA) and a 32-byte keccak256 commitment to its ML-DSA-65 public key. The
    /// full ML-DSA-65 public key (~1952 bytes) is never stored on-chain — only a
    /// commitment to it — versus the classical signer, which needs no separate storage
    /// beyond the recovered `address` (20 bytes), since that's how Ethereum accounts
    /// already work. These two fields are intentionally different types/sizes: the
    /// audited prior version of this contract reused a single `hybridPublicKey` field
    /// for both an Ed25519 key (32 bytes) and an ML-DSA-65 key (2592 bytes), which
    /// can't represent either correctly.
    struct HybridAccount {
        address classicalSigner;
        bytes32 mlDsaPubKeyCommitment;
        bool registered;
    }

    /// @notice Upper bound on canonical secp256k1 signature `s` values (EIP-2: `floor(n / 2)`).
    uint256 internal constant SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0;

    /// @notice Domain-separation typehash for off-chain oracle PQC attestations.
    bytes32 public constant ATTESTATION_TYPEHASH = keccak256(
        "PQCAttestation(uint256 chainId,address verifier,address account,bytes32 messageHash,bytes32 mlDsaPubKeyCommitment)"
    );

    /// @notice The oracle authorized to attest ML-DSA-65 verification results.
    address public immutable authorizedOracle;

    mapping(address => HybridAccount) public accounts;

    event AccountRegistered(address indexed account, address classicalSigner, bytes32 mlDsaPubKeyCommitment);
    event HybridSignatureVerified(address indexed account, bytes32 indexed messageHash);

    error NotRegistered();
    error UnauthorizedCaller();
    error AlreadyRegistered();
    error InvalidAddress();
    error InvalidCommitment();
    error ClassicalSignatureInvalid();
    error OracleAttestationInvalid();

    constructor(address _authorizedOracle) {
        if (_authorizedOracle == address(0)) revert InvalidAddress();
        authorizedOracle = _authorizedOracle;
    }

    /// @notice Registers a hybrid account: binds an on-chain address to its classical
    /// signer and a commitment to its ML-DSA-65 public key.
    function registerAccount(address account, address classicalSigner, bytes32 mlDsaPubKeyCommitment) external {
        if (msg.sender != account) revert UnauthorizedCaller();
        if (accounts[account].registered) revert AlreadyRegistered();
        if (account == address(0) || classicalSigner == address(0)) revert InvalidAddress();
        if (mlDsaPubKeyCommitment == bytes32(0)) revert InvalidCommitment();

        accounts[account] = HybridAccount({
            classicalSigner: classicalSigner,
            mlDsaPubKeyCommitment: mlDsaPubKeyCommitment,
            registered: true
        });
        emit AccountRegistered(account, classicalSigner, mlDsaPubKeyCommitment);
    }

    /// @notice Computes the domain-separated digest signed by `authorizedOracle` for an
    /// account's off-chain ML-DSA-65 verification result.
    /// @dev Reads `block.chainid` dynamically on each call so hard forks cannot enable
    /// cross-chain replay, and binds `address(this)` and `account` to prevent
    /// cross-deployment and cross-account replay.
    function computeAttestationHash(address account, bytes32 messageHash, bytes32 mlDsaPubKeyCommitment)
        public
        view
        returns (bytes32)
    {
        return keccak256(
            abi.encode(ATTESTATION_TYPEHASH, block.chainid, address(this), account, messageHash, mlDsaPubKeyCommitment)
        );
    }

    /// @notice Recovers an ECDSA signer while enforcing canonical EIP-2 low-`s` and `v in {27, 28}`.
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

    /// @notice Verifies the classical (ECDSA) half of a hybrid signature.
    /// @dev Enforces canonical EIP-2 low-`s` (`1 <= s <= SECP256K1_HALF_N`) and
    /// `v in {27, 28}` via `_recoverCanonical` before calling `ecrecover`. The audited
    /// prior version referenced a `verifyEd25519` function that was never implemented;
    /// this verifies ECDSA instead, since that's what the EVM can actually check
    /// natively — see the contract-level NatSpec for why Ed25519 isn't verified
    /// on-chain either.
    function verifyClassical(bytes32 messageHash, uint8 v, bytes32 r, bytes32 s, address expectedSigner)
        public
        pure
        returns (bool)
    {
        address recovered = _recoverCanonical(messageHash, v, r, s);
        return recovered != address(0) && recovered == expectedSigner;
    }

    /// @notice Verifies a hybrid signature: the classical half on-chain via canonical
    /// EIP-2 ECDSA, and the PQC half via an oracle attestation (also a canonical ECDSA
    /// signature, from `authorizedOracle`) over
    /// `computeAttestationHash(account, messageHash, mlDsaPubKeyCommitment)`.
    /// Both must be valid, matching the hybrid posture in `arkhe-crypto-pqc`: breaking
    /// either half alone is not enough to pass this check.
    function verifyHybrid(
        address account,
        bytes32 messageHash,
        uint8 classicalV,
        bytes32 classicalR,
        bytes32 classicalS,
        uint8 oracleV,
        bytes32 oracleR,
        bytes32 oracleS
    ) external returns (bool) {
        HybridAccount memory acct = accounts[account];
        if (!acct.registered) revert NotRegistered();

        if (!verifyClassical(messageHash, classicalV, classicalR, classicalS, acct.classicalSigner)) {
            revert ClassicalSignatureInvalid();
        }

        bytes32 attestationHash = computeAttestationHash(account, messageHash, acct.mlDsaPubKeyCommitment);
        address recoveredOracle = _recoverCanonical(attestationHash, oracleV, oracleR, oracleS);
        if (recoveredOracle == address(0) || recoveredOracle != authorizedOracle) {
            revert OracleAttestationInvalid();
        }

        emit HybridSignatureVerified(account, messageHash);
        return true;
    }
}
