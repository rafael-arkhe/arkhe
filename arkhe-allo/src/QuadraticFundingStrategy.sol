// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";
import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

interface IAlloPool {
    function deposit() external payable;
    function allocate(address recipient, uint256 amount) external;
    function distribute(address recipient, uint256 amount) external;
    function availableBalance() external view returns (uint256);
}

/// @title QuadraticFundingStrategy — REAL QF: matchRaw_i = (Σ√c_ij)² − Σc_ij
/// @notice Per-donor cumulative square roots are tracked as contributions arrive, so
///         repeat calls from the same donor cannot inflate the QF signal. Donor
///         identity is gated by an off-chain oracle EIP-191 attestation bound to
///         (donor, deadline, address(this), chainid). Contributions AND the matching
///         pool are held in isolated local custody inside this contract (protected
///         from `AlloPool.sweepAvailable`) and forwarded to the AlloPool JIT during
///         `calculateMatching()`, so nothing is drained prematurely or stranded.
contract QuadraticFundingStrategy is AccessControl, ReentrancyGuard {
    using ECDSA for bytes32;
    using MessageHashUtils for bytes32;

    IAlloPool public immutable pool;
    address public oracle;
    uint256 public matchingPool; // matching ETH, held in local custody until calculateMatching
    uint256 public roundEnd;
    uint256 public minContribution = 1e12;
    bool public isFinalized;

    struct RecipientData {
        uint256 totalContributions; // Σ c_ij (wei)
        uint256 sumSqrt; // Σ √(Σ_k c_ijk) (integer sqrt of each donor's cumulative total)
        uint256 matchingAllocated;
        uint256 distributed;
        bool registered;
    }

    mapping(address => RecipientData) public data;
    mapping(address => mapping(address => uint256)) public contributions;
    address[] public recipients;

    event Contributed(address indexed recipient, address indexed from, uint256 amount);
    event MatchingCalculated(address indexed recipient, uint256 matchRaw, uint256 matchFinal);
    event Finalized(uint256 matchingPool, uint256 totalMatchRaw);
    event Distributed(address indexed recipient, uint256 amount);
    event OracleUpdated(address indexed oldOracle, address indexed newOracle);
    event MinContributionUpdated(uint256 oldMin, uint256 newMin);

    constructor(address _pool, uint256 _duration, address _oracle) {
        require(_pool != address(0), "pool");
        require(_oracle != address(0), "oracle");
        pool = IAlloPool(_pool);
        roundEnd = block.timestamp + _duration;
        oracle = _oracle;
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }

    function setOracle(address _oracle) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(_oracle != address(0), "oracle");
        emit OracleUpdated(oracle, _oracle);
        oracle = _oracle;
    }

    function setMinContribution(uint256 _minContribution) external onlyRole(DEFAULT_ADMIN_ROLE) {
        emit MinContributionUpdated(minContribution, _minContribution);
        minContribution = _minContribution;
    }

    function registerRecipient(address r) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(!data[r].registered, "exists");
        data[r].registered = true;
        recipients.push(r);
    }

    /// @notice Fund matching; ETH is retained in isolated custody and forwarded to the pool JIT on finalization.
    function fundMatching() external payable onlyRole(DEFAULT_ADMIN_ROLE) {
        require(!isFinalized, "finalized");
        require(msg.value > 0, "zero");
        matchingPool += msg.value;
    }

    /// @notice Helper so off-chain identity oracles and tests build the identical donor digest.
    function donorDigest(address donor, uint256 deadline) public view returns (bytes32) {
        bytes32 h = keccak256(abi.encodePacked(donor, deadline, address(this), block.chainid));
        return h.toEthSignedMessageHash();
    }

    /// @notice Contribute to a recipient; requires an oracle EIP-191 donor attestation;
    ///         ETH is retained in isolated custody and forwarded to the pool JIT on finalization;
    ///         per-donor cumulative Σ√c updated.
    function contribute(address recipient, uint256 deadline, bytes calldata signature) external payable nonReentrant {
        require(block.timestamp <= roundEnd, "round ended");
        require(block.timestamp <= deadline, "expired");
        require(msg.value > 0, "zero");
        require(msg.value >= minContribution, "below min");
        require(data[recipient].registered, "not registered");

        (address signer, ECDSA.RecoverError err,) = donorDigest(msg.sender, deadline).tryRecover(signature);
        require(err == ECDSA.RecoverError.NoError && signer == oracle, "bad signature");

        RecipientData storage d = data[recipient];
        uint256 prev = contributions[recipient][msg.sender];
        uint256 next = prev + msg.value;
        contributions[recipient][msg.sender] = next;
        d.totalContributions += msg.value;
        d.sumSqrt = d.sumSqrt - Math.sqrt(prev) + Math.sqrt(next);

        emit Contributed(recipient, msg.sender, msg.value);
    }

    /// @notice True QF matching, scaled proportionally to the matching pool, then
    ///         each recipient's own contributions are allocated too. Forwards held
    ///         matching + contribution ETH to AlloPool JIT before allocating.
    function calculateMatching() external onlyRole(DEFAULT_ADMIN_ROLE) nonReentrant {
        require(block.timestamp > roundEnd, "not ended");
        require(!isFinalized, "finalized");

        isFinalized = true;

        uint256 n = recipients.length;
        uint256[] memory raw = new uint256[](n);
        uint256 totalRaw;
        uint256 totalContributions;
        for (uint256 i = 0; i < n; i++) {
            RecipientData storage d = data[recipients[i]];
            uint256 sq = d.sumSqrt * d.sumSqrt; // (Σ√c)²
            uint256 r = sq > d.totalContributions ? sq - d.totalContributions : 0;
            raw[i] = r;
            totalRaw += r;
            totalContributions += d.totalContributions;
        }

        uint256 totalToDeposit = matchingPool + totalContributions;
        if (totalToDeposit > 0) {
            pool.deposit{value: totalToDeposit}();
        }

        for (uint256 i = 0; i < n; i++) {
            RecipientData storage d = data[recipients[i]];
            if (totalRaw > 0 && raw[i] > 0) {
                uint256 m = (matchingPool * raw[i]) / totalRaw; // scale to real pool
                if (m > 0) {
                    d.matchingAllocated = m;
                    pool.allocate(recipients[i], m);
                }
                emit MatchingCalculated(recipients[i], raw[i], m);
            }
            if (d.totalContributions > 0) {
                pool.allocate(recipients[i], d.totalContributions); // back their own funds
            }
        }

        emit Finalized(matchingPool, totalRaw);
    }

    /// @notice Pull payment: contributions + matching, once.
    function distribute(address recipient) external nonReentrant {
        require(isFinalized, "not finalized");
        RecipientData storage d = data[recipient];
        uint256 owed = d.totalContributions + d.matchingAllocated - d.distributed;
        require(owed > 0, "nothing");
        d.distributed += owed;
        pool.distribute(recipient, owed);
        emit Distributed(recipient, owed);
    }

    function matchingOf(address r) external view returns (uint256) {
        return data[r].matchingAllocated;
    }
}
