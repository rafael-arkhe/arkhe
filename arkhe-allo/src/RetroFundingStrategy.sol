// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

interface IAlloPool {
    function deposit() external payable;
    function allocate(address, uint256) external;
    function distribute(address, uint256) external;
    function availableBalance() external view returns (uint256);
}

/// @title IRetroFundingStrategy — interface de orçamento fixo por avaliador, prazo e quórum.
interface IRetroFundingStrategy {
    event RoundCancelled(uint256 fundingPool, uint256 participatingEvaluators);
    event CancelledFundingReclaimed(address indexed to, uint256 amount);

    function MAX_POINTS_PER_EVALUATOR() external view returns (uint256);
    function scoringDeadline() external view returns (uint256);
    function minEvaluatorQuorum() external view returns (uint256);
    function participatingEvaluatorCount() external view returns (uint256);
    function cancelled() external view returns (bool);
    function evaluatorPointsUsed(address evaluator) external view returns (uint256);
    function cancelRound() external;
    function reclaimCancelledFunding(address to) external;
}

/// @title RetroFundingStrategy — retroactive rewards proportional to evaluator scores.
/// @notice Fixes the original bug where the evaluator set was hard-capped at exactly 3
///         (evaluators 4+ were locked out). Here the evaluator set is dynamic and
///         unbounded; each evaluator allocates a fixed 100-point budget across projects
///         before `scoringDeadline`, and the funding pool is split in O(N) proportion
///         to total score once `minEvaluatorQuorum` is met.
contract RetroFundingStrategy is AccessControl, ReentrancyGuard, IRetroFundingStrategy {
    bytes32 public constant EVALUATOR_ROLE = keccak256("EVALUATOR_ROLE");
    uint256 public constant MAX_POINTS_PER_EVALUATOR = 100;

    IAlloPool public immutable pool;
    uint256 public immutable scoringDeadline;
    uint256 public immutable minEvaluatorQuorum;

    uint256 public fundingPool; // ETH held in isolated local custody until finalize, to be split
    uint256 public totalScoreSum;
    uint256 public participatingEvaluatorCount;
    bool public finalized;
    bool public cancelled;

    address[] public evaluators;
    mapping(address => bool) public isEvaluator;
    mapping(address => uint256) public evaluatorPointsUsed;
    mapping(address => bool) public hasParticipated;

    address[] public projects;
    mapping(address => bool) public isProject;
    mapping(address => uint256) public totalScore;
    mapping(address => uint256) public allocated;
    mapping(address => uint256) public distributed;
    mapping(address => mapping(address => bool)) public hasScored; // evaluator => project

    event EvaluatorAdded(address indexed evaluator);
    event ProjectRegistered(address indexed project);
    event Scored(address indexed evaluator, address indexed project, uint256 score);
    event Finalized(uint256 fundingPool, uint256 totalScoreSum);
    event Claimed(address indexed project, uint256 amount);

    constructor(address _pool, uint256 _scoringDuration, uint256 _minEvaluatorQuorum) {
        require(_pool != address(0), "pool");
        require(_scoringDuration > 0, "duration");
        require(_minEvaluatorQuorum > 0, "quorum");
        pool = IAlloPool(_pool);
        scoringDeadline = block.timestamp + _scoringDuration;
        minEvaluatorQuorum = _minEvaluatorQuorum;
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }

    /// @notice Add an evaluator. No cap — the set grows dynamically (bug #8 fix).
    function addEvaluator(address e) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(!finalized, "finalized");
        require(!cancelled, "cancelled");
        require(e != address(0), "evaluator");
        require(!isEvaluator[e], "exists");
        isEvaluator[e] = true;
        evaluators.push(e);
        _grantRole(EVALUATOR_ROLE, e);
        emit EvaluatorAdded(e);
    }

    function registerProject(address p) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(!finalized, "finalized");
        require(!cancelled, "cancelled");
        require(p != address(0), "project");
        require(!isProject[p], "exists");
        isProject[p] = true;
        projects.push(p);
        emit ProjectRegistered(p);
    }

    /// @notice Fund the retro pool; ETH is retained in isolated custody and forwarded to AlloPool JIT on finalize.
    function fund() external payable onlyRole(DEFAULT_ADMIN_ROLE) {
        require(!finalized, "finalized");
        require(!cancelled, "cancelled");
        require(msg.value > 0, "zero");
        fundingPool += msg.value;
    }

    function submitScore(address project, uint256 score) external onlyRole(EVALUATOR_ROLE) {
        require(!finalized, "finalized");
        require(!cancelled, "cancelled");
        require(block.timestamp <= scoringDeadline, "scoring ended");
        require(isProject[project], "no project");
        require(score > 0, "score range");
        require(!hasScored[msg.sender][project], "scored");
        require(evaluatorPointsUsed[msg.sender] + score <= MAX_POINTS_PER_EVALUATOR, "budget exceeded");
        hasScored[msg.sender][project] = true;
        evaluatorPointsUsed[msg.sender] += score;
        if (!hasParticipated[msg.sender]) {
            hasParticipated[msg.sender] = true;
            participatingEvaluatorCount += 1;
        }
        totalScore[project] += score;
        totalScoreSum += score;
        emit Scored(msg.sender, project, score);
    }

    /// @notice Split the funding pool across projects proportionally to total score in O(N),
    ///         forwarding held ETH to AlloPool JIT before allocating.
    function finalize() external onlyRole(DEFAULT_ADMIN_ROLE) nonReentrant {
        require(!finalized, "finalized");
        require(!cancelled, "cancelled");
        require(block.timestamp > scoringDeadline, "scoring active");
        require(participatingEvaluatorCount >= minEvaluatorQuorum, "quorum not met");
        require(totalScoreSum > 0, "no scores");
        finalized = true;
        if (fundingPool > 0) {
            pool.deposit{value: fundingPool}();
        }
        uint256 n = projects.length;
        for (uint256 i = 0; i < n; i++) {
            address p = projects[i];
            uint256 s = totalScore[p];
            if (s == 0) continue;
            uint256 amt = (fundingPool * s) / totalScoreSum;
            if (amt > 0) {
                allocated[p] = amt;
                pool.allocate(p, amt);
            }
        }
        emit Finalized(fundingPool, totalScoreSum);
    }

    /// @notice Cancel a round after the scoring deadline when evaluator quorum was not met.
    ///         Held funds can then be reclaimed by admin via `reclaimCancelledFunding`.
    function cancelRound() external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(!finalized, "finalized");
        require(!cancelled, "cancelled");
        require(block.timestamp > scoringDeadline, "scoring active");
        require(participatingEvaluatorCount < minEvaluatorQuorum, "quorum met");
        cancelled = true;
        emit RoundCancelled(fundingPool, participatingEvaluatorCount);
    }

    /// @notice Reclaim ETH held in isolated custody after a round is cancelled (CEI + nonReentrant).
    function reclaimCancelledFunding(address to) external onlyRole(DEFAULT_ADMIN_ROLE) nonReentrant {
        require(cancelled, "not cancelled");
        require(to != address(0), "recipient");
        uint256 amount = fundingPool;
        require(amount > 0, "nothing");
        fundingPool = 0;
        (bool ok,) = payable(to).call{value: amount}("");
        require(ok, "xfer");
        emit CancelledFundingReclaimed(to, amount);
    }

    /// @notice Projects pull their allocation after finalization.
    function claim(address project) external nonReentrant {
        require(finalized, "not finalized");
        uint256 owed = allocated[project] - distributed[project];
        require(owed > 0, "nothing");
        distributed[project] += owed;
        pool.distribute(project, owed);
        emit Claimed(project, owed);
    }

    function evaluatorCount() external view returns (uint256) {
        return evaluators.length;
    }

    function projectCount() external view returns (uint256) {
        return projects.length;
    }
}
