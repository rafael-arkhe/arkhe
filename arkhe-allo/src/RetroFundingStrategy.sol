// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

interface IAlloPool {
    function deposit() external payable;
    function allocate(address, uint256) external;
    function distribute(address, uint256) external;
    function availableBalance() external view returns (uint256);
}

/// @title IRetroFundingStrategy — interface canônica para financiamento retroativo com pesos normalizados e quórum.
interface IRetroFundingStrategy {
    event EvaluatorAdded(address indexed evaluator);
    event ProjectRegistered(address indexed project);
    event Scored(address indexed evaluator, address indexed project, uint256 score);
    event BallotSubmitted(address indexed evaluator, uint256 projectCount, uint256 totalRawScore);
    event Finalized(uint256 fundingPool, uint256 totalNormalizedScore);
    event RoundCancelled(uint256 participatingEvaluators, uint256 minEvaluatorQuorum);
    event Claimed(address indexed project, uint256 amount);

    function scoringDeadline() external view returns (uint256);
    function minEvaluatorQuorum() external view returns (uint256);
    function participatingEvaluators() external view returns (uint256);
    function cancelled() external view returns (bool);

    function submitScore(address project, uint256 score) external;
    function submitBallot(address[] calldata ballotProjects, uint256[] calldata scores) external;
    function finalize() external;
    function cancelRound() external;
    function claim(address project) external;
}

/// @title RetroFundingStrategy — recompensas retroativas com peso normalizado igualitário por avaliador, prazo e quórum.
/// @notice Cada avaliador participante exerce peso total normalizado igualitário (`1e18`),
///         independentemente de quantos projetos pontue ou da magnitude absoluta das notas.
///         A finalização exige prazo encerrado (ou 100% de participação) e quórum mínimo;
///         caso o quórum não seja atingido após o prazo, `cancelRound()` encerra a rodada
///         para recuperação segura do saldo via `AlloPool.sweepAvailable`.
contract RetroFundingStrategy is IRetroFundingStrategy, AccessControl, ReentrancyGuard {
    bytes32 public constant EVALUATOR_ROLE = keccak256("EVALUATOR_ROLE");
    uint256 public constant WEIGHT_SCALE = 1e18;

    IAlloPool public immutable pool;
    uint256 public immutable scoringDeadline;
    uint256 public immutable minEvaluatorQuorum;

    uint256 public fundingPool; // ETH held in the AlloPool, to be split
    uint256 public participatingEvaluators;
    uint256 public totalNormalizedScore;
    bool public finalized;
    bool public cancelled;

    address[] public evaluators;
    mapping(address => bool) public isEvaluator;
    mapping(address => uint256) public evaluatorTotalScore;
    mapping(address => mapping(address => uint256)) public evaluatorScores; // evaluator => project => score

    address[] public projects;
    mapping(address => bool) public isProject;
    mapping(address => uint256) public totalScore;
    mapping(address => uint256) public normalizedScore;
    mapping(address => uint256) public allocated;
    mapping(address => uint256) public distributed;
    mapping(address => mapping(address => bool)) public hasScored; // evaluator => project

    constructor(address _pool, uint256 _scoringDuration, uint256 _minEvaluatorQuorum) {
        require(_pool != address(0), "pool");
        require(_minEvaluatorQuorum > 0, "quorum");
        pool = IAlloPool(_pool);
        scoringDeadline = block.timestamp + _scoringDuration;
        minEvaluatorQuorum = _minEvaluatorQuorum;
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }

    /// @notice Adiciona um avaliador sem limite fixo de participantes.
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

    /// @notice Financia o pool retroativo encaminhando ETH para o AlloPool.
    function fund() external payable onlyRole(DEFAULT_ADMIN_ROLE) {
        require(!finalized, "finalized");
        require(!cancelled, "cancelled");
        require(msg.value > 0, "zero");
        fundingPool += msg.value;
        pool.deposit{value: msg.value}();
    }

    function _recordScore(address evaluator, address project, uint256 score) internal {
        require(!finalized, "finalized");
        require(!cancelled, "cancelled");
        require(block.timestamp <= scoringDeadline, "deadline passed");
        require(isProject[project], "no project");
        require(score <= 100, "score range");
        require(!hasScored[evaluator][project], "scored");
        hasScored[evaluator][project] = true;
        evaluatorScores[evaluator][project] = score;
        if (score > 0) {
            if (evaluatorTotalScore[evaluator] == 0) {
                participatingEvaluators += 1;
            }
            evaluatorTotalScore[evaluator] += score;
            totalScore[project] += score;
        }
        emit Scored(evaluator, project, score);
    }

    function submitScore(address project, uint256 score) external onlyRole(EVALUATOR_ROLE) {
        _recordScore(msg.sender, project, score);
    }

    /// @notice Submete uma cédula completa de notas por projeto em uma única chamada.
    function submitBallot(address[] calldata ballotProjects, uint256[] calldata scores)
        external
        onlyRole(EVALUATOR_ROLE)
    {
        uint256 len = ballotProjects.length;
        require(len > 0 && len == scores.length, "length");
        uint256 ballotTotal = 0;
        for (uint256 i = 0; i < len; i++) {
            _recordScore(msg.sender, ballotProjects[i], scores[i]);
            ballotTotal += scores[i];
        }
        emit BallotSubmitted(msg.sender, len, ballotTotal);
    }

    /// @notice Divide o pool proporcionalmente aos pesos normalizados por avaliador (`1e18` cada).
    function finalize() external onlyRole(DEFAULT_ADMIN_ROLE) nonReentrant {
        require(!finalized, "finalized");
        require(!cancelled, "cancelled");
        require(
            block.timestamp > scoringDeadline || (evaluators.length > 0 && participatingEvaluators == evaluators.length),
            "scoring active"
        );
        require(participatingEvaluators >= minEvaluatorQuorum, "quorum");

        uint256 pLen = projects.length;
        uint256 eLen = evaluators.length;
        uint256 totalNorm = 0;

        for (uint256 i = 0; i < pLen; i++) {
            address p = projects[i];
            uint256 pNorm = 0;
            for (uint256 j = 0; j < eLen; j++) {
                address e = evaluators[j];
                uint256 eTotal = evaluatorTotalScore[e];
                if (eTotal == 0) continue;
                uint256 s = evaluatorScores[e][p];
                if (s == 0) continue;
                pNorm += (s * WEIGHT_SCALE) / eTotal;
            }
            normalizedScore[p] = pNorm;
            totalNorm += pNorm;
        }

        require(totalNorm > 0, "no scores");
        totalNormalizedScore = totalNorm;
        finalized = true;

        for (uint256 i = 0; i < pLen; i++) {
            address p = projects[i];
            uint256 pNorm = normalizedScore[p];
            if (pNorm == 0) continue;
            uint256 amt = Math.mulDiv(fundingPool, pNorm, totalNorm);
            if (amt > 0) {
                allocated[p] = amt;
                pool.allocate(p, amt);
            }
        }
        emit Finalized(fundingPool, totalNorm);
    }

    /// @notice Encerra explicitamente a rodada sem alocar fundos se o quórum não for atingido após o prazo.
    function cancelRound() external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(!finalized, "finalized");
        require(!cancelled, "cancelled");
        require(block.timestamp > scoringDeadline, "scoring active");
        require(participatingEvaluators < minEvaluatorQuorum, "quorum met");
        cancelled = true;
        emit RoundCancelled(participatingEvaluators, minEvaluatorQuorum);
    }

    /// @notice Projetos sacam sua alocação após a finalização.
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
