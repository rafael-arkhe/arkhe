// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title AlloPool — capital pool with available-balance accounting (one per strategy)
/// @notice `allocate` only reserves against *unlocked* balance, so it cannot promise
///         more than the pool actually holds. `distribute` cannot exceed what was
///         allocated. Funds reach the pool via `deposit`/`receive`.
contract AlloPool is AccessControl, ReentrancyGuard {
    bytes32 public constant STRATEGY_ROLE = keccak256("STRATEGY_ROLE");

    uint256 public totalAllocated;
    uint256 public totalDistributed;
    uint256 public totalClaimable;
    uint256 public totalReserved;
    address public strategy;
    mapping(address => bool) public isRecipient;
    mapping(address => uint256) public claimable;

    event Deposit(address indexed from, uint256 amount);
    event Allocated(address indexed recipient, uint256 amount);
    event Distributed(address indexed recipient, uint256 amount);
    event StrategyUpdated(address indexed oldStrategy, address indexed newStrategy);
    event Swept(address indexed to, uint256 amount);
    event ClaimableCredited(address indexed recipient, uint256 amount);
    event Claimed(address indexed recipient, uint256 amount);
    event BudgetReserved(uint256 amount);
    event BudgetReleased(uint256 amount);

    constructor(address manager) {
        _grantRole(DEFAULT_ADMIN_ROLE, manager);
    }

    function deposit() external payable {
        require(msg.value > 0, "zero");
        emit Deposit(msg.sender, msg.value);
    }

    receive() external payable {
        emit Deposit(msg.sender, msg.value);
    }

    /// @notice Balance not already reserved by outstanding allocations, pull-withdrawal claims, or strategy budget reservations.
    function availableBalance() public view returns (uint256) {
        return address(this).balance - (totalAllocated - totalDistributed) - totalClaimable - totalReserved;
    }

    /// @notice Reserve unallocated pool balance for strategy-level budgets so `sweepAvailable` cannot drain it.
    function reserveBudget(uint256 amount) external onlyRole(STRATEGY_ROLE) {
        require(amount > 0, "amount");
        require(amount <= availableBalance(), "insufficient available");
        totalReserved += amount;
        emit BudgetReserved(amount);
    }

    /// @notice Release previously reserved strategy budget back into `availableBalance()`.
    function releaseBudget(uint256 amount) external onlyRole(STRATEGY_ROLE) {
        require(amount > 0, "amount");
        require(amount <= totalReserved, "over-reserved");
        totalReserved -= amount;
        emit BudgetReleased(amount);
    }

    function setStrategy(address newStrategy) external onlyRole(DEFAULT_ADMIN_ROLE) {
        emit StrategyUpdated(strategy, newStrategy);
        if (strategy != address(0)) _revokeRole(STRATEGY_ROLE, strategy);
        strategy = newStrategy;
        if (newStrategy != address(0)) _grantRole(STRATEGY_ROLE, newStrategy);
    }

    function allocate(address recipient, uint256 amount) external onlyRole(STRATEGY_ROLE) {
        require(recipient != address(0), "recipient");
        require(amount > 0, "amount");
        uint256 fromReserved = amount < totalReserved ? amount : totalReserved;
        require(amount - fromReserved <= availableBalance(), "insufficient available"); // no double-spend
        if (fromReserved > 0) {
            totalReserved -= fromReserved;
        }
        isRecipient[recipient] = true;
        totalAllocated += amount;
        emit Allocated(recipient, amount);
    }

    function distribute(address recipient, uint256 amount) external onlyRole(STRATEGY_ROLE) nonReentrant {
        require(isRecipient[recipient], "not recipient");
        require(amount > 0, "amount");
        require(totalDistributed + amount <= totalAllocated, "over-allocated");
        totalDistributed += amount;
        (bool ok,) = payable(recipient).call{value: amount}("");
        if (ok) {
            emit Distributed(recipient, amount);
        } else {
            claimable[recipient] += amount;
            totalClaimable += amount;
            emit ClaimableCredited(recipient, amount);
        }
    }

    /// @notice Withdraws unallocated, non-claimable capital to `to`.
    function sweepAvailable(address to, uint256 amount) external onlyRole(DEFAULT_ADMIN_ROLE) nonReentrant {
        require(to != address(0), "recipient");
        require(amount > 0, "amount");
        require(amount <= availableBalance(), "insufficient available");
        (bool ok,) = payable(to).call{value: amount}("");
        require(ok, "xfer");
        emit Swept(to, amount);
    }

    /// @notice Pull-withdrawal for recipients whose direct push distribution failed.
    function claim() external nonReentrant {
        uint256 amount = claimable[msg.sender];
        require(amount > 0, "nothing to claim");
        claimable[msg.sender] = 0;
        totalClaimable -= amount;
        (bool ok,) = payable(msg.sender).call{value: amount}("");
        require(ok, "xfer");
        emit Claimed(msg.sender, amount);
    }
}
