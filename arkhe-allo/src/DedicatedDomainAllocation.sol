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

/// @title IDedicatedDomainAllocation — interface canônica de alocação por domínio com custódia JIT e resgate de orçamento.
interface IDedicatedDomainAllocation {
    event DomainCreated(bytes32 indexed id, address indexed steward);
    event DomainFunded(bytes32 indexed id, address indexed from, uint256 amount);
    event RecipientApproved(bytes32 indexed id, address indexed recipient);
    event Allocated(bytes32 indexed id, address indexed recipient, uint256 amount);
    event DomainBudgetReclaimed(bytes32 indexed id, address indexed to, uint256 amount);
    event DomainBudgetReallocated(bytes32 indexed fromId, bytes32 indexed toId, uint256 amount);

    function createDomain(bytes32 id, address steward) external;
    function fundDomain(bytes32 id) external payable;
    function approveRecipient(bytes32 id, address recipient) external;
    function allocateToRecipient(bytes32 id, address recipient, uint256 amount) external;
    function setActive(bytes32 id, bool active) external;
    function reclaimDomainBudget(bytes32 id, address to, uint256 amount) external;
    function reallocateDomainBudget(bytes32 fromId, bytes32 toId, uint256 amount) external;
    function budgetOf(bytes32 id) external view returns (uint256 budget, uint256 spent);
}

/// @title DedicatedDomainAllocation — per-domain budgets managed by stewards.
/// @notice Holds unallocated domain ETH in isolated custody inside this contract
///         (protected from `AlloPool.sweepAvailable`) and forwards ETH to the pool
///         just-in-time during `allocateToRecipient`. Admin may reclaim unspent
///         budget from deactivated domains via `reclaimDomainBudget`.
contract DedicatedDomainAllocation is IDedicatedDomainAllocation, AccessControl, ReentrancyGuard {
    IAlloPool public immutable pool;

    struct Domain {
        address steward;
        uint256 budget; // total ETH funded to this domain (minus reclaimed)
        uint256 spent; // ETH already allocated out
        bool active;
    }

    mapping(bytes32 => Domain) public domains;
    mapping(bytes32 => mapping(address => bool)) public approved;
    bytes32[] public domainIds;

    constructor(address _pool) {
        pool = IAlloPool(_pool);
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
    }

    modifier onlySteward(bytes32 id) {
        require(domains[id].steward == msg.sender, "not steward");
        _;
    }

    function createDomain(bytes32 id, address steward) external onlyRole(DEFAULT_ADMIN_ROLE) {
        require(domains[id].steward == address(0), "exists");
        require(steward != address(0), "steward");
        domains[id] = Domain(steward, 0, 0, true);
        domainIds.push(id);
        emit DomainCreated(id, steward);
    }

    /// @notice Fund a domain; ETH is retained in isolated custody and forwarded to the pool JIT on allocation.
    function fundDomain(bytes32 id) external payable {
        Domain storage d = domains[id];
        require(d.active, "inactive");
        require(msg.value > 0, "zero");
        d.budget += msg.value;
        emit DomainFunded(id, msg.sender, msg.value);
    }

    function approveRecipient(bytes32 id, address recipient) external onlySteward(id) {
        require(recipient != address(0), "recipient");
        approved[id][recipient] = true;
        emit RecipientApproved(id, recipient);
    }

    /// @notice Allocate from a domain's budget to an approved recipient, forwarding ETH to the pool JIT, then pay.
    function allocateToRecipient(bytes32 id, address recipient, uint256 amount) external onlySteward(id) nonReentrant {
        Domain storage d = domains[id];
        require(d.active, "inactive");
        require(approved[id][recipient], "not approved");
        require(amount > 0, "amount");
        require(d.spent + amount <= d.budget, "over budget"); // per-domain cap

        d.spent += amount;
        pool.deposit{value: amount}();
        pool.allocate(recipient, amount);
        pool.distribute(recipient, amount);
        emit Allocated(id, recipient, amount);
    }

    function setActive(bytes32 id, bool active) external onlyRole(DEFAULT_ADMIN_ROLE) {
        domains[id].active = active;
    }

    /// @notice Reclaim unspent ETH from a deactivated domain back to `to` (CEI + nonReentrant).
    function reclaimDomainBudget(bytes32 id, address to, uint256 amount)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
        nonReentrant
    {
        Domain storage d = domains[id];
        require(d.steward != address(0), "unknown domain");
        require(!d.active, "domain active");
        require(to != address(0), "recipient");
        require(amount > 0, "amount");
        uint256 unspent = d.budget - d.spent;
        require(amount <= unspent, "over unspent");

        d.budget -= amount;
        (bool ok,) = payable(to).call{value: amount}("");
        require(ok, "xfer");
        emit DomainBudgetReclaimed(id, to, amount);
    }

    /// @notice Reallocate unspent budget from `fromId` to an active `toId` without moving ETH in `pool`.
    function reallocateDomainBudget(bytes32 fromId, bytes32 toId, uint256 amount)
        external
        onlyRole(DEFAULT_ADMIN_ROLE)
    {
        require(fromId != toId, "same domain");
        Domain storage from = domains[fromId];
        Domain storage to = domains[toId];
        require(from.steward != address(0), "unknown source");
        require(to.steward != address(0), "unknown target");
        require(to.active, "inactive");
        require(amount > 0, "amount");
        require(from.spent + amount <= from.budget, "insufficient unspent");
        from.budget -= amount;
        to.budget += amount;
        emit DomainBudgetReallocated(fromId, toId, amount);
    }

    function budgetOf(bytes32 id) external view returns (uint256 budget, uint256 spent) {
        Domain storage d = domains[id];
        return (d.budget, d.spent);
    }
}
