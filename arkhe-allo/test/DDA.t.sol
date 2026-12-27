// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AlloPool} from "../src/AlloPool.sol";
import {DedicatedDomainAllocation} from "../src/DedicatedDomainAllocation.sol";

interface Vm {
    function deal(address, uint256) external;
    function prank(address) external;
    function expectRevert() external;
    function expectRevert(bytes calldata) external;
}

contract DDATest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    AlloPool pool;
    DedicatedDomainAllocation dda;

    bytes32 constant DOM_A = keccak256("engineering");
    bytes32 constant DOM_B = keccak256("research");
    address constant STEWARD_A = address(0x5731A);
    address constant STEWARD_B = address(0x5731B);
    address constant RCPT = address(0x4EC1);
    address constant TREASURY = address(0x7AEA);

    function setUp() public {
        pool = new AlloPool(address(this));
        dda = new DedicatedDomainAllocation(address(pool));
        pool.setStrategy(address(dda));
        vm.deal(address(this), 1000 ether);
        dda.createDomain(DOM_A, STEWARD_A);
        dda.createDomain(DOM_B, STEWARD_B);
    }

    function _req(bool c, string memory why) internal pure {
        require(c, why);
    }

    /// JIT custody: funding a domain retains ETH in DDA until `allocateToRecipient` forwards it to the pool.
    function testFundForwardsToPool() public {
        dda.fundDomain{value: 40 ether}(DOM_A);
        _req(address(dda).balance == 40 ether, "funds not held in DDA custody");
        _req(pool.availableBalance() == 0, "unallocated funds must not sit in pool");
        (uint256 budget, uint256 spent) = dda.budgetOf(DOM_A);
        _req(budget == 40 ether && spent == 0, "budget accounting wrong");

        vm.prank(STEWARD_A);
        dda.approveRecipient(DOM_A, RCPT);
        vm.prank(STEWARD_A);
        dda.allocateToRecipient(DOM_A, RCPT, 15 ether);
        _req(address(dda).balance == 25 ether, "remaining unspent not retained in DDA");
        _req(pool.totalAllocated() == 15 ether && pool.totalDistributed() == 15 ether, "JIT forward to pool failed");
        _req(RCPT.balance == 15 ether, "recipient not paid");
    }

    /// Steward allocates within budget; recipient is actually paid.
    function testStewardAllocatesAndPays() public {
        dda.fundDomain{value: 40 ether}(DOM_A);
        vm.prank(STEWARD_A);
        dda.approveRecipient(DOM_A, RCPT);
        vm.prank(STEWARD_A);
        dda.allocateToRecipient(DOM_A, RCPT, 40 ether);
        _req(RCPT.balance == 40 ether, "recipient not paid");
        (, uint256 spent) = dda.budgetOf(DOM_A);
        _req(spent == 40 ether, "spent not tracked");
    }

    /// Over-budget allocation reverts.
    function testOverBudgetReverts() public {
        dda.fundDomain{value: 40 ether}(DOM_A);
        vm.prank(STEWARD_A);
        dda.approveRecipient(DOM_A, RCPT);
        vm.prank(STEWARD_A);
        vm.expectRevert(bytes("over budget"));
        dda.allocateToRecipient(DOM_A, RCPT, 41 ether);
    }

    /// KEY: a steward cannot spend another domain's budget, even though DDA holds
    /// both domains' funds in custody.
    function testBudgetIsolationAcrossDomains() public {
        dda.fundDomain{value: 30 ether}(DOM_A);
        dda.fundDomain{value: 50 ether}(DOM_B); // DDA now holds 80 total
        vm.prank(STEWARD_A);
        dda.approveRecipient(DOM_A, RCPT);

        // Steward A can spend its 30, but not a wei more — despite 50 of B's in custody.
        vm.prank(STEWARD_A);
        dda.allocateToRecipient(DOM_A, RCPT, 30 ether);
        _req(RCPT.balance == 30 ether, "A should have paid 30");
        vm.prank(STEWARD_A);
        vm.expectRevert(bytes("over budget"));
        dda.allocateToRecipient(DOM_A, RCPT, 1 ether);
    }

    /// Only the domain's steward may allocate.
    function testOnlyStewardAllocates() public {
        dda.fundDomain{value: 40 ether}(DOM_A);
        vm.prank(STEWARD_A);
        dda.approveRecipient(DOM_A, RCPT);
        vm.prank(STEWARD_B); // wrong steward
        vm.expectRevert(bytes("not steward"));
        dda.allocateToRecipient(DOM_A, RCPT, 10 ether);
    }

    /// Unapproved recipients cannot be paid.
    function testUnapprovedRecipientReverts() public {
        dda.fundDomain{value: 40 ether}(DOM_A);
        vm.prank(STEWARD_A);
        vm.expectRevert(bytes("not approved"));
        dda.allocateToRecipient(DOM_A, RCPT, 10 ether);
    }

    /// Admin can reclaim unspent ETH from a deactivated domain without touching other domains.
    function testReclaimInactiveDomainReturnsEth() public {
        dda.fundDomain{value: 40 ether}(DOM_A);
        dda.fundDomain{value: 20 ether}(DOM_B);

        vm.prank(STEWARD_A);
        dda.approveRecipient(DOM_A, RCPT);
        vm.prank(STEWARD_A);
        dda.allocateToRecipient(DOM_A, RCPT, 10 ether);

        // Active domain cannot be reclaimed.
        vm.expectRevert(bytes("domain active"));
        dda.reclaimDomainBudget(DOM_A, TREASURY, 30 ether);

        // Non-admin cannot reclaim.
        dda.setActive(DOM_A, false);
        vm.prank(STEWARD_A);
        vm.expectRevert();
        dda.reclaimDomainBudget(DOM_A, TREASURY, 30 ether);

        // Unknown domain, zero recipient, zero amount, and over-unspent must all revert.
        vm.expectRevert(bytes("unknown domain"));
        dda.reclaimDomainBudget(keccak256("unknown"), TREASURY, 1 ether);

        vm.expectRevert(bytes("recipient"));
        dda.reclaimDomainBudget(DOM_A, address(0), 1 ether);

        vm.expectRevert(bytes("amount"));
        dda.reclaimDomainBudget(DOM_A, TREASURY, 0);

        vm.expectRevert(bytes("over unspent"));
        dda.reclaimDomainBudget(DOM_A, TREASURY, 31 ether);

        // Reclaim full unspent 30 ether from DOM_A; DOM_B's 20 ether remains intact.
        dda.reclaimDomainBudget(DOM_A, TREASURY, 30 ether);
        _req(TREASURY.balance == 30 ether, "reclaimed ETH not returned");
        _req(address(dda).balance == 20 ether, "other domain balance disturbed");
        (uint256 budgetA, uint256 spentA) = dda.budgetOf(DOM_A);
        _req(budgetA == 10 ether && spentA == 10 ether, "reclaimed budget not reduced");

        // Further reclaim on DOM_A must revert.
        vm.expectRevert(bytes("over unspent"));
        dda.reclaimDomainBudget(DOM_A, TREASURY, 1);

        // Steward B can still allocate its full 20 ether.
        vm.prank(STEWARD_B);
        dda.approveRecipient(DOM_B, RCPT);
        vm.prank(STEWARD_B);
        dda.allocateToRecipient(DOM_B, RCPT, 20 ether);
        _req(RCPT.balance == 30 ether, "DOM_B allocation failed after DOM_A reclaim");
        _req(address(dda).balance == 0, "DDA balance should be zero after full spend/reclaim");
    }

    /// Pool admin sweeping AlloPool cannot touch unallocated domain funds held in DDA custody.
    function testPoolSweepCannotTouchDomainFunds() public {
        dda.fundDomain{value: 40 ether}(DOM_A);
        dda.fundDomain{value: 50 ether}(DOM_B);

        // Pool holds 0 available ETH; sweep must revert.
        vm.expectRevert(bytes("insufficient available"));
        pool.sweepAvailable(TREASURY, 1 ether);

        // Even with unrelated direct deposits in AlloPool, sweep can only take those 5 ether.
        pool.deposit{value: 5 ether}();
        pool.sweepAvailable(TREASURY, 5 ether);
        _req(TREASURY.balance == 5 ether, "pool direct deposit sweep failed");

        vm.expectRevert(bytes("insufficient available"));
        pool.sweepAvailable(TREASURY, 1);

        // Both domains retain 100% of their budgets and can allocate JIT via AlloPool.
        vm.prank(STEWARD_A);
        dda.approveRecipient(DOM_A, RCPT);
        vm.prank(STEWARD_A);
        dda.allocateToRecipient(DOM_A, RCPT, 40 ether);

        vm.prank(STEWARD_B);
        dda.approveRecipient(DOM_B, RCPT);
        vm.prank(STEWARD_B);
        dda.allocateToRecipient(DOM_B, RCPT, 50 ether);

        _req(RCPT.balance == 90 ether, "domain allocations compromised by pool sweep");
        _req(address(dda).balance == 0, "DDA should have forwarded all domain ETH");
    }

    /// Reallocating unspent budget between domains updates caps without touching pool ETH.
    function testReallocateDomainBudgetMovesCapWithoutTouchingPool() public {
        dda.fundDomain{value: 30 ether}(DOM_A);
        dda.fundDomain{value: 10 ether}(DOM_B);

        dda.setActive(DOM_A, false);

        // Cannot reallocate into an inactive domain.
        vm.expectRevert(bytes("inactive"));
        dda.reallocateDomainBudget(DOM_B, DOM_A, 5 ether);

        // Reallocate 20 ether from inactive DOM_A to active DOM_B.
        dda.reallocateDomainBudget(DOM_A, DOM_B, 20 ether);
        _req(address(dda).balance == 40 ether, "DDA custody balance changed on reallocation");
        _req(pool.availableBalance() == 0, "availableBalance leaked on reallocation");
        _req(address(pool).balance == 0, "pool ETH touched on reallocation");

        (uint256 budgetA,) = dda.budgetOf(DOM_A);
        (uint256 budgetB,) = dda.budgetOf(DOM_B);
        _req(budgetA == 10 ether && budgetB == 30 ether, "reallocated budgets wrong");

        vm.prank(STEWARD_B);
        dda.approveRecipient(DOM_B, RCPT);
        vm.prank(STEWARD_B);
        dda.allocateToRecipient(DOM_B, RCPT, 30 ether);
        _req(RCPT.balance == 30 ether, "DOM_B could not spend reallocated budget");
        _req(address(dda).balance == 10 ether, "remaining DDA custody mismatch");
    }
}
