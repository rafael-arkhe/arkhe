// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AlloPool} from "../src/AlloPool.sol";
import {DedicatedDomainAllocation} from "../src/DedicatedDomainAllocation.sol";

interface Vm {
    function deal(address, uint256) external;
    function prank(address) external;
    function expectRevert(bytes calldata) external;
    function expectRevert() external;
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

    /// THE FIX: funding a domain forwards ETH into the pool and reserves it (cannot be swept).
    function testFundForwardsToPool() public {
        dda.fundDomain{value: 40 ether}(DOM_A);
        _req(address(pool).balance == 40 ether, "funds not forwarded to pool");
        _req(pool.totalReserved() == 40 ether, "funds not reserved in pool");
        _req(pool.availableBalance() == 0, "reserved funds leaked into available");
        (uint256 budget, uint256 spent) = dda.budgetOf(DOM_A);
        _req(budget == 40 ether && spent == 0, "budget accounting wrong");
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

    /// KEY: a steward cannot spend another domain's budget, even though the pool
    /// physically holds both domains' funds.
    function testBudgetIsolationAcrossDomains() public {
        dda.fundDomain{value: 30 ether}(DOM_A);
        dda.fundDomain{value: 50 ether}(DOM_B); // pool now holds 80 total
        vm.prank(STEWARD_A);
        dda.approveRecipient(DOM_A, RCPT);

        // Steward A can spend its 30, but not a wei more — despite 50 of B's in the pool.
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

    /// Consumer test: AlloPool.sweepAvailable cannot drain a single wei committed to an active domain.
    function testSweepCannotDrainActiveDomainBudget() public {
        address treasury = address(0x7EA5);
        dda.fundDomain{value: 40 ether}(DOM_A);

        _req(pool.totalReserved() == 40 ether, "totalReserved mismatch");
        _req(pool.availableBalance() == 0, "committed budget exposed as available");

        vm.expectRevert(bytes("insufficient available"));
        pool.sweepAvailable(treasury, 1);

        // Unreserved direct deposits remain sweepable without touching DOM_A's 40 ether.
        pool.deposit{value: 10 ether}();
        _req(pool.availableBalance() == 10 ether, "unreserved deposit should be available");

        vm.expectRevert(bytes("insufficient available"));
        pool.sweepAvailable(treasury, 10 ether + 1);

        pool.sweepAvailable(treasury, 10 ether);
        _req(treasury.balance == 10 ether, "treasury did not receive unreserved ETH");
        _req(address(pool).balance == 40 ether, "active domain funds drained");

        // Steward A can still allocate and pay its entire 40 ether budget.
        vm.prank(STEWARD_A);
        dda.approveRecipient(DOM_A, RCPT);
        vm.prank(STEWARD_A);
        dda.allocateToRecipient(DOM_A, RCPT, 40 ether);
        _req(RCPT.balance == 40 ether, "recipient not paid after sweep");
        _req(pool.totalReserved() == 0, "totalReserved not consumed on allocate");
    }

    /// Consumer test: deactivating DOM_A and reclaiming its unspent budget releases exact amount for sweep without touching DOM_B.
    function testReclaimInactiveDomainReleasesForSweep() public {
        address treasury = address(0x7EA5);
        dda.fundDomain{value: 30 ether}(DOM_A);
        dda.fundDomain{value: 50 ether}(DOM_B);

        vm.prank(STEWARD_A);
        dda.approveRecipient(DOM_A, RCPT);
        vm.prank(STEWARD_A);
        dda.allocateToRecipient(DOM_A, RCPT, 10 ether);

        uint256 unspent = 20 ether;
        dda.setActive(DOM_A, false);

        // Still protected until explicitly reclaimed.
        vm.expectRevert(bytes("insufficient available"));
        pool.sweepAvailable(treasury, 1);

        // Non-admin cannot reclaim.
        vm.prank(STEWARD_A);
        vm.expectRevert();
        dda.reclaimDomainBudget(DOM_A, unspent);

        // Cannot reclaim more than unspent.
        vm.expectRevert(bytes("insufficient unspent"));
        dda.reclaimDomainBudget(DOM_A, unspent + 1);

        // Admin reclaims exact unspent budget; sweep recovers it without touching DOM_B.
        dda.reclaimDomainBudget(DOM_A, unspent);
        _req(pool.totalReserved() == 50 ether, "DOM_B reservation corrupted");
        _req(pool.availableBalance() == unspent, "reclaimed amount not available");

        vm.expectRevert(bytes("insufficient available"));
        pool.sweepAvailable(treasury, unspent + 1);

        pool.sweepAvailable(treasury, unspent);
        _req(treasury.balance == unspent, "treasury did not receive reclaimed ETH");

        // DOM_B remains intact and fully spendable.
        vm.prank(STEWARD_B);
        dda.approveRecipient(DOM_B, RCPT);
        vm.prank(STEWARD_B);
        dda.allocateToRecipient(DOM_B, RCPT, 50 ether);
        _req(RCPT.balance == 60 ether, "DOM_B payout affected by DOM_A reclaim");
        _req(pool.totalReserved() == 0, "totalReserved should be 0");
    }

    /// Reallocating unspent budget between domains updates caps without changing pool ETH or totalReserved.
    function testReallocateDomainBudgetMovesCapWithoutTouchingPool() public {
        dda.fundDomain{value: 30 ether}(DOM_A);
        dda.fundDomain{value: 10 ether}(DOM_B);

        dda.setActive(DOM_A, false);

        // Cannot reallocate into an inactive domain.
        vm.expectRevert(bytes("inactive"));
        dda.reallocateDomainBudget(DOM_B, DOM_A, 5 ether);

        // Reallocate 20 ether from inactive DOM_A to active DOM_B.
        dda.reallocateDomainBudget(DOM_A, DOM_B, 20 ether);
        _req(pool.totalReserved() == 40 ether, "totalReserved changed on reallocation");
        _req(pool.availableBalance() == 0, "availableBalance leaked on reallocation");
        _req(address(pool).balance == 40 ether, "pool ETH touched on reallocation");

        (uint256 budgetA,) = dda.budgetOf(DOM_A);
        (uint256 budgetB,) = dda.budgetOf(DOM_B);
        _req(budgetA == 10 ether && budgetB == 30 ether, "reallocated budgets wrong");

        vm.prank(STEWARD_B);
        dda.approveRecipient(DOM_B, RCPT);
        vm.prank(STEWARD_B);
        dda.allocateToRecipient(DOM_B, RCPT, 30 ether);
        _req(RCPT.balance == 30 ether, "DOM_B could not spend reallocated budget");
        _req(pool.totalReserved() == 10 ether, "remaining reservation mismatch");
    }
}
