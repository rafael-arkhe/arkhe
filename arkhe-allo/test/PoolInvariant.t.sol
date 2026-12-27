// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AlloPool} from "../src/AlloPool.sol";

interface Vm {
    function deal(address, uint256) external;
    function prank(address) external;
    function expectRevert(bytes calldata) external;
    function expectRevert() external;
}

contract RevertingRecipient {
    bool public acceptEth;

    function setAcceptEth(bool accept) external {
        acceptEth = accept;
    }

    function claimFrom(AlloPool pool) external {
        pool.claim();
    }

    receive() external payable {
        require(acceptEth, "reject");
    }
}

/// Fuzz the pool accounting identity:  totalDistributed <= totalAllocated <= deposits,
/// and address(pool).balance >= (totalAllocated - totalDistributed) + totalClaimable.
/// (Foundry-native fuzzing; no forge-std dependency, so the project stays standalone.)
contract PoolInvariantTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    AlloPool pool;
    uint256 deposits; // ground-truth sum of everything deposited
    address constant RCPT = address(0xBEEF);

    function setUp() public {
        pool = new AlloPool(address(this));
        pool.setStrategy(address(this)); // test acts as the strategy
    }

    function _bound(uint256 x, uint256 lo, uint256 hi) internal pure returns (uint256) {
        return lo + (x % (hi - lo + 1));
    }

    function _check() internal view {
        require(pool.totalDistributed() <= pool.totalAllocated(), "invariant: D <= A");
        require(pool.totalAllocated() <= deposits, "invariant: A <= deposits");
        uint256 locked =
            (pool.totalAllocated() - pool.totalDistributed()) + pool.totalClaimable() + pool.totalReserved();
        require(address(pool).balance >= locked, "invariant: solvency");
        require(pool.availableBalance() == address(pool).balance - locked, "invariant: availableBalance");
    }

    /// One deposit/allocate/distribute cycle over fuzzed amounts.
    function testFuzz_singleCycle(uint96 d, uint96 a, uint96 dist) public {
        uint256 dep = _bound(d, 1, 1e27);
        vm.deal(address(this), dep);
        pool.deposit{value: dep}();
        deposits += dep;
        _check();

        uint256 alloc = _bound(a, 0, dep); // at most available
        if (alloc > 0) pool.allocate(RCPT, alloc);
        _check();

        uint256 payout = _bound(dist, 0, alloc); // at most allocated
        if (payout > 0) pool.distribute(RCPT, payout);
        _check();
    }

    /// Many interleaved rounds (deposit, reserve, release, allocate, distribute); the invariant must hold after every operation.
    function testFuzz_manyRounds(uint96[16] calldata xs) public {
        for (uint256 i = 0; i + 2 < xs.length; i += 3) {
            uint256 dep = _bound(xs[i], 1, 1e24);
            vm.deal(address(this), dep);
            pool.deposit{value: dep}();
            deposits += dep;
            _check();

            uint256 availForReserve = pool.availableBalance();
            uint256 res = _bound(xs[i] >> 16, 0, availForReserve);
            if (res > 0) pool.reserveBudget(res);
            _check();

            uint256 rel = _bound(xs[i + 2] >> 16, 0, pool.totalReserved());
            if (rel > 0) pool.releaseBudget(rel);
            _check();

            uint256 allocCapacity = pool.availableBalance() + pool.totalReserved();
            uint256 alloc = _bound(xs[i + 1], 0, allocCapacity);
            if (alloc > 0) pool.allocate(RCPT, alloc);
            _check();

            uint256 headroom = pool.totalAllocated() - pool.totalDistributed();
            uint256 payout = _bound(xs[i + 2], 0, headroom);
            if (payout > 0) pool.distribute(RCPT, payout);

            _check();
        }
    }

    /// Consumer test: sweepAvailable only recovers unallocated balance and never touches allocated funds.
    function testSweepAvailableNeverTouchesAllocatedFunds() public {
        address treasury = address(0x7EA5);
        address stranger = address(0x57AA);

        vm.deal(address(this), 10 ether);
        pool.deposit{value: 10 ether}();
        deposits += 10 ether;
        pool.allocate(RCPT, 6 ether);
        _check();

        // Non-admin cannot sweep.
        vm.prank(stranger);
        vm.expectRevert();
        pool.sweepAvailable(treasury, 1 ether);

        // Cannot sweep more than availableBalance() (4 ether).
        vm.expectRevert(bytes("insufficient available"));
        pool.sweepAvailable(treasury, 4 ether + 1);

        // Sweeping exact available balance succeeds and preserves allocated funds.
        pool.sweepAvailable(treasury, 4 ether);
        require(treasury.balance == 4 ether, "treasury did not receive swept ETH");
        require(pool.availableBalance() == 0, "availableBalance should be 0");
        require(address(pool).balance == 6 ether, "allocated funds touched");
        _check();

        // Allocated funds remain fully distributable.
        pool.distribute(RCPT, 6 ether);
        require(RCPT.balance == 6 ether, "recipient not paid");
        require(address(pool).balance == 0, "pool should be empty");
        _check();
    }

    /// Consumer test: a reverting recipient does not block distribution; funds move to pull-withdrawal claimable.
    function testRevertingRecipientFallsBackToPullClaim() public {
        RevertingRecipient revertingRcpt = new RevertingRecipient();
        address treasury = address(0x7EA5);

        vm.deal(address(this), 10 ether);
        pool.deposit{value: 10 ether}();
        deposits += 10 ether;

        pool.allocate(address(revertingRcpt), 6 ether);
        pool.allocate(RCPT, 4 ether);
        _check();

        // Direct push fails, so AlloPool credits claimable[revertingRcpt] instead of reverting.
        pool.distribute(address(revertingRcpt), 6 ether);
        require(pool.claimable(address(revertingRcpt)) == 6 ether, "claimable not credited");
        require(pool.totalClaimable() == 6 ether, "totalClaimable not updated");
        require(pool.availableBalance() == 0, "claimable leaked into availableBalance");
        _check();

        // sweepAvailable cannot touch claimable funds.
        vm.expectRevert(bytes("insufficient available"));
        pool.sweepAvailable(treasury, 1);

        // Other recipients can still be paid without DoS.
        pool.distribute(RCPT, 4 ether);
        require(RCPT.balance == 4 ether, "healthy recipient not paid");
        _check();

        // Once the recipient can receive ETH, it pulls its claimable balance.
        revertingRcpt.setAcceptEth(true);
        revertingRcpt.claimFrom(pool);
        require(address(revertingRcpt).balance == 6 ether, "pull claim failed");
        require(pool.claimable(address(revertingRcpt)) == 0, "claimable not zeroed");
        require(pool.totalClaimable() == 0, "totalClaimable not decremented");
        _check();

        // Double-claim reverts.
        vm.expectRevert(bytes("nothing to claim"));
        revertingRcpt.claimFrom(pool);
    }
}
