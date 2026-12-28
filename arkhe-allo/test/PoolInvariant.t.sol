// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AlloPool} from "../src/AlloPool.sol";
import {QuadraticFundingStrategy} from "../src/QuadraticFundingStrategy.sol";
import {RetroFundingStrategy} from "../src/RetroFundingStrategy.sol";
import {FutarchyStrategy} from "../src/FutarchyStrategy.sol";
import {FutarchyGovernor} from "../src/FutarchyGovernor.sol";

interface Vm {
    function deal(address, uint256) external;
    function prank(address) external;
    function warp(uint256) external;
    function addr(uint256) external returns (address);
    function sign(uint256, bytes32) external returns (uint8, bytes32, bytes32);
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

    /// Invariant: strategy custody is flushed and totalReserved returns to 0 after completion or cancellation of every strategy.
    function testStrategiesReleaseAllReservesOnCompletionOrCancel() public {
        vm.deal(address(this), 1000 ether);

        // 1. QuadraticFundingStrategy: zero-match completion flushes JIT custody and leaves totalReserved == 0.
        uint256 oraclePk = 0xA11CE;
        AlloPool qfPool = new AlloPool(address(this));
        QuadraticFundingStrategy qf = new QuadraticFundingStrategy(address(qfPool), 1 days, vm.addr(oraclePk));
        qfPool.setStrategy(address(qf));
        qf.fundMatching{value: 20 ether}();
        qf.registerRecipient(RCPT);
        uint256 deadline = block.timestamp + 1 hours;
        address donor = address(0xD001);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(oraclePk, qf.donorDigest(donor, deadline));
        vm.deal(donor, 1 ether);
        vm.prank(donor);
        qf.contribute{value: 1 ether}(RCPT, deadline, abi.encodePacked(r, s, v));
        require(address(qf).balance == 21 ether, "qf custody mismatch");
        require(qfPool.totalReserved() == 0, "qf should use JIT custody");
        vm.warp(block.timestamp + 2 days);
        qf.calculateMatching();
        require(address(qf).balance == 0, "qf custody not flushed after finalize");
        require(qfPool.totalReserved() == 0, "qf totalReserved != 0 after finalize");
        require(qfPool.availableBalance() == 20 ether, "qf unallocated matching not available");

        // 2. RetroFundingStrategy: finalize (with remainder) and cancelRound+reclaim clear custody and totalReserved.
        AlloPool retroFinPool = new AlloPool(address(this));
        RetroFundingStrategy retroFin = new RetroFundingStrategy(address(retroFinPool), 1 days, 1);
        retroFinPool.setStrategy(address(retroFin));
        retroFin.fund{value: 10 ether}();
        retroFin.registerProject(address(0xF1));
        retroFin.registerProject(address(0xF2));
        retroFin.registerProject(address(0xF3));
        retroFin.addEvaluator(address(0xE1));
        vm.prank(address(0xE1));
        retroFin.submitScore(address(0xF1), 10);
        vm.prank(address(0xE1));
        retroFin.submitScore(address(0xF2), 10);
        vm.prank(address(0xE1));
        retroFin.submitScore(address(0xF3), 10);
        require(address(retroFin).balance == 10 ether, "retro fin custody mismatch");

        AlloPool retroCanPool = new AlloPool(address(this));
        RetroFundingStrategy retroCan = new RetroFundingStrategy(address(retroCanPool), 1 days, 2);
        retroCanPool.setStrategy(address(retroCan));
        retroCan.fund{value: 15 ether}();
        require(address(retroCan).balance == 15 ether, "retro cancel custody mismatch");

        vm.warp(retroFin.scoringDeadline() + 1);
        retroFin.finalize();
        retroCan.cancelRound();
        retroCan.reclaimCancelledFunding(address(0x7EA5));
        require(address(retroFin).balance == 0, "retro custody not flushed after finalize");
        require(retroFinPool.totalReserved() == 0, "retro totalReserved != 0 after finalize");
        require(retroFinPool.availableBalance() == 1, "retro rounding remainder not available");
        require(address(retroCan).balance == 0, "retro custody not reclaimed after cancel");
        require(retroCanPool.totalReserved() == 0, "retro totalReserved != 0 after cancel");

        // 3. FutarchyGovernor: YES and NO executions both clear totalReserved.
        FutarchyStrategy fut = new FutarchyStrategy();
        AlloPool govPool = new AlloPool(address(this));
        FutarchyGovernor gov = new FutarchyGovernor(address(fut), address(govPool));
        govPool.setStrategy(address(gov));
        govPool.deposit{value: 30 ether}();

        bytes32 idYes = keccak256("inv-yes");
        bytes32 idNo = keccak256("inv-no");
        fut.createMarket{value: 10 ether}(idYes, 1 days);
        fut.createMarket{value: 10 ether}(idNo, 1 days);
        gov.propose(idYes, RCPT, 10 ether);
        gov.propose(idNo, RCPT, 20 ether);
        require(govPool.totalReserved() == 30 ether, "gov reserve mismatch");

        address trader = address(0x7001);
        vm.deal(trader, 4 ether);
        vm.prank(trader);
        fut.buy{value: 2 ether}(idYes, true, 2 ether, 0, block.timestamp + 1 hours);
        vm.prank(trader);
        fut.buy{value: 2 ether}(idNo, false, 2 ether, 0, block.timestamp + 1 hours);

        vm.warp(block.timestamp + 2 days);
        fut.resolve(idYes);
        fut.resolve(idNo);
        gov.execute(idYes);
        gov.execute(idNo);
        require(govPool.totalReserved() == 0, "gov totalReserved != 0 after executions");
    }
}
