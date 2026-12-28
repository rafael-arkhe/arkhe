// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AlloPool} from "../src/AlloPool.sol";
import {RetroFundingStrategy} from "../src/RetroFundingStrategy.sol";

interface Vm {
    function warp(uint256) external;
    function deal(address, uint256) external;
    function prank(address) external;
    function expectRevert() external;
    function expectRevert(bytes calldata) external;
}

contract RetroFundingTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    AlloPool pool;
    RetroFundingStrategy retro;

    address constant P1 = address(0xF1);
    address constant P2 = address(0xF2);

    function setUp() public {
        pool = new AlloPool(address(this));
        retro = new RetroFundingStrategy(address(pool), 1 days, 1);
        pool.setStrategy(address(retro));
        vm.deal(address(this), 1000 ether);
        retro.fund{value: 100 ether}();
        retro.registerProject(P1);
        retro.registerProject(P2);
    }

    function _req(bool c, string memory why) internal pure {
        require(c, why);
    }

    function _evaluator(uint160 i) internal pure returns (address) {
        return address(uint160(0xE000) + i);
    }

    /// THE FIX: FIVE evaluators — more than the original hard cap of 3 — all
    /// participate. Under the buggy design the 4th evaluator was locked out.
    function testMoreThanThreeEvaluatorsAllScore() public {
        for (uint160 i = 0; i < 5; i++) {
            retro.addEvaluator(_evaluator(i));
        }
        _req(retro.evaluatorCount() == 5, "should have 5 evaluators");

        // Every one of the 5 can score both projects (no lock-out for #4, #5).
        for (uint160 i = 0; i < 5; i++) {
            vm.prank(_evaluator(i));
            retro.submitScore(P1, 80);
            vm.prank(_evaluator(i));
            retro.submitScore(P2, 20);
        }
        _req(retro.totalScore(P1) == 400, "P1 score (5*80)");
        _req(retro.totalScore(P2) == 100, "P2 score (5*20)");
    }

    /// Payout is proportional to total score, then claimable.
    function testProportionalPayoutAndClaim() public {
        for (uint160 i = 0; i < 5; i++) {
            retro.addEvaluator(_evaluator(i));
            vm.prank(_evaluator(i));
            retro.submitScore(P1, 80);
            vm.prank(_evaluator(i));
            retro.submitScore(P2, 20);
        }
        vm.warp(retro.scoringDeadline() + 1);
        retro.finalize();
        // 400:100 of 100 ETH -> 80 / 20
        _req(retro.allocated(P1) == 80 ether, "P1 alloc");
        _req(retro.allocated(P2) == 20 ether, "P2 alloc");

        retro.claim(P1);
        retro.claim(P2);
        _req(P1.balance == 80 ether, "P1 payout");
        _req(P2.balance == 20 ether, "P2 payout");
    }

    /// An evaluator cannot score the same project twice.
    function testDoubleScoreReverts() public {
        retro.addEvaluator(_evaluator(0));
        vm.prank(_evaluator(0));
        retro.submitScore(P1, 50);
        vm.prank(_evaluator(0));
        vm.expectRevert(bytes("scored"));
        retro.submitScore(P1, 50);
    }

    /// A non-evaluator cannot submit scores (OZ AccessControl custom-error revert).
    function testNonEvaluatorCannotScore() public {
        vm.prank(address(0xDEAD));
        vm.expectRevert();
        retro.submitScore(P1, 50);
    }

    /// No double claim.
    function testNoDoubleClaim() public {
        retro.addEvaluator(_evaluator(0));
        vm.prank(_evaluator(0));
        retro.submitScore(P1, 50);
        vm.warp(retro.scoringDeadline() + 1);
        retro.finalize();
        retro.claim(P1);
        vm.expectRevert(bytes("nothing"));
        retro.claim(P1);
    }

    /// Guardrail #1 consumer test: each evaluator has a fixed 100-point budget across all projects.
    function testEvaluatorCannotExceed100PointBudget() public {
        address p3 = address(0xF3);
        retro.registerProject(p3);
        address ev = _evaluator(0);
        retro.addEvaluator(ev);

        vm.prank(ev);
        retro.submitScore(P1, 60);
        _req(retro.evaluatorPointsUsed(ev) == 60, "points used should be 60");
        _req(retro.participatingEvaluatorCount() == 1, "should count 1 participant");

        // 60 + 41 = 101 > MAX_POINTS_PER_EVALUATOR (100) must revert.
        vm.prank(ev);
        vm.expectRevert(bytes("budget exceeded"));
        retro.submitScore(P2, 41);

        // Exact remaining budget (40) succeeds without double-counting participation.
        vm.prank(ev);
        retro.submitScore(P2, 40);
        _req(retro.evaluatorPointsUsed(ev) == retro.MAX_POINTS_PER_EVALUATOR(), "points used should be 100");
        _req(retro.participatingEvaluatorCount() == 1, "participant must not be double-counted");

        // Any further allocation to a third project reverts.
        vm.prank(ev);
        vm.expectRevert(bytes("budget exceeded"));
        retro.submitScore(p3, 1);
    }

    /// Guardrail #1 consumer test: finalize reverts until minEvaluatorQuorum distinct evaluators participate.
    function testFinalizeRequiresQuorum() public {
        AlloPool qPool = new AlloPool(address(this));
        RetroFundingStrategy qRetro = new RetroFundingStrategy(address(qPool), 1 days, 3);
        qPool.setStrategy(address(qRetro));
        qRetro.fund{value: 100 ether}();
        qRetro.registerProject(P1);
        qRetro.registerProject(P2);

        for (uint160 i = 0; i < 3; i++) {
            qRetro.addEvaluator(_evaluator(i));
        }

        // Only 2 of 3 required evaluators score before the deadline.
        for (uint160 i = 0; i < 2; i++) {
            vm.prank(_evaluator(i));
            qRetro.submitScore(P1, 80);
            vm.prank(_evaluator(i));
            qRetro.submitScore(P2, 20);
        }

        vm.warp(qRetro.scoringDeadline() + 1);
        vm.expectRevert(bytes("quorum not met"));
        qRetro.finalize();

        // A round where all 3 evaluators participate finalizes cleanly in O(N).
        AlloPool okPool = new AlloPool(address(this));
        RetroFundingStrategy okRetro = new RetroFundingStrategy(address(okPool), 1 days, 3);
        okPool.setStrategy(address(okRetro));
        okRetro.fund{value: 100 ether}();
        okRetro.registerProject(P1);
        okRetro.registerProject(P2);

        for (uint160 i = 0; i < 3; i++) {
            okRetro.addEvaluator(_evaluator(i));
            vm.prank(_evaluator(i));
            okRetro.submitScore(P1, 75);
            vm.prank(_evaluator(i));
            okRetro.submitScore(P2, 25);
        }

        vm.warp(okRetro.scoringDeadline() + 1);
        okRetro.finalize();
        _req(okRetro.allocated(P1) == 75 ether, "P1 quorum alloc");
        _req(okRetro.allocated(P2) == 25 ether, "P2 quorum alloc");
    }

    /// Scoring is rejected after scoringDeadline, and finalize is rejected before scoringDeadline.
    function testFinalizeRequiresScoringDeadlinePassed() public {
        address ev = _evaluator(0);
        retro.addEvaluator(ev);
        vm.prank(ev);
        retro.submitScore(P1, 50);

        vm.expectRevert(bytes("scoring active"));
        retro.finalize();

        vm.warp(retro.scoringDeadline() + 1);
        vm.prank(ev);
        vm.expectRevert(bytes("scoring ended"));
        retro.submitScore(P2, 50);

        retro.finalize();
        _req(retro.finalized(), "should finalize after deadline");
    }

    /// A round that misses quorum after the deadline can be cancelled and its pool swept.
    function testCancelRoundWhenQuorumNotMet() public {
        AlloPool qPool = new AlloPool(address(this));
        RetroFundingStrategy qRetro = new RetroFundingStrategy(address(qPool), 1 days, 3);
        qPool.setStrategy(address(qRetro));
        qRetro.fund{value: 100 ether}();
        qRetro.registerProject(P1);
        qRetro.addEvaluator(_evaluator(0));

        vm.prank(_evaluator(0));
        qRetro.submitScore(P1, 50);

        // Also prepare a second round (`retro`, quorum 1) that meets quorum before the deadline.
        retro.addEvaluator(_evaluator(0));
        vm.prank(_evaluator(0));
        retro.submitScore(P1, 50);

        // Cannot cancel while scoring window is still active.
        vm.expectRevert(bytes("scoring active"));
        qRetro.cancelRound();

        vm.warp(qRetro.scoringDeadline() + 1);
        qRetro.cancelRound();
        _req(qRetro.cancelled(), "round should be cancelled");

        vm.expectRevert(bytes("cancelled"));
        qRetro.finalize();

        vm.expectRevert(bytes("cancelled"));
        qRetro.fund{value: 1 ether}();

        address treasury = address(0xCAFE);
        qRetro.reclaimCancelledFunding(treasury);
        _req(treasury.balance == 100 ether, "treasury should recover funds");
        _req(address(qRetro).balance == 0, "cancelled strategy should hold 0 ETH");

        // A round that met quorum cannot be cancelled.
        vm.expectRevert(bytes("quorum met"));
        retro.cancelRound();
    }

    /// Guardrail #1 consumer test: JIT custody blocks AlloPool.sweepAvailable from draining
    /// an active retro round, and cancelling enables reclaiming held funds once.
    function testSweepCannotDrainActiveRoundAndCancelReleasesReserve() public {
        address treasury = address(0x7EA5);

        // 1. Active round ETH is retained in RetroFundingStrategy custody, not AlloPool.
        _req(address(retro).balance == 100 ether, "funding not held in retro custody");
        _req(pool.availableBalance() == 0, "funding leaked to AlloPool");

        // Pool admin cannot drain active round via sweepAvailable.
        vm.expectRevert(bytes("insufficient available"));
        pool.sweepAvailable(treasury, 1 ether);

        // Cannot reclaim while round is still active (not cancelled).
        vm.expectRevert(bytes("not cancelled"));
        retro.reclaimCancelledFunding(treasury);

        // Unrelated direct deposit into AlloPool can be swept without touching retro custody.
        pool.deposit{value: 5 ether}();
        pool.sweepAvailable(treasury, 5 ether);
        _req(treasury.balance == 5 ether, "unrelated pool sweep failed");
        _req(address(retro).balance == 100 ether, "retro custody touched by pool sweep");

        // Active round finalizes JIT and pays full rewards.
        retro.addEvaluator(_evaluator(0));
        vm.prank(_evaluator(0));
        retro.submitScore(P1, 80);
        vm.prank(_evaluator(0));
        retro.submitScore(P2, 20);
        vm.warp(retro.scoringDeadline() + 1);
        retro.finalize();
        _req(address(retro).balance == 0, "retro custody not flushed JIT on finalize");
        retro.claim(P1);
        retro.claim(P2);
        _req(P1.balance == 80 ether && P2.balance == 20 ether, "JIT retro payouts wrong");

        // 2. A round that misses quorum is cancelled and its local custody is reclaimed once.
        AlloPool cPool = new AlloPool(address(this));
        RetroFundingStrategy cRetro = new RetroFundingStrategy(address(cPool), 1 days, 2);
        cPool.setStrategy(address(cRetro));
        cRetro.fund{value: 60 ether}();
        cRetro.registerProject(P1);
        cRetro.addEvaluator(_evaluator(0));
        vm.prank(_evaluator(0));
        cRetro.submitScore(P1, 50);

        vm.expectRevert(bytes("insufficient available"));
        cPool.sweepAvailable(treasury, 1 ether);

        vm.warp(cRetro.scoringDeadline() + 1);
        cRetro.cancelRound();

        // Non-admin cannot reclaim; zero recipient reverts.
        vm.prank(address(0xDEAD));
        vm.expectRevert();
        cRetro.reclaimCancelledFunding(treasury);

        vm.expectRevert(bytes("recipient"));
        cRetro.reclaimCancelledFunding(address(0));

        // Admin reclaims full cancelled funding; double reclaim reverts.
        cRetro.reclaimCancelledFunding(treasury);
        _req(treasury.balance == 65 ether, "cancelled funding not reclaimed");
        _req(cRetro.fundingPool() == 0, "fundingPool not zeroed");
        _req(address(cRetro).balance == 0, "cRetro balance not zero");

        vm.expectRevert(bytes("nothing"));
        cRetro.reclaimCancelledFunding(treasury);
    }

    /// Zero score is rejected and never inflates evaluator quorum participation.
    function testZeroScoreReverts() public {
        retro.addEvaluator(_evaluator(0));
        vm.prank(_evaluator(0));
        vm.expectRevert(bytes("score range"));
        retro.submitScore(P1, 0);
        _req(retro.participatingEvaluatorCount() == 0, "zero score must not count");
    }
}
