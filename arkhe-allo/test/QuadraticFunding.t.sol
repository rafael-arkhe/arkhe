// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AlloPool} from "../src/AlloPool.sol";
import {QuadraticFundingStrategy} from "../src/QuadraticFundingStrategy.sol";

/// Minimal cheatcode interface (avoids a forge-std network fetch).
interface Vm {
    function warp(uint256) external;
    function deal(address, uint256) external;
    function prank(address) external;
    function addr(uint256) external returns (address);
    function sign(uint256, bytes32) external returns (uint8, bytes32, bytes32);
    function expectRevert(bytes calldata) external;
}

contract QuadraticFundingTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    AlloPool pool;
    QuadraticFundingStrategy qf;

    uint256 constant ORACLE_PK = 0xA11CE;
    address oracle;

    address constant A = address(0xA11CE); // 4 contributors × 1 ETH
    address constant B = address(0xB0B); // 2 contributors × 2 ETH  (same 4 ETH total)

    function setUp() public {
        oracle = vm.addr(ORACLE_PK);
        pool = new AlloPool(address(this));
        qf = new QuadraticFundingStrategy(address(pool), 1 days, oracle);
        pool.setStrategy(address(qf));
        vm.deal(address(this), 1000 ether);
        qf.fundMatching{value: 100 ether}();
        qf.registerRecipient(A);
        qf.registerRecipient(B);
    }

    function _signDonor(uint256 pk, address donor, uint256 deadline) internal returns (bytes memory) {
        bytes32 digest = qf.donorDigest(donor, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _contribute(address from, address to, uint256 amt) internal {
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _signDonor(ORACLE_PK, from, deadline);
        vm.deal(from, from.balance + amt);
        vm.prank(from);
        qf.contribute{value: amt}(to, deadline, sig);
    }

    function _req(bool cond, string memory why) internal pure {
        require(cond, why);
    }

    /// Core QF property + full funding/distribution accounting.
    function testQfCrowdingAndDistribution() public {
        // A: four distinct 1-ETH contributors
        _contribute(address(0x101), A, 1 ether);
        _contribute(address(0x102), A, 1 ether);
        _contribute(address(0x103), A, 1 ether);
        _contribute(address(0x104), A, 1 ether);
        // B: two distinct 2-ETH contributors (identical 4 ETH raised)
        _contribute(address(0x201), B, 2 ether);
        _contribute(address(0x202), B, 2 ether);

        vm.warp(block.timestamp + 2 days);
        qf.calculateMatching();

        uint256 mA = qf.matchingOf(A);
        uint256 mB = qf.matchingOf(B);

        // Same money raised, but A had more contributors -> strictly more matching.
        _req(mA > mB, "QF broken: crowd not favored");
        // Expected ~75 / ~25 split of the 100 ETH matching pool.
        _req(mA >= 74.5 ether && mA <= 75.5 ether, "mA out of band");
        _req(mB >= 24.5 ether && mB <= 25.5 ether, "mB out of band");

        // Distribution pays contributions (4 ETH each) + matching, exactly once.
        qf.distribute(A);
        qf.distribute(B);
        _req(A.balance == 4 ether + mA, "A payout wrong");
        _req(B.balance == 4 ether + mB, "B payout wrong");
    }

    /// Pool cannot allocate more than it holds (double-spend guard).
    function testAllocateCannotExceedAvailable() public {
        vm.warp(block.timestamp + 2 days);
        qf.calculateMatching(); // no contributions -> nothing allocated, no revert
        _req(pool.totalAllocated() == 0, "should allocate nothing");
    }

    /// Re-distribution is impossible (owed goes to zero).
    function testNoDoubleDistribute() public {
        _contribute(address(0x101), A, 1 ether);
        vm.warp(block.timestamp + 2 days);
        qf.calculateMatching();
        qf.distribute(A);
        vm.expectRevert(bytes("nothing"));
        qf.distribute(A);
    }

    /// Splitting 1 ETH into 100 calls from the same sender must yield the exact same
    /// sumSqrt and matching allocation as a single 1 ETH call from one sender.
    function testSplittingInto100CallsMatchesSingleCall() public {
        address splitter = address(0x301);
        address single = address(0x302);
        address coDonorA = address(0x303);
        address coDonorB = address(0x304);

        // Pair both A and B with an identical 1 ETH co-donor so both have non-zero matching.
        _contribute(coDonorA, A, 1 ether);
        _contribute(coDonorB, B, 1 ether);

        // Splitter sends 1 ETH to A across 100 calls of 0.01 ETH each.
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory splitterSig = _signDonor(ORACLE_PK, splitter, deadline);
        vm.deal(splitter, 1 ether);
        for (uint256 i = 0; i < 100; i++) {
            vm.prank(splitter);
            qf.contribute{value: 0.01 ether}(A, deadline, splitterSig);
        }

        // Single donor sends 1 ETH to B in one call.
        _contribute(single, B, 1 ether);

        _req(qf.contributions(A, splitter) == 1 ether, "splitter cumulative total wrong");
        _req(qf.contributions(B, single) == 1 ether, "single cumulative total wrong");

        (uint256 totA, uint256 sqrtA,,,) = qf.data(A);
        (uint256 totB, uint256 sqrtB,,,) = qf.data(B);
        _req(totA == totB, "total contributions mismatch");
        _req(sqrtA == sqrtB, "sumSqrt inflated by splitting");

        vm.warp(block.timestamp + 2 days);
        qf.calculateMatching();

        uint256 mA = qf.matchingOf(A);
        uint256 mB = qf.matchingOf(B);
        _req(mA == mB, "matching allocation inflated by splitting");
        _req(mA == 50 ether, "expected exact 50/50 split");
    }

    /// A single donor splitting 4 ETH into 100 calls gets 0 raw match and cannot
    /// capture the matching pool from a recipient with multiple distinct donors.
    function testSingleSplitterGetsZeroMatchAgainstCrowd() public {
        _contribute(address(0x101), A, 1 ether);
        _contribute(address(0x102), A, 1 ether);
        _contribute(address(0x103), A, 1 ether);
        _contribute(address(0x104), A, 1 ether);

        address attacker = address(0xBAD1);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory attackerSig = _signDonor(ORACLE_PK, attacker, deadline);
        vm.deal(attacker, 4 ether);
        for (uint256 i = 0; i < 100; i++) {
            vm.prank(attacker);
            qf.contribute{value: 0.04 ether}(B, deadline, attackerSig);
        }

        vm.warp(block.timestamp + 2 days);
        qf.calculateMatching();

        _req(qf.matchingOf(B) == 0, "single donor splitter must receive 0 matching");
        _req(qf.matchingOf(A) == 100 ether, "crowd recipient must receive full matching pool");
    }

    /// Unverified callers (empty signature, forged signature, or another donor's
    /// signature) must revert before mutating state or depositing into the pool.
    function testUnverifiedCallerReverts() public {
        address attacker = address(0xBAD);
        address verified = address(0x101);
        uint256 deadline = block.timestamp + 1 hours;
        vm.deal(attacker, 10 ether);
        uint256 poolBalBefore = address(pool).balance;

        // 1. Empty signature reverts.
        vm.prank(attacker);
        vm.expectRevert(bytes("bad signature"));
        qf.contribute{value: 1 ether}(A, deadline, "");

        // 2. Self-signed forged signature reverts.
        uint256 attackerPk = 0xB0B;
        bytes memory forged = _signDonor(attackerPk, attacker, deadline);
        vm.prank(attacker);
        vm.expectRevert(bytes("bad signature"));
        qf.contribute{value: 1 ether}(A, deadline, forged);

        // 3. Valid oracle signature issued for a different donor reverts.
        bytes memory sigForVerified = _signDonor(ORACLE_PK, verified, deadline);
        vm.prank(attacker);
        vm.expectRevert(bytes("bad signature"));
        qf.contribute{value: 1 ether}(A, deadline, sigForVerified);

        // State and pool balance remain completely untouched.
        (uint256 totA, uint256 sqrtA,,,) = qf.data(A);
        _req(totA == 0 && sqrtA == 0, "state mutated on failed auth");
        _req(qf.contributions(A, attacker) == 0, "contribution recorded on failed auth");
        _req(address(pool).balance == poolBalBefore, "pool balance changed on failed auth");
    }

    /// Dust contributions below minContribution revert.
    function testBelowMinContributionReverts() public {
        address donor = address(0x401);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _signDonor(ORACLE_PK, donor, deadline);
        vm.deal(donor, 1 ether);

        vm.prank(donor);
        vm.expectRevert(bytes("below min"));
        qf.contribute{value: 1}(A, deadline, sig);
    }

    /// Admin can rotate the identity oracle; old oracle signatures stop working.
    function testOracleRotation() public {
        uint256 newOraclePk = 0xCAFE;
        address newOracle = vm.addr(newOraclePk);
        address donor = address(0x501);
        uint256 deadline = block.timestamp + 1 hours;
        vm.deal(donor, 2 ether);

        bytes memory oldSig = _signDonor(ORACLE_PK, donor, deadline);
        qf.setOracle(newOracle);

        vm.prank(donor);
        vm.expectRevert(bytes("bad signature"));
        qf.contribute{value: 1 ether}(A, deadline, oldSig);

        bytes memory newSig = _signDonor(newOraclePk, donor, deadline);
        vm.prank(donor);
        qf.contribute{value: 1 ether}(A, deadline, newSig);
        _req(qf.contributions(A, donor) == 1 ether, "new oracle sig failed");
    }

    /// Expired donor signatures and tampered deadlines must revert fail-closed.
    function testExpiredDonorSignatureReverts() public {
        address donor = address(0x601);
        uint256 deadline = block.timestamp + 30 minutes;
        bytes memory sig = _signDonor(ORACLE_PK, donor, deadline);
        vm.deal(donor, 2 ether);

        // Tampering with deadline breaks the EIP-191 digest binding.
        vm.prank(donor);
        vm.expectRevert(bytes("bad signature"));
        qf.contribute{value: 1 ether}(A, deadline + 1, sig);

        // Advancing past deadline reverts with "expired".
        vm.warp(deadline + 1);
        vm.prank(donor);
        vm.expectRevert(bytes("expired"));
        qf.contribute{value: 1 ether}(A, deadline, sig);
    }

    /// Guardrail #1 consumer test: active round matching + contributions are reserved against
    /// sweepAvailable(), rounding dust is released on finalize, and post-finalize fundMatching reverts.
    function testSweepCannotDrainActiveRoundAndPostFinalizeFundReverts() public {
        address treasury = address(0x7EA5);

        // Matching pool (100 ETH) is already reserved after setUp().
        _req(pool.totalReserved() == 100 ether, "matching pool not reserved");
        _req(pool.availableBalance() == 0, "matching pool leaked to available");
        vm.expectRevert(bytes("insufficient available"));
        pool.sweepAvailable(treasury, 1);

        // Contributions are also reserved immediately on deposit.
        // 3 equal-score recipients with 100 ETH matching leave 1 wei rounding remainder.
        address c = address(0xC0C);
        qf.registerRecipient(c);
        _contribute(address(0x701), A, 1 ether);
        _contribute(address(0x702), A, 1 ether);
        _contribute(address(0x703), B, 1 ether);
        _contribute(address(0x704), B, 1 ether);
        _contribute(address(0x705), c, 1 ether);
        _contribute(address(0x706), c, 1 ether);

        _req(pool.totalReserved() == 106 ether, "contributions not reserved");
        _req(pool.availableBalance() == 0, "contributions leaked to available");
        vm.expectRevert(bytes("insufficient available"));
        pool.sweepAvailable(treasury, 1);

        // Finalize allocates contributions + matching and releases rounding dust (1 wei).
        vm.warp(block.timestamp + 2 days);
        qf.calculateMatching();

        _req(pool.totalReserved() == 0, "reserve not cleared on finalize");
        uint256 dust = 100 ether - (qf.matchingOf(A) + qf.matchingOf(B) + qf.matchingOf(c));
        _req(dust == 1, "expected 1 wei rounding dust");
        _req(pool.availableBalance() == dust, "rounding dust not released");

        // Admin can sweep only the unallocated dust, not recipient allocations.
        vm.expectRevert(bytes("insufficient available"));
        pool.sweepAvailable(treasury, dust + 1);
        pool.sweepAvailable(treasury, dust);
        _req(treasury.balance == dust, "dust sweep failed");

        // Post-finalize fundMatching must revert fail-closed.
        vm.expectRevert(bytes("finalized"));
        qf.fundMatching{value: 1 ether}();

        // All recipients still receive their full contributions + matching.
        qf.distribute(A);
        qf.distribute(B);
        qf.distribute(c);
        _req(A.balance == 2 ether + qf.matchingOf(A), "A payout wrong");
        _req(B.balance == 2 ether + qf.matchingOf(B), "B payout wrong");
        _req(c.balance == 2 ether + qf.matchingOf(c), "C payout wrong");
        _req(address(pool).balance == 0, "pool should be empty after distribution");
    }
}
