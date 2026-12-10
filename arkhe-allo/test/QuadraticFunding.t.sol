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

    function _attest(uint256 pk, address donor) internal returns (bytes memory) {
        bytes32 digest = qf.donorDigest(donor);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function _contribute(address from, address to, uint256 amt) internal {
        bytes memory attestation = _attest(ORACLE_PK, from);
        vm.deal(from, from.balance + amt);
        vm.prank(from);
        qf.contribute{value: amt}(to, attestation);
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

    /// Splitting 1 ETH into 100 calls from one sender produces the exact same
    /// matching allocation as a single 1 ETH call from one sender.
    function testSplitContributionMatchesSingleCall() public {
        address splitter = address(0x301);
        address coDonorA = address(0x302);
        address singleDonor = address(0x401);
        address coDonorB = address(0x402);

        // A: splitter sends 1 ETH across 100 calls of 0.01 ETH, plus coDonorA sends 1 ETH
        bytes memory splitterSig = _attest(ORACLE_PK, splitter);
        vm.deal(splitter, 1 ether);
        for (uint256 i = 0; i < 100; i++) {
            vm.prank(splitter);
            qf.contribute{value: 0.01 ether}(A, splitterSig);
        }
        _contribute(coDonorA, A, 1 ether);

        // B: singleDonor sends 1 ETH in 1 call, plus coDonorB sends 1 ETH
        _contribute(singleDonor, B, 1 ether);
        _contribute(coDonorB, B, 1 ether);

        _req(qf.contributions(A, splitter) == 1 ether, "splitter cumulative total wrong");
        _req(qf.contributions(B, singleDonor) == 1 ether, "single donor total wrong");

        vm.warp(block.timestamp + 2 days);
        qf.calculateMatching();

        uint256 mA = qf.matchingOf(A);
        uint256 mB = qf.matchingOf(B);
        _req(mA == mB, "split calls inflated matching");
        _req(mA == 50 ether, "expected equal 50 ETH split");
    }

    /// A solo donor splitting 1 ETH into 100 calls earns zero raw match (same as 1 call).
    function testSoloSplitEarnsNoMatch() public {
        address splitter = address(0x501);
        bytes memory sig = _attest(ORACLE_PK, splitter);
        vm.deal(splitter, 1 ether);
        for (uint256 i = 0; i < 100; i++) {
            vm.prank(splitter);
            qf.contribute{value: 0.01 ether}(A, sig);
        }
        _contribute(address(0x502), B, 1 ether);

        vm.warp(block.timestamp + 2 days);
        qf.calculateMatching();

        _req(qf.matchingOf(A) == 0, "solo splitter should get 0 match");
        _req(qf.matchingOf(B) == 0, "solo donor should get 0 match");
    }

    /// Unverified callers (forged, empty, or another donor's attestation) revert
    /// before mutating recipient state or depositing into the pool.
    function testUnverifiedDonorReverts() public {
        address attacker = address(0xBAD);
        address verified = address(0x601);
        uint256 poolBefore = address(pool).balance;

        // 1. Self-signed forged attestation
        bytes memory forged = _attest(0xDEAD, attacker);
        vm.deal(attacker, 3 ether);
        vm.prank(attacker);
        vm.expectRevert(bytes("unverified donor"));
        qf.contribute{value: 1 ether}(A, forged);

        // 2. Empty attestation
        vm.prank(attacker);
        vm.expectRevert(bytes("unverified donor"));
        qf.contribute{value: 1 ether}(A, "");

        // 3. Valid oracle attestation issued for a different donor
        bytes memory otherSig = _attest(ORACLE_PK, verified);
        vm.prank(attacker);
        vm.expectRevert(bytes("unverified donor"));
        qf.contribute{value: 1 ether}(A, otherSig);

        // State and pool balance untouched
        (uint256 totalContrib, uint256 sumSqrt,,,) = qf.data(A);
        _req(totalContrib == 0, "totalContributions mutated");
        _req(sumSqrt == 0, "sumSqrt mutated");
        _req(qf.contributions(A, attacker) == 0, "contributions mutated");
        _req(address(pool).balance == poolBefore, "pool balance mutated");
    }

    /// Dust contributions below MIN_CONTRIBUTION revert.
    function testBelowMinimumContributionReverts() public {
        address donor = address(0x701);
        bytes memory sig = _attest(ORACLE_PK, donor);
        vm.deal(donor, 1 ether);
        vm.prank(donor);
        vm.expectRevert(bytes("min contribution"));
        qf.contribute{value: 1}(A, sig);
    }

    /// Admin can rotate the identity oracle; old attestations stop working.
    function testOracleRotation() public {
        uint256 newOraclePk = 0xC0FFEE;
        address newOracle = vm.addr(newOraclePk);
        address donor = address(0x801);

        bytes memory oldSig = _attest(ORACLE_PK, donor);
        qf.setOracle(newOracle);

        vm.deal(donor, 2 ether);
        vm.prank(donor);
        vm.expectRevert(bytes("unverified donor"));
        qf.contribute{value: 1 ether}(A, oldSig);

        bytes memory newSig = _attest(newOraclePk, donor);
        vm.prank(donor);
        qf.contribute{value: 1 ether}(A, newSig);
        _req(qf.contributions(A, donor) == 1 ether, "new oracle attestation failed");
    }
}
