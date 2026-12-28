// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AlloPool} from "../src/AlloPool.sol";
import {DirectToContractIncentives} from "../src/DirectToContractIncentives.sol";

interface Vm {
    function deal(address, uint256) external;
    function prank(address) external;
    function warp(uint256) external;
    function addr(uint256) external returns (address);
    function sign(uint256, bytes32) external returns (uint8, bytes32, bytes32);
    function expectRevert(bytes calldata) external;
}

contract IncentivesTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    AlloPool pool;
    DirectToContractIncentives inc;

    uint256 constant ORACLE_PK = 0xA11CE;
    address oracle;
    bytes32 constant RULE = keccak256("github-star");

    function setUp() public {
        oracle = vm.addr(ORACLE_PK);
        pool = new AlloPool(address(this));
        inc = new DirectToContractIncentives(address(pool), oracle);
        pool.setStrategy(address(inc));
        vm.deal(address(this), 1000 ether);
        pool.deposit{value: 100 ether}();
        inc.createRule(RULE, 1 ether, 100 ether); // 1 ETH per unit, 100 ETH cap
    }

    function _req(bool c, string memory why) internal pure {
        require(c, why);
    }

    /// Build an oracle signature for (claimant, RULE, units, nonce, deadline).
    function _sign(uint256 pk, address claimant, uint256 units, uint256 nonce, uint256 deadline)
        internal
        returns (bytes memory)
    {
        bytes32 digest = inc.digestFor(claimant, RULE, units, nonce, deadline);
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    /// Happy path: a valid oracle signature pays the claimant via the pool.
    function testValidSignedClaimPays() public {
        address alice = address(0xA1);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(ORACLE_PK, alice, 5, 1, deadline);
        vm.prank(alice);
        inc.claim(RULE, 5, 1, deadline, sig);
        _req(alice.balance == 5 ether, "claimant not paid 5 ETH");
    }

    /// THE FIX: an attacker with no valid oracle signature cannot claim anything.
    /// (This is what the old public `claimReward` allowed — see the drain demo.)
    function testUnsignedAttackerReverts() public {
        address attacker = address(0xBAD);
        uint256 deadline = block.timestamp + 1 hours;
        // attacker self-signs with their own key (not the oracle)
        uint256 attackerPk = 0xB0B;
        bytes memory forged = _sign(attackerPk, attacker, 100, 1, deadline);
        vm.prank(attacker);
        vm.expectRevert(bytes("bad signature"));
        inc.claim(RULE, 100, 1, deadline, forged);
        _req(attacker.balance == 0, "attacker should have nothing");
    }

    /// A valid signature cannot be replayed (per-user nonce).
    function testSignatureReplayReverts() public {
        address alice = address(0xA1);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(ORACLE_PK, alice, 5, 7, deadline);
        vm.prank(alice);
        inc.claim(RULE, 5, 7, deadline, sig);
        vm.prank(alice);
        vm.expectRevert(bytes("nonce used"));
        inc.claim(RULE, 5, 7, deadline, sig);
    }

    /// A signature issued for Alice cannot be used by Bob (claimant is bound in).
    function testSignatureBoundToClaimant() public {
        address alice = address(0xA1);
        address bob = address(0xB2);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sigForAlice = _sign(ORACLE_PK, alice, 5, 3, deadline);
        vm.prank(bob);
        vm.expectRevert(bytes("bad signature"));
        inc.claim(RULE, 5, 3, deadline, sigForAlice);
    }

    /// The reward cap is enforced even with a valid signature.
    function testCapEnforced() public {
        address whale = address(0xA1);
        uint256 deadline = block.timestamp + 1 hours;
        bytes memory sig = _sign(ORACLE_PK, whale, 101, 1, deadline); // 101 ETH > 100 cap
        vm.prank(whale);
        vm.expectRevert(bytes("cap"));
        inc.claim(RULE, 101, 1, deadline, sig);
    }

    /// Consumer test: expired signatures revert and deactivated rules block claims until re-enabled.
    function testExpiredSignatureRevertsAndDeactivatedRuleBlocksClaim() public {
        address alice = address(0xA1);
        uint256 deadline = block.timestamp + 100;
        bytes memory expiredSig = _sign(ORACLE_PK, alice, 5, 1, deadline);

        vm.warp(deadline + 1);
        vm.prank(alice);
        vm.expectRevert(bytes("expired"));
        inc.claim(RULE, 5, 1, deadline, expiredSig);

        // Fresh signature is blocked when rule is deactivated.
        uint256 freshDeadline = block.timestamp + 100;
        bytes memory freshSig = _sign(ORACLE_PK, alice, 5, 2, freshDeadline);
        inc.setRuleActive(RULE, false);

        vm.prank(alice);
        vm.expectRevert(bytes("inactive"));
        inc.claim(RULE, 5, 2, freshDeadline, freshSig);

        // Re-enabling the rule allows the fresh signature to settle.
        inc.setRuleActive(RULE, true);
        vm.prank(alice);
        inc.claim(RULE, 5, 2, freshDeadline, freshSig);
        _req(alice.balance == 5 ether, "claimant not paid after reactivating rule");
    }

    /// Consumer test: updateRuleCap enforces totalRewarded floor and updates cap dynamically.
    function testUpdateRuleCapEnforcesFloorAndUpdatesLimit() public {
        address alice = address(0xA1);
        uint256 deadline = block.timestamp + 1 hours;

        bytes memory sig1 = _sign(ORACLE_PK, alice, 5, 1, deadline);
        vm.prank(alice);
        inc.claim(RULE, 5, 1, deadline, sig1);

        // Cannot lower cap below already rewarded amount (5 ether).
        vm.expectRevert(bytes("below rewarded"));
        inc.updateRuleCap(RULE, 4 ether);

        // Tightening cap to totalRewarded blocks further claims.
        inc.updateRuleCap(RULE, 5 ether);
        bytes memory sig2 = _sign(ORACLE_PK, alice, 1, 2, deadline);
        vm.prank(alice);
        vm.expectRevert(bytes("cap"));
        inc.claim(RULE, 1, 2, deadline, sig2);

        // Raising cap allows the claim to proceed.
        inc.updateRuleCap(RULE, 10 ether);
        vm.prank(alice);
        inc.claim(RULE, 1, 2, deadline, sig2);
        _req(alice.balance == 6 ether, "claimant not paid after cap increase");
    }
}
