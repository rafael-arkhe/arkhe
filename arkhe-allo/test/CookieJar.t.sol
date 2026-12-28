// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AlloPool} from "../src/AlloPool.sol";
import {CookieJar, ICookieJar} from "../src/CookieJar.sol";

interface Vm {
    function deal(address, uint256) external;
    function prank(address) external;
    function warp(uint256) external;
    function expectRevert(bytes calldata) external;
    function expectEmit(bool, bool, bool, bool) external;
}

contract CookieJarTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    AlloPool pool;
    CookieJar jar;
    address constant ALICE = address(0xA11CE);
    address constant TRUSTED_2 = address(0xB0B);
    address constant TRUSTED_3 = address(0xCAFE);

    function setUp() public {
        vm.warp(1_700_000_000); // realistic epoch so cooldown math isn't near t=0
        pool = new AlloPool(address(this));
        jar = new CookieJar(address(pool), 50 ether, 1 days);
        jar.grantRole(jar.TRUSTED_ROLE(), TRUSTED_2);
        pool.setStrategy(address(jar));
        vm.deal(address(this), 1000 ether);
        pool.deposit{value: 100 ether}();
    }

    function _req(bool c, string memory why) internal pure {
        require(c, why);
    }

    function _claim(address who, uint256 amount) internal returns (uint256) {
        vm.prank(who);
        return jar.claimGrant("work", amount);
    }

    function _endorseAs(address approver, address contributor, uint256 idx) internal {
        vm.prank(approver);
        jar.approveAndDistribute(contributor, idx);
    }

    /// THE FIX: a pending (unapproved) grant does NOT lock pool accounting.
    function testPendingGrantDoesNotLockPool() public {
        _claim(ALICE, 40 ether);
        _req(pool.availableBalance() == 100 ether, "pending grant locked the pool");
        _req(pool.totalAllocated() == 0, "nothing should be allocated yet");
    }

    /// Consumer guardrail test: a single TRUSTED_ROLE cannot drain the pool alone.
    /// Fails immediately if the 2-of-N multi-sig approval threshold is removed.
    function testSingleTrustedRoleCannotDrainPoolAlone() public {
        uint256 idx = _claim(ALICE, 40 ether);

        vm.expectEmit(true, true, true, true);
        emit ICookieJar.GrantEndorsed(ALICE, idx, address(this), 1);
        jar.approveAndDistribute(ALICE, idx);

        _req(jar.approvalThreshold() == 2, "default threshold must be 2");
        _req(jar.grantApprovals(ALICE, idx) == 1, "first endorsement count wrong");
        _req(jar.hasEndorsed(ALICE, idx, address(this)), "endorsement flag not set");
        _req(ALICE.balance == 0, "single TRUSTED_ROLE paid contributor alone");
        _req(pool.availableBalance() == 100 ether, "single TRUSTED_ROLE drained pool alone");
        _req(pool.totalAllocated() == 0, "single TRUSTED_ROLE allocated pool alone");
        (, bool approved, bool distributed) = jar.grantView(ALICE, idx);
        _req(!approved && !distributed, "single endorsement must not approve or distribute");

        // Same TRUSTED_ROLE cannot endorse twice to bypass 2-of-N
        vm.expectRevert(bytes("already endorsed"));
        jar.approveAndDistribute(ALICE, idx);
        _req(ALICE.balance == 0 && pool.availableBalance() == 100 ether, "duplicate endorsement drained pool");
    }

    /// Approval allocates + distributes only after 2 distinct TRUSTED_ROLE endorsements.
    function testApproveFreesAndPays() public {
        uint256 idx = _claim(ALICE, 40 ether);
        jar.approveAndDistribute(ALICE, idx);
        _req(ALICE.balance == 0, "first endorsement should not pay yet");

        vm.expectEmit(true, true, true, true);
        emit ICookieJar.GrantEndorsed(ALICE, idx, TRUSTED_2, 2);
        _endorseAs(TRUSTED_2, ALICE, idx);

        _req(jar.grantApprovals(ALICE, idx) == 2, "second endorsement count wrong");
        _req(ALICE.balance == 40 ether, "contributor not paid on 2nd approval");
        _req(pool.availableBalance() == 60 ether, "available not reduced by paid grant");
        (, bool approved, bool distributed) = jar.grantView(ALICE, idx);
        _req(approved && distributed, "grant flags wrong");
    }

    /// A rejected grant strands nothing and pays nothing.
    function testRejectStrandsNothing() public {
        uint256 idx = _claim(ALICE, 40 ether);
        jar.reject(ALICE, idx);
        _req(pool.availableBalance() == 100 ether, "reject should not touch pool");
        vm.expectRevert(bytes("empty"));
        jar.approveAndDistribute(ALICE, idx);
    }

    function testNoDoubleApprove() public {
        uint256 idx = _claim(ALICE, 40 ether);
        jar.approveAndDistribute(ALICE, idx);
        _endorseAs(TRUSTED_2, ALICE, idx);

        jar.grantRole(jar.TRUSTED_ROLE(), TRUSTED_3);
        vm.prank(TRUSTED_3);
        vm.expectRevert(bytes("approved"));
        jar.approveAndDistribute(ALICE, idx);
    }

    function testExpiredGrantCannotBeApproved() public {
        uint256 idx = _claim(ALICE, 40 ether);
        jar.approveAndDistribute(ALICE, idx);
        _req(jar.grantApprovals(ALICE, idx) == 1, "first endorsement should succeed before expiry");

        vm.warp(block.timestamp + jar.grantExpiry() + 1);
        vm.prank(TRUSTED_2);
        vm.expectRevert(bytes("expired"));
        jar.approveAndDistribute(ALICE, idx);

        _req(ALICE.balance == 0, "expired grant paid contributor");
        _req(pool.availableBalance() == 100 ether, "expired grant touched pool");
    }

    function testApprovalThresholdCannotDropBelowTwo() public {
        vm.expectRevert(bytes("threshold < 2"));
        jar.setApprovalThreshold(1);

        jar.grantRole(jar.TRUSTED_ROLE(), TRUSTED_3);
        jar.setApprovalThreshold(3);
        _req(jar.approvalThreshold() == 3, "threshold not updated to 3");

        uint256 idx = _claim(ALICE, 20 ether);
        jar.approveAndDistribute(ALICE, idx);
        _endorseAs(TRUSTED_2, ALICE, idx);
        _req(ALICE.balance == 0, "paid before 3rd endorsement");

        _endorseAs(TRUSTED_3, ALICE, idx);
        _req(ALICE.balance == 20 ether, "not paid on 3rd endorsement");
    }

    function testSetGrantExpiryEnforcesPositiveAndUpdates() public {
        vm.expectRevert(bytes("expiry"));
        jar.setGrantExpiry(0);

        jar.setGrantExpiry(2 days);
        _req(jar.grantExpiry() == 2 days, "grantExpiry not updated");

        uint256 idx = _claim(ALICE, 10 ether);
        vm.warp(block.timestamp + 2 days + 1);
        vm.expectRevert(bytes("expired"));
        jar.approveAndDistribute(ALICE, idx);
    }

    function testCooldownEnforced() public {
        _claim(ALICE, 10 ether);
        vm.prank(ALICE);
        vm.expectRevert(bytes("cooldown"));
        jar.claimGrant("again", 10 ether);
        // after cooldown, a second claim works
        vm.warp(block.timestamp + 2 days);
        uint256 idx2 = _claim(ALICE, 10 ether);
        _req(idx2 == 1, "second grant index wrong");
    }

    function testMaxGrantEnforced() public {
        vm.prank(ALICE);
        vm.expectRevert(bytes("amount"));
        jar.claimGrant("greedy", 51 ether); // > 50 maxGrant
    }
}
