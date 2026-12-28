// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {FutarchyStrategy} from "../src/FutarchyStrategy.sol";

interface Vm {
    function warp(uint256) external;
    function deal(address, uint256) external;
    function prank(address) external;
    function expectRevert(bytes calldata) external;
}

contract FutarchyTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    FutarchyStrategy fut;
    bytes32 constant M = keccak256("proposal-1");

    function setUp() public {
        fut = new FutarchyStrategy();
        vm.deal(address(this), 10_000 ether);
        fut.createMarket{value: 100 ether}(M, 1 days);
    }

    function _buy(address who, bool yes, uint256 amt) internal returns (uint256 sharesOut) {
        vm.deal(who, amt);
        (uint256 y0, uint256 n0) = fut.balances(M, who);
        vm.prank(who);
        fut.buy{value: amt}(M, yes, amt, 0, block.timestamp + 1 hours);
        (uint256 y1, uint256 n1) = fut.balances(M, who);
        sharesOut = yes ? (y1 - y0) : (n1 - n0);
    }

    function _req(bool c, string memory why) internal pure {
        require(c, why);
    }

    /// CONVEXITY: two identical YES buys — the second yields strictly fewer shares.
    /// Under a 1:1 exchange both would return exactly `amt`, so this assertion fails.
    function testConvexPricingBreaks1to1() public {
        uint256 s1 = _buy(address(0x1), true, 10 ether);
        uint256 s2 = _buy(address(0x2), true, 10 ether);
        _req(s1 > 10 ether, "at 50/50, 10 ETH should buy >10 YES"); // 1:1 gives ==10
        _req(s2 < s1, "price impact missing (1:1 would be equal)"); // the key check
    }

    /// PRICE DISCOVERY: buying YES pushes the YES price above 0.5 (started at 0.5).
    /// Under 1:1 reserves never skew, so price is undefined/constant — assertion fails.
    function testYesBuysMovePriceUp() public {
        uint256 p0 = fut.yesPrice(M);
        _req(p0 == 0.5e18, "should start at 0.5");
        _buy(address(0x3), true, 40 ether);
        uint256 p1 = fut.yesPrice(M);
        _req(p1 > 0.55e18, "big YES buy must raise YES price");
        (uint256 ry, uint256 rn) = fut.reserves(M);
        _req(ry < rn, "YES reserve must shrink relative to NO");
    }

    /// quoteBuy must match the realized buy exactly.
    function testQuoteMatchesBuy() public {
        uint256 q = fut.quoteBuy(M, true, 7 ether);
        uint256 got = _buy(address(0x4), true, 7 ether);
        _req(q == got, "quote != realized");
    }

    /// REDEMPTION: winners get 1:1, losers get 0, contract stays solvent.
    function testRedeemPaysWinnersAndIsSolvent() public {
        uint256 yShares = _buy(address(0xBEEF), true, 20 ether);
        _buy(address(0xCAFE), false, 10 ether);

        vm.warp(block.timestamp + 2 days);
        fut.resolve(M); // YES wins via TWAP (> 0.5)

        // YES holder redeems 1:1
        vm.prank(address(0xBEEF));
        fut.redeem(M);
        _req(address(0xBEEF).balance == yShares, "winner payout != shares (1:1)");

        // NO holder gets nothing
        vm.prank(address(0xCAFE));
        vm.expectRevert(bytes("nothing"));
        fut.redeem(M);

        // Solvency: contract still holds at least the unredeemed collateral.
        _req(address(fut).balance == fut.collateralOf(M), "collateral accounting drift");
        _req(address(fut).balance >= 0, "insolvent");
    }

    /// Compras dust abaixo de `minTradeAmount` revertem; a menor compra válida move pouco o preço.
    function testDustBuyBarelyMovesPrice() public {
        uint256 p0 = fut.yesPrice(M);
        vm.deal(address(0x9), 1);
        vm.prank(address(0x9));
        vm.expectRevert(bytes("below min trade"));
        fut.buy{value: 1}(M, true, 1, 0, block.timestamp + 1 hours);
        _req(fut.yesPrice(M) == p0, "reverted dust buy altered price");

        uint256 minAmt = fut.minTradeAmount();
        _buy(address(0x9), true, minAmt);
        uint256 p1 = fut.yesPrice(M);
        // moved by less than 1e-4 of full scale on a 100 ETH pool
        _req(p1 - p0 < 1e14, "min trade buy moved price too much");
    }

    /// LP SURPLUS: LP recovers seed + AMM surplus after resolution without breaking winner redemptions.
    function testLpCanWithdrawSeedAndSurplusWithoutBreakingRedeem() public {
        address lp = address(0x1001);
        uint256 yShares = _buy(address(0xBEEF), true, 20 ether);
        _buy(address(0xCAFE), false, 10 ether);

        // Cannot withdraw before resolution.
        vm.expectRevert(bytes("not resolved"));
        fut.withdrawLpSurplus(M, lp);

        vm.warp(block.timestamp + 2 days);
        fut.resolve(M);

        uint256 collateralBefore = fut.collateralOf(M);
        uint256 expectedSurplus = collateralBefore - yShares;
        _req(expectedSurplus > 0, "expected positive LP surplus");

        // Withdraw LP surplus BEFORE winner redeems.
        fut.withdrawLpSurplus(M, lp);
        _req(lp.balance == expectedSurplus, "LP surplus payout mismatch");
        _req(fut.collateralOf(M) == yShares, "remaining collateral != outstanding winning shares");

        // Second withdrawal must revert (cannot touch winners' collateral).
        vm.expectRevert(bytes("no surplus"));
        fut.withdrawLpSurplus(M, lp);

        // Winner still redeems 100% 1:1.
        vm.prank(address(0xBEEF));
        fut.redeem(M);
        _req(address(0xBEEF).balance == yShares, "winner redemption broken after LP withdraw");
        _req(fut.collateralOf(M) == 0, "collateral should be fully settled");
        _req(address(fut).balance == 0, "ETH balance should be fully settled");
    }

    /// INVARIANT k & TRADER PROTECTION: Math.ceilDiv prevents k erosion; minSharesOut and deadline revert.
    function testInvariantKNeverDecreasesAndSlippageReverts() public {
        (uint256 ry0, uint256 rn0) = fut.reserves(M);
        uint256 k0 = ry0 * rn0;

        // Compras ímpares acima de minTradeAmount preservam reserveYes * reserveNo >= k0 sob ceilDiv.
        uint256 minAmt = fut.minTradeAmount();
        _buy(address(0x11), true, minAmt + 1);
        (uint256 ry1, uint256 rn1) = fut.reserves(M);
        _req(ry1 * rn1 >= k0, "k eroded on odd YES buy");

        _buy(address(0x12), false, minAmt + 3);
        (uint256 ry2, uint256 rn2) = fut.reserves(M);
        _req(ry2 * rn2 >= k0, "k eroded on odd NO buy");

        _buy(address(0x13), true, 17 ether + 7);
        (uint256 ry3, uint256 rn3) = fut.reserves(M);
        _req(ry3 * rn3 >= k0, "k eroded on large YES buy");

        // Slippage protection: minSharesOut > quoteBuy must revert.
        uint256 quoted = fut.quoteBuy(M, true, 5 ether);
        vm.deal(address(0x14), 5 ether);
        vm.prank(address(0x14));
        vm.expectRevert(bytes("slippage"));
        fut.buy{value: 5 ether}(M, true, 5 ether, quoted + 1, block.timestamp + 1 hours);

        // Deadline protection: expired deadline must revert.
        vm.warp(block.timestamp + 10);
        vm.prank(address(0x14));
        vm.expectRevert(bytes("expired"));
        fut.buy{value: 5 ether}(M, true, 5 ether, 0, block.timestamp - 1);

        // Exact minSharesOut at exact deadline succeeds.
        vm.prank(address(0x14));
        fut.buy{value: 5 ether}(M, true, 5 ether, quoted, block.timestamp);
        (uint256 yGot,) = fut.balances(M, address(0x14));
        _req(yGot == quoted, "exact minSharesOut buy mismatch");
    }

    /// TWAP RESOLUTION: outcome is derived from accumulated TWAP price, resisting last-minute spot manipulation.
    function testResolveDerivedFromTwapPrice() public {
        // Push YES price well above 0.5 and hold for 23 hours.
        _buy(address(0xA1), true, 40 ether);
        _req(fut.yesPrice(M) > 0.6e18, "YES price should exceed 0.6");
        vm.warp(block.timestamp + 23 hours);

        // Last-hour attacker crashes spot YES price below 0.5.
        _buy(address(0xBAD), false, 100 ether);
        _req(fut.yesPrice(M) < 0.5e18, "spot YES price should be manipulated below 0.5");

        // Advance past resolutionTime: TWAP must still be > 0.5 -> YES wins.
        vm.warp(block.timestamp + 2 days);
        uint256 twapYes = fut.twapYesPrice(M);
        _req(twapYes > 0.5e18, "TWAP should stay > 0.5 despite late spot crash");

        fut.resolve(M);
        (bool resolvedYes, bool outcomeYes) = fut.outcome(M);
        _req(resolvedYes && outcomeYes, "TWAP > 0.5 must resolve to YES");

        // Symmetric NO market: sustained NO pressure resolves to NO.
        bytes32 mNo = keccak256("proposal-no");
        fut.createMarket{value: 100 ether}(mNo, 1 days);
        vm.deal(address(0xA2), 40 ether);
        vm.prank(address(0xA2));
        fut.buy{value: 40 ether}(mNo, false, 40 ether, 0, block.timestamp + 1 hours);

        vm.warp(block.timestamp + 2 days);
        _req(fut.twapYesPrice(mNo) < 0.5e18, "NO-heavy market TWAP must be < 0.5");
        fut.resolve(mNo);
        (bool resolvedNo, bool outcomeNo) = fut.outcome(mNo);
        _req(resolvedNo && !outcomeNo, "TWAP < 0.5 must resolve to NO");
    }

    /// RESOLUÇÃO PERMISSIONLESS APÓS JANELA DE GRAÇA: sem MARKET_MAKER_ROLE reverte antes do fim da janela
    /// e resolve livremente após `resolutionTime + RESOLVE_GRACE_PERIOD`, desbloqueando o `redeem` dos traders.
    function testPermissionlessResolveAfterGracePeriod() public {
        address trader = address(0xB0B);
        address outsider = address(0xDEAD);
        uint256 yShares = _buy(trader, true, 10 ether);

        // Antes de resolutionTime: reverte com "too early".
        vm.prank(outsider);
        vm.expectRevert(bytes("too early"));
        fut.resolve(M);

        // Em resolutionTime (dentro da janela de graça): endereço sem MARKET_MAKER_ROLE reverte.
        vm.warp(block.timestamp + 1 days);
        vm.prank(outsider);
        vm.expectRevert(bytes("grace period"));
        fut.resolve(M);

        // 1 segundo antes do fim da janela de graça: ainda reverte.
        uint256 grace = fut.RESOLVE_GRACE_PERIOD();
        vm.warp(block.timestamp + grace - 1);
        vm.prank(outsider);
        vm.expectRevert(bytes("grace period"));
        fut.resolve(M);

        // Exatamente em resolutionTime + RESOLVE_GRACE_PERIOD: qualquer endereço pode resolver.
        vm.warp(block.timestamp + 1);
        vm.prank(outsider);
        fut.resolve(M);

        (bool resolved, bool outcomeYes) = fut.outcome(M);
        _req(resolved && outcomeYes, "permissionless resolve must settle YES");

        // Trader consegue resgatar colateral 1:1 sem depender do MARKET_MAKER_ROLE.
        vm.prank(trader);
        fut.redeem(M);
        _req(trader.balance == yShares, "trader payout mismatch after permissionless resolve");
    }
}
