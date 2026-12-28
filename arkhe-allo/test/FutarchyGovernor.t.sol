// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AlloPool} from "../src/AlloPool.sol";
import {FutarchyStrategy} from "../src/FutarchyStrategy.sol";
import {FutarchyGovernor} from "../src/FutarchyGovernor.sol";

interface Vm {
    function deal(address, uint256) external;
    function prank(address) external;
    function warp(uint256) external;
    function expectRevert(bytes calldata) external;
}

contract FutarchyGovernorTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    AlloPool pool;
    FutarchyStrategy fut;
    FutarchyGovernor gov;

    bytes32 constant M = keccak256("fund-audit");
    address constant BEN = address(0xBE);

    function setUp() public {
        fut = new FutarchyStrategy();
        pool = new AlloPool(address(this));
        gov = new FutarchyGovernor(address(fut), address(pool));
        pool.setStrategy(address(gov)); // governor is the pool's strategy
        vm.deal(address(this), 10_000 ether);
        pool.deposit{value: 50 ether}(); // proposal funding budget (separate pot)
        fut.createMarket{value: 100 ether}(M, 1 days); // market liquidity (separate pot)
        gov.propose(M, BEN, 50 ether);
    }

    function _req(bool c, string memory why) internal pure {
        require(c, why);
    }

    function _buy(address trader, bool yes, uint256 amt) internal {
        vm.deal(trader, amt);
        vm.prank(trader);
        fut.buy{value: amt}(M, yes, amt, 0, block.timestamp + 1 hours);
    }

    /// YES verdict funds the beneficiary from the pool.
    function testYesVerdictFundsBeneficiary() public {
        _buy(address(0x71), true, 10 ether);
        vm.warp(block.timestamp + 2 days);
        fut.resolve(M);
        gov.execute(M);
        _req(BEN.balance == 50 ether, "beneficiary not funded on YES");
        _req(pool.availableBalance() == 0, "pool not drained by funding");
    }

    /// NO verdict funds nothing; the pool is untouched.
    function testNoVerdictFundsNothing() public {
        _buy(address(0x72), false, 10 ether);
        vm.warp(block.timestamp + 2 days);
        fut.resolve(M);
        gov.execute(M);
        _req(BEN.balance == 0, "beneficiary funded on NO");
        _req(pool.availableBalance() == 50 ether, "pool touched on NO");
    }

    /// Cannot execute before the market resolves.
    function testCannotExecuteBeforeResolution() public {
        vm.expectRevert(bytes("not resolved"));
        gov.execute(M);
    }

    /// Execution is one-shot.
    function testNoDoubleExecute() public {
        _buy(address(0x73), true, 10 ether);
        vm.warp(block.timestamp + 2 days);
        fut.resolve(M);
        gov.execute(M);
        vm.expectRevert(bytes("executed"));
        gov.execute(M);
    }

    /// END-TO-END: a trader redeems from market collateral AND the beneficiary is
    /// funded from the pool — the two pots are independent, both stay solvent.
    function testTraderRedemptionAndFundingAreIndependent() public {
        address trader = address(0x77);
        _buy(trader, true, 10 ether);
        (uint256 yShares,) = fut.balances(M, trader);

        vm.warp(block.timestamp + 2 days);
        fut.resolve(M);

        // proposal funding (from pool)
        gov.execute(M);
        _req(BEN.balance == 50 ether, "beneficiary not funded");

        // trader redemption (from market collateral) — unaffected by the funding
        vm.prank(trader);
        fut.redeem(M);
        _req(trader.balance == yShares, "trader redemption wrong");

        // both pots settled independently
        _req(pool.availableBalance() == 0, "pool funding not settled");
        _req(address(fut).balance == fut.collateralOf(M), "market collateral drift");
    }

    /// ANTI-CAPTURA DE TESOURARIA: compra mínima válida (`minTradeAmount`) ou abaixo de `x_min` em YES
    /// não pode capturar o financiamento do AlloPool; o mercado resolve fail-closed para NO e preserva 100% do capital.
    function testOneWeiBuyCannotCaptureTreasuryFunding() public {
        address attacker = address(0xBAD1);
        uint256 minAmt = fut.minTradeAmount();
        _buy(attacker, true, minAmt);

        vm.warp(block.timestamp + 1 days + fut.RESOLVE_GRACE_PERIOD());

        // Resolução permissionless pelo atacante após janela de graça; política anti-captura força NO.
        vm.prank(attacker);
        fut.resolve(M);

        (bool resolved, bool outcomeYes) = fut.outcome(M);
        _req(resolved && !outcomeYes, "low-volume YES buy must resolve fail-closed to NO");

        // Execução do governador libera a reserva e não envia fundos do AlloPool.
        vm.prank(attacker);
        gov.execute(M);
        _req(BEN.balance == 0, "low-volume attack must not fund beneficiary");
        _req(pool.availableBalance() == 50 ether, "AlloPool treasury must remain intact");

        // Spammer perde sua aposta (não há resgate para perdedores).
        vm.prank(attacker);
        vm.expectRevert(bytes("nothing"));
        fut.redeem(M);

        // Cenário explícito com limiar de governança 0.55e18 e minVolume = 10 ether:
        // compra abaixo de x_min (~10.5542 ether para seed = 100 ether) também falha fechado para NO.
        bytes32 mStrict = keccak256("strict-governance-proposal");
        address strictBen = address(0xBE2);
        fut.createMarket{value: 100 ether}(mStrict, 1 days, 10 ether, 0.55e18);
        gov.propose(mStrict, strictBen, 50 ether);

        vm.deal(attacker, 10.5 ether);
        vm.prank(attacker);
        fut.buy{value: 10.5 ether}(mStrict, true, 10.5 ether, 0, block.timestamp + 1 hours);

        vm.warp(block.timestamp + 1 days + fut.RESOLVE_GRACE_PERIOD());
        vm.prank(attacker);
        fut.resolve(mStrict);
        gov.execute(mStrict);
        _req(strictBen.balance == 0, "below-threshold YES buy must not fund strict proposal");
        _req(pool.availableBalance() == 50 ether, "AlloPool must stay intact under strict threshold");
    }

    /// PROTEÇÃO CONTRA DUST: compras abaixo de `minTradeAmount` (ex.: 1 wei) revertem
    /// e não conseguem capturar o TWAP para liberar fundos do `FutarchyGovernor`.
    function testDustBuyRevertsBelowMinTradeAmount() public {
        address attacker = address(0xBAD1);
        uint256 minAmt = fut.minTradeAmount();
        _req(minAmt == 0.01 ether, "unexpected minTradeAmount");

        // Compra de 1 wei em YES deve reverter.
        vm.deal(attacker, minAmt);
        vm.prank(attacker);
        vm.expectRevert(bytes("below min trade"));
        fut.buy{value: 1}(M, true, 1, 0, block.timestamp + 1 hours);

        // Compra de minTradeAmount - 1 também deve reverter.
        vm.prank(attacker);
        vm.expectRevert(bytes("below min trade"));
        fut.buy{value: minAmt - 1}(M, true, minAmt - 1, 0, block.timestamp + 1 hours);

        // Sem compras válidas, o mercado resolve para NO após a janela de graça e o cofre permanece intacto.
        vm.warp(block.timestamp + 1 days + fut.RESOLVE_GRACE_PERIOD());
        vm.prank(attacker);
        fut.resolve(M);
        gov.execute(M);
        _req(BEN.balance == 0, "beneficiary must not be funded after rejected dust buys");
        _req(pool.availableBalance() == 50 ether, "pool must remain untouched");
    }

    /// Guardrail #1 consumer test: propose reserves pool budget against sweepAvailable and
    /// concurrent over-commitment, and NO verdict releases the reservation back to availableBalance.
    function testProposeReservesBudgetAgainstSweepAndOvercommit() public {
        address treasury = address(0x7EA5);
        bytes32 m2 = keccak256("second-proposal");

        // setUp already proposed M for 50 ether against a 50 ether pool.
        _req(pool.totalReserved() == 50 ether, "proposal budget not reserved");
        _req(pool.availableBalance() == 0, "reserved budget leaked into availableBalance");

        // Pool admin cannot sweep reserved funds while proposal is pending.
        vm.expectRevert(bytes("insufficient available"));
        pool.sweepAvailable(treasury, 1 ether);

        // A concurrent proposal cannot over-commit the pool beyond availableBalance.
        fut.createMarket{value: 100 ether}(m2, 1 days);
        vm.expectRevert(bytes("insufficient available"));
        gov.propose(m2, BEN, 1 ether);

        // Resolving NO releases the reservation back into availableBalance.
        _buy(address(0x78), false, 10 ether);
        vm.warp(block.timestamp + 2 days);
        fut.resolve(M);
        gov.execute(M);

        _req(pool.totalReserved() == 0, "reservation not released on NO");
        _req(pool.availableBalance() == 50 ether, "availableBalance not restored on NO");

        // Released funds can now be swept or committed to a new proposal.
        pool.sweepAvailable(treasury, 50 ether);
        _req(treasury.balance == 50 ether, "released budget not sweepable");
    }

    /// Construtor deve rejeitar endereços zero para mercado e pool em modo fail-closed.
    function testConstructorRevertsOnZeroAddress() public {
        vm.expectRevert(bytes("zero market"));
        new FutarchyGovernor(address(0), address(pool));

        vm.expectRevert(bytes("zero pool"));
        new FutarchyGovernor(address(fut), address(0));
    }

    /// Propor contra um mercado inexistente deve reverter antes de reservar orçamento no AlloPool.
    function testProposeRevertsOnNonExistentMarket() public {
        bytes32 missingMarket = keccak256("missing-market");
        pool.deposit{value: 10 ether}();
        uint256 reservedBefore = pool.totalReserved();
        uint256 availableBefore = pool.availableBalance();

        vm.expectRevert(bytes("no market"));
        gov.propose(missingMarket, BEN, 10 ether);

        _req(pool.totalReserved() == reservedBefore, "reserved budget changed on missing market");
        _req(pool.availableBalance() == availableBefore, "available balance changed on missing market");
    }

    /// Propor contra um mercado já resolvido deve reverter antes de reservar orçamento no AlloPool.
    function testProposeRevertsOnAlreadyResolvedMarket() public {
        bytes32 resolvedMarket = keccak256("already-resolved-market");
        pool.deposit{value: 10 ether}();
        fut.createMarket{value: 100 ether}(resolvedMarket, 1 days);
        vm.warp(block.timestamp + 2 days);
        fut.resolve(resolvedMarket);

        uint256 reservedBefore = pool.totalReserved();
        uint256 availableBefore = pool.availableBalance();

        vm.expectRevert(bytes("market resolved"));
        gov.propose(resolvedMarket, BEN, 10 ether);

        _req(pool.totalReserved() == reservedBefore, "reserved budget changed on resolved market");
        _req(pool.availableBalance() == availableBefore, "available balance changed on resolved market");
    }
}
