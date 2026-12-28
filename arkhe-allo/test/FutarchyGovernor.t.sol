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

    /// ANTI-CAPTURA DE TESOURARIA: compra de 1 wei em YES não pode capturar o financiamento do AlloPool.
    /// Mesmo com resolução permissionless acionada pelo próprio atacante após `resolutionTime`, o mercado
    /// resolve fail-closed para NO e preserva 100% do capital no AlloPool.
    function testOneWeiBuyCannotCaptureTreasuryFunding() public {
        address attacker = address(0xBAD1);
        _buy(attacker, true, 1);

        vm.warp(block.timestamp + 2 days);

        // Resolução permissionless pelo atacante; política anti-captura força NO.
        vm.prank(attacker);
        fut.resolve(M);

        (bool resolved, bool outcomeYes) = fut.outcome(M);
        _req(resolved && !outcomeYes, "1-wei YES buy must resolve fail-closed to NO");

        // Execução do governador não libera nenhum fundo do AlloPool.
        vm.prank(attacker);
        gov.execute(M);
        _req(BEN.balance == 0, "1-wei attack must not fund beneficiary");
        _req(pool.availableBalance() == 50 ether, "AlloPool treasury must remain intact");

        // Spammer perde sua aposta de 1 wei (não há resgate para perdedores).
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

        vm.warp(block.timestamp + 2 days);
        vm.prank(attacker);
        fut.resolve(mStrict);
        gov.execute(mStrict);
        _req(strictBen.balance == 0, "below-threshold YES buy must not fund strict proposal");
        _req(pool.availableBalance() == 50 ether, "AlloPool must stay intact under strict threshold");
    }
}
