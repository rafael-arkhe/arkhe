// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AlloPool} from "../src/AlloPool.sol";
import {RetroFundingStrategy} from "../src/RetroFundingStrategy.sol";

interface Vm {
    function deal(address, uint256) external;
    function prank(address) external;
    function warp(uint256) external;
    function expectRevert() external;
    function expectRevert(bytes calldata) external;
}

contract RetroFundingTest {
    Vm constant vm = Vm(0x7109709ECfa91a80626fF3989D68f67F5b1DD12D);

    AlloPool pool;
    RetroFundingStrategy retro;

    address constant P1 = address(0xF1);
    address constant P2 = address(0xF2);
    address constant P3 = address(0xF3);
    address constant P4 = address(0xF4);

    function setUp() public {
        pool = new AlloPool(address(this));
        retro = new RetroFundingStrategy(address(pool), 7 days, 1);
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
        retro.finalize();
        retro.claim(P1);
        vm.expectRevert(bytes("nothing"));
        retro.claim(P1);
    }

    /// Um avaliador esparso (100 em 1 projeto) e um denso (100 em 4 projetos) exercem
    /// exatamente 50% do poder de alocação cada, independentemente de magnitude absoluta.
    function testEvaluatorWeightNormalizedAcrossSparseAndDenseBallots() public {
        retro.registerProject(P3);
        retro.registerProject(P4);

        address sparseEval = _evaluator(0);
        address denseEval = _evaluator(1);
        retro.addEvaluator(sparseEval);
        retro.addEvaluator(denseEval);

        // Avaliador esparso dá 100 apenas para P1 (peso total = 1e18 -> 100% em P1).
        vm.prank(sparseEval);
        retro.submitScore(P1, 100);

        // Avaliador denso dá 100 para todos os 4 projetos (peso total = 1e18 -> 25% cada).
        vm.prank(denseEval);
        retro.submitScore(P1, 100);
        vm.prank(denseEval);
        retro.submitScore(P2, 100);
        vm.prank(denseEval);
        retro.submitScore(P3, 100);
        vm.prank(denseEval);
        retro.submitScore(P4, 100);

        retro.finalize();

        // Pool de 100 ETH: esparso direciona 50 ETH para P1; denso direciona 12.5 ETH para cada projeto.
        // P1 = 62.5 ETH, P2 = P3 = P4 = 12.5 ETH.
        _req(retro.allocated(P1) == 62.5 ether, "P1 should get 62.5 ETH");
        _req(retro.allocated(P2) == 12.5 ether, "P2 should get 12.5 ETH");
        _req(retro.allocated(P3) == 12.5 ether, "P3 should get 12.5 ETH");
        _req(retro.allocated(P4) == 12.5 ether, "P4 should get 12.5 ETH");

        // Invariância à magnitude absoluta: nota 1 vs nota 100 produzem exatamente 50%/50%.
        AlloPool pMag = new AlloPool(address(this));
        RetroFundingStrategy rMag = new RetroFundingStrategy(address(pMag), 7 days, 2);
        pMag.setStrategy(address(rMag));
        rMag.fund{value: 100 ether}();
        rMag.registerProject(P1);
        rMag.registerProject(P2);
        rMag.addEvaluator(_evaluator(10));
        rMag.addEvaluator(_evaluator(11));

        vm.prank(_evaluator(10));
        rMag.submitScore(P1, 1);
        vm.prank(_evaluator(11));
        rMag.submitScore(P2, 100);

        rMag.finalize();
        _req(rMag.allocated(P1) == 50 ether, "magnitude invariance P1");
        _req(rMag.allocated(P2) == 50 ether, "magnitude invariance P2");
    }

    /// finalize() reverte antes do prazo (se nem todos submeteram) e abaixo do quórum mínimo;
    /// permite finalização antecipada com 100% de participação ou pós-prazo com quórum atingido.
    function testFinalizeRequiresDeadlineAndQuorum() public {
        AlloPool qPool = new AlloPool(address(this));
        RetroFundingStrategy qRetro = new RetroFundingStrategy(address(qPool), 7 days, 2);
        qPool.setStrategy(address(qRetro));
        qRetro.fund{value: 100 ether}();
        qRetro.registerProject(P1);
        qRetro.registerProject(P2);

        qRetro.addEvaluator(_evaluator(0));
        qRetro.addEvaluator(_evaluator(1));
        qRetro.addEvaluator(_evaluator(2));

        // Apenas 1 de 3 avaliadores submeteu antes do prazo: deve reverter por prazo ativo.
        vm.prank(_evaluator(0));
        qRetro.submitScore(P1, 100);

        vm.expectRevert(bytes("scoring active"));
        qRetro.finalize();

        // Mesmo com 2 de 3 (quórum atingido), ainda antes do prazo e sem 100% dos avaliadores: reverte.
        vm.prank(_evaluator(1));
        qRetro.submitScore(P2, 100);

        vm.expectRevert(bytes("scoring active"));
        qRetro.finalize();

        // Após o prazo, com quórum atingido (2 >= 2), finaliza com sucesso (50/50).
        vm.warp(qRetro.scoringDeadline() + 1);
        qRetro.finalize();
        _req(qRetro.allocated(P1) == 50 ether, "post-deadline P1");
        _req(qRetro.allocated(P2) == 50 ether, "post-deadline P2");

        // Sub-quórum após o prazo: finalize() reverte com "quorum".
        AlloPool lowPool = new AlloPool(address(this));
        RetroFundingStrategy lowRetro = new RetroFundingStrategy(address(lowPool), 7 days, 2);
        lowPool.setStrategy(address(lowRetro));
        lowRetro.fund{value: 50 ether}();
        lowRetro.registerProject(P1);
        lowRetro.addEvaluator(_evaluator(20));
        lowRetro.addEvaluator(_evaluator(21));

        // Nota 0 não conta para participatingEvaluators.
        vm.prank(_evaluator(20));
        lowRetro.submitScore(P1, 0);
        _req(lowRetro.participatingEvaluators() == 0, "zero score must not count toward quorum");

        vm.prank(_evaluator(21));
        lowRetro.submitScore(P1, 80);
        _req(lowRetro.participatingEvaluators() == 1, "one positive evaluator");

        vm.warp(lowRetro.scoringDeadline() + 1);
        vm.expectRevert(bytes("quorum"));
        lowRetro.finalize();
    }

    /// Sem quórum após o prazo, cancelRound() encerra a rodada sem alocar nada no AlloPool,
    /// liberando 100% do saldo para recuperação via AlloPool.sweepAvailable.
    function testCancelRoundReleasesPoolForSweepAvailable() public {
        AlloPool cPool = new AlloPool(address(this));
        RetroFundingStrategy cRetro = new RetroFundingStrategy(address(cPool), 7 days, 2);
        cPool.setStrategy(address(cRetro));
        cRetro.fund{value: 40 ether}();
        cRetro.registerProject(P1);
        cRetro.addEvaluator(_evaluator(0));
        cRetro.addEvaluator(_evaluator(1));

        vm.prank(_evaluator(0));
        cRetro.submitScore(P1, 100);

        // Antes do prazo, cancelRound() reverte.
        vm.expectRevert(bytes("scoring active"));
        cRetro.cancelRound();

        vm.warp(cRetro.scoringDeadline() + 1);
        cRetro.cancelRound();
        _req(cRetro.cancelled(), "round should be cancelled");
        _req(cPool.availableBalance() == 40 ether, "full balance remains available");

        // Rodada cancelada não pode ser finalizada.
        vm.expectRevert(bytes("cancelled"));
        cRetro.finalize();

        // Admin recupera integralmente o saldo via sweepAvailable.
        address treasury = address(0xBEEF);
        cPool.sweepAvailable(treasury, 40 ether);
        _req(treasury.balance == 40 ether, "treasury recovered funds");
        _req(cPool.availableBalance() == 0, "pool emptied cleanly");
    }

    /// submitBallot registra múltiplas notas de forma atômica e normaliza o peso por avaliador.
    function testSubmitBallotNormalizesWeights() public {
        retro.registerProject(P3);
        retro.addEvaluator(_evaluator(0));
        retro.addEvaluator(_evaluator(1));

        address[] memory pList1 = new address[](1);
        uint256[] memory sList1 = new uint256[](1);
        pList1[0] = P1;
        sList1[0] = 50;

        vm.prank(_evaluator(0));
        retro.submitBallot(pList1, sList1);

        address[] memory pList2 = new address[](2);
        uint256[] memory sList2 = new uint256[](2);
        pList2[0] = P2;
        pList2[1] = P3;
        sList2[0] = 100;
        sList2[1] = 100;

        vm.prank(_evaluator(1));
        retro.submitBallot(pList2, sList2);

        retro.finalize();
        _req(retro.allocated(P1) == 50 ether, "ballot P1 50%");
        _req(retro.allocated(P2) == 25 ether, "ballot P2 25%");
        _req(retro.allocated(P3) == 25 ether, "ballot P3 25%");
    }
}
