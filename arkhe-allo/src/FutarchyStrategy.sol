// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {Math} from "@openzeppelin/contracts/utils/math/Math.sol";

/// @title IFutarchyStrategy — interface canônica do mercado de decisão com TWAP, política anti-captura e resgate LP.
interface IFutarchyStrategy {
    event MarketCreated(bytes32 indexed id, uint256 liquidity, uint256 resolutionTime);
    event Bought(bytes32 indexed id, address indexed trader, bool yes, uint256 ethIn, uint256 sharesOut);
    event Resolved(bytes32 indexed id, bool outcomeYes);
    event Redeemed(bytes32 indexed id, address indexed trader, uint256 payout);
    event LpSurplusWithdrawn(bytes32 indexed id, address indexed to, uint256 amount);

    function createMarket(bytes32 id, uint256 duration) external payable;
    function createMarket(bytes32 id, uint256 duration, uint256 minVolume, uint256 yesThreshold) external payable;
    function buy(bytes32 id, bool yes, uint256 ethIn, uint256 minSharesOut, uint256 deadline) external payable;
    function resolve(bytes32 id) external;
    function withdrawLpSurplus(bytes32 id, address to) external;
    function twapYesPrice(bytes32 id) external view returns (uint256);
    function marketPolicy(bytes32 id)
        external
        view
        returns (uint256 totalVolume, uint256 minVolume, uint256 yesThreshold);
    function outcome(bytes32 id) external view returns (bool resolved, bool outcomeYes);
    function RESOLVE_GRACE_PERIOD() external view returns (uint256);
    function minTradeAmount() external view returns (uint256);
}

/// @title FutarchyStrategy — binary decision market with a constant-product AMM.
/// @notice Omen/Gnosis-style fixed-product market maker (FPMM):
///   * A buy mints a "complete set" (equal YES+NO into the pool) from the ETH in,
///     then swaps within the pool to keep reserveYes*reserveNo >= k invariant (via Math.ceilDiv).
///   * Marginal price therefore RISES as you buy one side (convex cost) — a 1 wei
///     last-second buy can no longer flip the outcome (fixes the 1:1 exploit).
///   * On resolution, outcome is derived from the accumulated TWAP of yesPrice (> 0.5e18).
///     Winning shares redeem 1:1 for collateral; losing shares are worth 0.
///     After resolution, LP seed + AMM surplus (collateral - outstandingWinningShares) can be withdrawn.
///
/// Instantaneous YES price = reserveNo / (reserveYes + reserveNo).
contract FutarchyStrategy is IFutarchyStrategy, AccessControl, ReentrancyGuard {
    bytes32 public constant MARKET_MAKER_ROLE = keccak256("MARKET_MAKER_ROLE");
    uint256 public constant MIN_YES_THRESHOLD = 0.5e18;
    uint256 public constant DEFAULT_YES_THRESHOLD = 0.52e18;
    uint256 public constant DEFAULT_MIN_VOLUME_BPS = 1_000; // 10% da liquidez inicial
    /// @notice Janela de graça após `resolutionTime` após a qual qualquer endereço pode resolver o mercado.
    uint256 public constant override RESOLVE_GRACE_PERIOD = 1 days;
    /// @notice Valor mínimo de ETH exigido por ordem em `buy()` para bloquear manipulação dust.
    uint256 public constant override minTradeAmount = 0.01 ether;

    struct Market {
        uint256 reserveYes; // AMM reserve (also = YES tokens held by the pool)
        uint256 reserveNo;
        uint256 k; // constant product invariant
        uint256 collateral; // total ETH backing all outstanding shares + LP surplus
        uint256 createdAt;
        uint256 resolutionTime;
        uint256 lastPriceTimestamp;
        uint256 priceCumulativeLast;
        uint256 totalYesShares;
        uint256 totalNoShares;
        uint256 outstandingWinningShares;
        uint256 totalVolume;
        uint256 minVolume;
        uint256 yesThreshold;
        bool exists;
        bool resolved;
        bool outcomeYes;
        mapping(address => uint256) yesBal;
        mapping(address => uint256) noBal;
    }

    mapping(bytes32 => Market) private markets;
    bytes32[] public marketIds;

    constructor() {
        _grantRole(DEFAULT_ADMIN_ROLE, msg.sender);
        _grantRole(MARKET_MAKER_ROLE, msg.sender);
    }

    /// @notice Cria um mercado com liquidez real em ETH usando a política padrão anti-captura.
    function createMarket(bytes32 id, uint256 duration) external payable onlyRole(MARKET_MAKER_ROLE) {
        uint256 defaultMinVolume = Math.ceilDiv(msg.value * DEFAULT_MIN_VOLUME_BPS, 10_000);
        _createMarket(id, duration, defaultMinVolume, DEFAULT_YES_THRESHOLD);
    }

    /// @notice Cria um mercado com liquidez real em ETH e política explícita de volume mínimo e limiar TWAP.
    function createMarket(bytes32 id, uint256 duration, uint256 minVolume, uint256 yesThreshold)
        external
        payable
        onlyRole(MARKET_MAKER_ROLE)
    {
        _createMarket(id, duration, minVolume, yesThreshold);
    }

    function _createMarket(bytes32 id, uint256 duration, uint256 minVolume, uint256 yesThreshold) internal {
        require(!markets[id].exists, "exists");
        require(msg.value > 0, "need liquidity");
        require(duration > 0, "duration");
        require(minVolume > 0, "minVolume");
        require(yesThreshold >= MIN_YES_THRESHOLD && yesThreshold <= 1e18, "threshold");
        Market storage m = markets[id];
        m.exists = true;
        m.reserveYes = msg.value;
        m.reserveNo = msg.value;
        m.k = msg.value * msg.value;
        m.collateral = msg.value;
        m.createdAt = block.timestamp;
        m.resolutionTime = block.timestamp + duration;
        m.lastPriceTimestamp = block.timestamp;
        m.minVolume = minVolume;
        m.yesThreshold = yesThreshold;
        marketIds.push(id);
        emit MarketCreated(id, msg.value, m.resolutionTime);
    }

    /// @notice Pure quote of shares out for a given buy (for tests / UIs).
    function quoteBuy(bytes32 id, bool yes, uint256 ethIn) public view returns (uint256) {
        Market storage m = markets[id];
        require(m.exists, "no market");
        uint256 ry = m.reserveYes + ethIn; // complete-set mint
        uint256 rn = m.reserveNo + ethIn;
        if (yes) {
            uint256 newYes = Math.ceilDiv(m.k, rn); // preserve reserveYes * reserveNo >= k
            return ry > newYes ? ry - newYes : 0;
        } else {
            uint256 newNo = Math.ceilDiv(m.k, ry);
            return rn > newNo ? rn - newNo : 0;
        }
    }

    function buy(bytes32 id, bool yes, uint256 ethIn, uint256 minSharesOut, uint256 deadline)
        external
        payable
        nonReentrant
    {
        Market storage m = markets[id];
        require(m.exists, "no market");
        require(!m.resolved, "resolved");
        require(block.timestamp <= deadline, "expired");
        require(block.timestamp < m.resolutionTime, "closed");
        require(ethIn > 0 && msg.value == ethIn, "bad value");
        require(ethIn >= minTradeAmount, "below min trade");

        _updateTwap(m);

        m.reserveYes += ethIn; // mint complete set into the pool
        m.reserveNo += ethIn;
        m.collateral += ethIn;
        m.totalVolume += ethIn;

        uint256 sharesOut;
        if (yes) {
            uint256 newYes = Math.ceilDiv(m.k, m.reserveNo); // keep reserveYes*reserveNo >= k
            sharesOut = m.reserveYes - newYes;
            m.reserveYes = newYes;
            m.yesBal[msg.sender] += sharesOut;
            m.totalYesShares += sharesOut;
        } else {
            uint256 newNo = Math.ceilDiv(m.k, m.reserveYes);
            sharesOut = m.reserveNo - newNo;
            m.reserveNo = newNo;
            m.noBal[msg.sender] += sharesOut;
            m.totalNoShares += sharesOut;
        }
        require(sharesOut > 0, "dust");
        require(sharesOut >= minSharesOut, "slippage");
        emit Bought(id, msg.sender, yes, ethIn, sharesOut);
    }

    /// @notice Resolve o mercado via TWAP em modo fail-closed (`minVolume` e `yesThreshold`); restrito a
    ///         MARKET_MAKER_ROLE na janela de graça e permissionless após `resolutionTime + RESOLVE_GRACE_PERIOD`.
    function resolve(bytes32 id) external {
        Market storage m = markets[id];
        require(m.exists && !m.resolved, "bad state");
        require(block.timestamp >= m.resolutionTime, "too early");
        if (!hasRole(MARKET_MAKER_ROLE, msg.sender)) {
            require(block.timestamp >= m.resolutionTime + RESOLVE_GRACE_PERIOD, "grace period");
        }
        _updateTwap(m);
        bool outcomeYes = m.totalVolume >= m.minVolume && twapYesPrice(id) >= m.yesThreshold;
        m.resolved = true;
        m.outcomeYes = outcomeYes;
        m.outstandingWinningShares = outcomeYes ? m.totalYesShares : m.totalNoShares;
        emit Resolved(id, outcomeYes);
    }

    /// @notice Withdraw seed LP capital + AMM surplus after resolution without breaking winner solvency.
    function withdrawLpSurplus(bytes32 id, address to) external onlyRole(MARKET_MAKER_ROLE) nonReentrant {
        Market storage m = markets[id];
        require(m.resolved, "not resolved");
        require(to != address(0), "bad recipient");
        uint256 withdrawable = m.collateral - m.outstandingWinningShares;
        require(withdrawable > 0, "no surplus");
        m.collateral -= withdrawable;
        (bool ok,) = payable(to).call{value: withdrawable}("");
        require(ok, "xfer");
        emit LpSurplusWithdrawn(id, to, withdrawable);
    }

    /// @notice Winning shares pay 1:1 in ETH; losing shares pay 0. One-shot.
    function redeem(bytes32 id) external nonReentrant {
        Market storage m = markets[id];
        require(m.resolved, "not resolved");
        uint256 payout;
        if (m.outcomeYes) {
            payout = m.yesBal[msg.sender];
            m.yesBal[msg.sender] = 0;
            m.noBal[msg.sender] = 0;
        } else {
            payout = m.noBal[msg.sender];
            m.noBal[msg.sender] = 0;
            m.yesBal[msg.sender] = 0;
        }
        require(payout > 0, "nothing");
        require(payout <= m.collateral, "insolvent"); // invariant guard
        m.collateral -= payout;
        m.outstandingWinningShares -= payout;
        (bool ok,) = payable(msg.sender).call{value: payout}("");
        require(ok, "xfer");
        emit Redeemed(id, msg.sender, payout);
    }

    function _yesPrice(Market storage m) internal view returns (uint256) {
        return (m.reserveNo * 1e18) / (m.reserveYes + m.reserveNo);
    }

    function _updateTwap(Market storage m) internal {
        uint256 effectiveTime = block.timestamp < m.resolutionTime ? block.timestamp : m.resolutionTime;
        if (effectiveTime > m.lastPriceTimestamp) {
            uint256 elapsed = effectiveTime - m.lastPriceTimestamp;
            m.priceCumulativeLast += _yesPrice(m) * elapsed;
            m.lastPriceTimestamp = effectiveTime;
        }
    }

    // --- views ---
    function reserves(bytes32 id) external view returns (uint256 yes, uint256 no) {
        return (markets[id].reserveYes, markets[id].reserveNo);
    }

    /// @notice YES price in 1e18 fixed point = reserveNo/(reserveYes+reserveNo).
    function yesPrice(bytes32 id) external view returns (uint256) {
        return _yesPrice(markets[id]);
    }

    /// @notice Time-weighted average YES price in 1e18 fixed point over [createdAt, min(now, resolutionTime)].
    function twapYesPrice(bytes32 id) public view returns (uint256) {
        Market storage m = markets[id];
        require(m.exists, "no market");
        uint256 effectiveTime = block.timestamp < m.resolutionTime ? block.timestamp : m.resolutionTime;
        uint256 totalElapsed = effectiveTime - m.createdAt;
        if (totalElapsed == 0) {
            return _yesPrice(m);
        }
        uint256 cumulative = m.priceCumulativeLast;
        if (effectiveTime > m.lastPriceTimestamp) {
            cumulative += _yesPrice(m) * (effectiveTime - m.lastPriceTimestamp);
        }
        return cumulative / totalElapsed;
    }

    function balances(bytes32 id, address who) external view returns (uint256 yes, uint256 no) {
        return (markets[id].yesBal[who], markets[id].noBal[who]);
    }

    function collateralOf(bytes32 id) external view returns (uint256) {
        return markets[id].collateral;
    }

    /// @notice Política econômica ativa do mercado (volume acumulado, mínimo exigido e limiar TWAP).
    function marketPolicy(bytes32 id)
        external
        view
        returns (uint256 totalVolume, uint256 minVolume, uint256 yesThreshold)
    {
        Market storage m = markets[id];
        require(m.exists, "no market");
        return (m.totalVolume, m.minVolume, m.yesThreshold);
    }

    /// @notice Resolved state + verdict, for a governor to act on.
    function outcome(bytes32 id) external view returns (bool resolved, bool outcomeYes) {
        Market storage m = markets[id];
        return (m.resolved, m.outcomeYes);
    }
}
