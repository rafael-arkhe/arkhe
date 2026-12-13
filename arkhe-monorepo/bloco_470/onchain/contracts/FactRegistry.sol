// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.24;

/// @title Registro de fact (hash) on-chain após verificação bem-sucedida (v15, S1)
/// @dev Fact registry similar ao modelo StarkEx/StarkNet: apenas o verificador
///      autorizado pode registrar facts válidos para a TemporalChain.
contract FactRegistry {
    address public immutable authorizedVerifier;
    mapping(bytes32 => bool) public facts;

    event FactRegistered(bytes32 indexed fact, address indexed registrar);

    constructor(address _verifier) {
        require(_verifier != address(0), "Invalid verifier");
        authorizedVerifier = _verifier;
    }

    function registerFact(bytes32 fact) external {
        require(msg.sender == authorizedVerifier, "Unauthorized registrar");
        require(fact != bytes32(0), "Invalid fact");
        require(!facts[fact], "Fact already registered");
        facts[fact] = true;
        emit FactRegistered(fact, msg.sender);
    }

    function isFact(bytes32 fact) external view returns (bool) {
        return facts[fact];
    }
}
