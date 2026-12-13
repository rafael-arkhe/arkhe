// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.24;

/// @title BLS12-381 Verifier (v15, B1) — EIP-2537 (Pectra)
/// @notice Verificador BLS12-381 on-chain com chave pública de verificação imutável
///         e vinculação criptográfica de `publicInput[0]` via hash-to-curve.
///
/// @dev Utiliza os endereços finalizados da EIP-2537 (hardfork Pectra):
///        - 0x0f: BLS12_PAIRING_CHECK (pares de 384 bytes: G1 128B || G2 256B)
///        - 0x10: BLS12_MAP_FP_TO_G1  (entrada Fp 64B big-endian -> G1 128B)
///
///      Cada elemento de campo Fp (381 bits) é codificado em 64 bytes big-endian
///      com os 16 bytes mais significativos zerados e valor estritamente menor que p.
///      A equação de pareamento montada on-chain (768 bytes = 2 pares) é:
///        e(signature, -G2) * e(H(publicInput[0]), verifyingKey) == 1
///
///      Onde:
///        - signature    ∈ G1 (128 bytes, não-nulo, fornecido pelo chamador)
///        - -G2          ∈ G2 (256 bytes, negativo do gerador fixo da curva)
///        - H(m)         ∈ G1 (128 bytes, derivado on-chain via DST + 0x10)
///        - verifyingKey ∈ G2 (256 bytes, chave pública confiável imutável)
contract BLS12_381Verifier {
    /// @notice Precompile EIP-2537 BLS12_PAIRING_CHECK (Pectra).
    address public constant BLS12_PAIRING_CHECK = address(0x0f);

    /// @notice Precompile EIP-2537 BLS12_MAP_FP_TO_G1 (Pectra).
    address public constant BLS12_MAP_FP_TO_G1 = address(0x10);

    /// @notice Comprimento canônico de um ponto G1 na EIP-2537 (2 x 64 bytes).
    uint256 public constant G1_POINT_LENGTH = 128;

    /// @notice Comprimento canônico de um ponto G2 na EIP-2537 (4 x 64 bytes).
    uint256 public constant G2_POINT_LENGTH = 256;

    /// @notice Comprimento de um par (G1 || G2) na EIP-2537 (128 + 256 bytes).
    uint256 public constant PAIRING_PAIR_LENGTH = 384;

    /// @notice Tag de separação de domínio para hash-to-curve de `publicInput[0]`.
    bytes32 public constant DOMAIN_SEPARATOR = keccak256("ARKHE_BLOCO470_BLS12_381_V15");

    // Módulo do corpo base Fp de BLS12-381 em 64 bytes big-endian (16 bytes zero + 48 bytes).
    uint256 private constant BLS12_381_P_HI =
        0x000000000000000000000000000000001a0111ea397fe69a4b1ba7b6434bacd7;
    uint256 private constant BLS12_381_P_LO =
        0x64774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab;

    // Negativo do gerador canônico G2 de BLS12-381 (-G2) no formato EIP-2537 (256 bytes).
    bytes32 private constant NEG_G2_X0_HI =
        0x00000000000000000000000000000000024aa2b2f08f0a91260805272dc51051;
    bytes32 private constant NEG_G2_X0_LO =
        0xc6e47ad4fa403b02b4510b647ae3d1770bac0326a805bbefd48056c8c121bdb8;
    bytes32 private constant NEG_G2_X1_HI =
        0x0000000000000000000000000000000013e02b6052719f607dacd3a088274f65;
    bytes32 private constant NEG_G2_X1_LO =
        0x596bd0d09920b61ab5da61bbdc7f5049334cf11213945d57e5ac7d055d042b7e;
    bytes32 private constant NEG_G2_Y0_HI =
        0x000000000000000000000000000000000d1b3cc2c7027888be51d9ef691d77bc;
    bytes32 private constant NEG_G2_Y0_LO =
        0xb679afda66c73f17f9ee3837a55024f78c71363275a75d75d86bab79f74782aa;
    bytes32 private constant NEG_G2_Y1_HI =
        0x0000000000000000000000000000000013fa4d4a0ad8b1ce186ed5061789213d;
    bytes32 private constant NEG_G2_Y1_LO =
        0x993923066dddaf1040bc3ff59f825c78df74f2d75467e25e0f55f8a00fa030ed;

    // Chave pública G2 confiável fixada em estado imutável (8 palavras = 256 bytes).
    bytes32 private immutable _vkX0Hi;
    bytes32 private immutable _vkX0Lo;
    bytes32 private immutable _vkX1Hi;
    bytes32 private immutable _vkX1Lo;
    bytes32 private immutable _vkY0Hi;
    bytes32 private immutable _vkY0Lo;
    bytes32 private immutable _vkY1Hi;
    bytes32 private immutable _vkY1Lo;

    error InvalidVerifyingKeyLength(uint256 length);
    error PointAtInfinity();
    error InvalidFieldElement();
    error MapToG1Failed();

    event Verified(address indexed sender, bool success, bytes32 publicInput);
    event ContractDeployed(address indexed deployer, string curve, string precompiles);

    /// @notice Inicializa o verificador fixando a chave pública G2 confiável (256 bytes).
    /// @param verifyingKey_ Ponto G2 da chave pública no formato EIP-2537 (4 coordenadas Fp de 64B).
    constructor(bytes memory verifyingKey_) {
        if (verifyingKey_.length != G2_POINT_LENGTH) {
            revert InvalidVerifyingKeyLength(verifyingKey_.length);
        }

        bytes32 x0Hi;
        bytes32 x0Lo;
        bytes32 x1Hi;
        bytes32 x1Lo;
        bytes32 y0Hi;
        bytes32 y0Lo;
        bytes32 y1Hi;
        bytes32 y1Lo;

        assembly {
            x0Hi := mload(add(verifyingKey_, 0x20))
            x0Lo := mload(add(verifyingKey_, 0x40))
            x1Hi := mload(add(verifyingKey_, 0x60))
            x1Lo := mload(add(verifyingKey_, 0x80))
            y0Hi := mload(add(verifyingKey_, 0xa0))
            y0Lo := mload(add(verifyingKey_, 0xc0))
            y1Hi := mload(add(verifyingKey_, 0xe0))
            y1Lo := mload(add(verifyingKey_, 0x100))
        }

        // Rejeita o ponto no infinito (todos os 256 bytes zerados).
        if ((x0Hi | x0Lo | x1Hi | x1Lo | y0Hi | y0Lo | y1Hi | y1Lo) == bytes32(0)) {
            revert PointAtInfinity();
        }

        // Valida que cada coordenada Fp possui padding canônico (16 bytes zero) e valor < p.
        if (
            !_isValidFp(x0Hi, x0Lo) || !_isValidFp(x1Hi, x1Lo) || !_isValidFp(y0Hi, y0Lo)
                || !_isValidFp(y1Hi, y1Lo)
        ) {
            revert InvalidFieldElement();
        }

        _vkX0Hi = x0Hi;
        _vkX0Lo = x0Lo;
        _vkX1Hi = x1Hi;
        _vkX1Lo = x1Lo;
        _vkY0Hi = y0Hi;
        _vkY0Lo = y0Lo;
        _vkY1Hi = y1Hi;
        _vkY1Lo = y1Lo;

        emit ContractDeployed(msg.sender, "BLS12-381", "EIP-2537 (0x0b-0x11)");
    }

    /// @notice Retorna a chave pública G2 imutável fixada neste verificador (256 bytes).
    function verifyingKey() public view returns (bytes memory) {
        return abi.encodePacked(
            _vkX0Hi, _vkX0Lo, _vkX1Hi, _vkX1Lo, _vkY0Hi, _vkY0Lo, _vkY1Hi, _vkY1Lo
        );
    }

    /// @notice Deriva o ponto G1 correspondente a `message` via separação de domínio e precompile 0x10.
    function hashToG1(bytes32 message) external view returns (bytes memory) {
        (bool ok, bytes memory point) = _hashToG1(message);
        if (!ok) revert MapToG1Failed();
        return point;
    }

    /// @notice Verifica uma assinatura BLS12-381 em G1 contra a chave pública imutável e `publicInput[0]`.
    /// @param signature Ponto G1 de assinatura (128 bytes EIP-2537, não-nulo).
    /// @param publicInput Entrada pública vinculada criptograficamente ao pareamento.
    /// @return ok Verdadeiro apenas se a assinatura for válida para `publicInput[0]` e `verifyingKey`.
    function verify(bytes calldata signature, bytes32[1] memory publicInput)
        external
        returns (bool ok)
    {
        ok = _verifySignature(signature, publicInput[0]);
        emit Verified(msg.sender, ok, publicInput[0]);
    }

    /// @notice Verifica se a precompile de pareamento EIP-2537 (0x0f) está ativa no fork atual.
    /// @dev Envia um par válido de pontos no infinito (384 bytes zerados): na EIP-2537,
    ///      e(O_G1, O_G2) == 1 retorna 32 bytes com valor 1; sem precompile retorna vazio.
    function isEip2537Active() public view returns (bool) {
        (bool success, bytes memory out) =
            BLS12_PAIRING_CHECK.staticcall(new bytes(PAIRING_PAIR_LENGTH));
        return success && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }

    function _verifySignature(bytes calldata signature, bytes32 message)
        private
        view
        returns (bool)
    {
        if (signature.length != G1_POINT_LENGTH) {
            return false;
        }

        // Rejeita ponto no infinito (assinatura toda zerada) para impedir pareamentos triviais.
        if (_isAllZeroCalldata128(signature)) {
            return false;
        }

        // Deriva H(publicInput[0]) on-chain via DST + BLS12_MAP_FP_TO_G1 (0x10).
        (bool mapOk, bytes memory messagePoint) = _hashToG1(message);
        if (!mapOk || _isAllZeroMemory128(messagePoint)) {
            return false;
        }

        // Monta os 2 pares EIP-2537 (768 bytes):
        //   Par 1: (signature, -G2)
        //   Par 2: (H(publicInput[0]), verifyingKey)
        bytes memory pairingInput = abi.encodePacked(
            signature, _negG2(), messagePoint, verifyingKey()
        );

        // A precompile 0x0f executa verificação de pertencimento à curva e ao subgrupo primo.
        (bool success, bytes memory out) = BLS12_PAIRING_CHECK.staticcall(pairingInput);
        return success && out.length == 32 && abi.decode(out, (uint256)) == 1;
    }

    function _negG2() private pure returns (bytes memory) {
        return abi.encodePacked(
            NEG_G2_X0_HI,
            NEG_G2_X0_LO,
            NEG_G2_X1_HI,
            NEG_G2_X1_LO,
            NEG_G2_Y0_HI,
            NEG_G2_Y0_LO,
            NEG_G2_Y1_HI,
            NEG_G2_Y1_LO
        );
    }

    function _hashToG1(bytes32 message) private view returns (bool, bytes memory) {
        // keccak256 produz 256 bits < p (381 bits), sempre elemento Fp canônico em 64B big-endian.
        bytes32 digest = keccak256(abi.encodePacked(DOMAIN_SEPARATOR, message));
        bytes memory fpInput = abi.encodePacked(bytes32(0), digest);
        (bool success, bytes memory out) = BLS12_MAP_FP_TO_G1.staticcall(fpInput);
        if (!success || out.length != G1_POINT_LENGTH) {
            return (false, "");
        }
        return (true, out);
    }

    function _isValidFp(bytes32 hi, bytes32 lo) private pure returns (bool) {
        uint256 hiVal = uint256(hi);
        uint256 loVal = uint256(lo);
        return hiVal < BLS12_381_P_HI || (hiVal == BLS12_381_P_HI && loVal < BLS12_381_P_LO);
    }

    function _isAllZeroCalldata128(bytes calldata data) private pure returns (bool isZero) {
        assembly {
            let acc := calldataload(data.offset)
            acc := or(acc, calldataload(add(data.offset, 0x20)))
            acc := or(acc, calldataload(add(data.offset, 0x40)))
            acc := or(acc, calldataload(add(data.offset, 0x60)))
            isZero := iszero(acc)
        }
    }

    function _isAllZeroMemory128(bytes memory data) private pure returns (bool isZero) {
        assembly {
            let acc := mload(add(data, 0x20))
            acc := or(acc, mload(add(data, 0x40)))
            acc := or(acc, mload(add(data, 0x60)))
            acc := or(acc, mload(add(data, 0x80)))
            isZero := iszero(acc)
        }
    }
}
