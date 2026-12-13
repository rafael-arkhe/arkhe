// SPDX-License-Identifier: GPL-3.0
pragma solidity ^0.8.24;

import {BLS12_381Verifier} from "../contracts/verifiers/BLS12_381Verifier.sol";

interface Vm {
    function expectEmit(bool checkTopic1, bool checkTopic2, bool checkTopic3, bool checkData) external;
}

/// @title Testes de verificação on-chain para BLS12_381Verifier (EIP-2537 / Pectra).
/// @dev Executar com: `forge test --evm-version prague --match-path test/BLS12_381Verifier.t.sol -vvv`
contract BLS12_381VerifierTest {
    Vm private constant VM = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    event Verified(address indexed sender, bool success, bytes32 publicInput);

    // Vetores criptográficos BLS12-381 (EIP-2537, 64 bytes big-endian por coordenada Fp)
    // gerados com py_ecc para DOMAIN_SEPARATOR = keccak256("ARKHE_BLOCO470_BLS12_381_V15"):
    //   sk_trusted   = 0x123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
    //   sk_untrusted = 0x0fedcba9876543210fedcba9876543210fedcba9876543210fedcba987654321
    //   publicInput  = bytes32(uint256(85))
    bytes private constant TRUSTED_PUBKEY_G2 =
        hex"000000000000000000000000000000000ae3f4bcb510f27a4e8a0815b98be6db"
        hex"7a609998618c80d3e20cc30330273313298e134f5bcd27441790472b8b1a62b4"
        hex"000000000000000000000000000000000fc7ac61f71e90fc3f8663602fed1d36"
        hex"02fab2b3248ef8c5cbde7cc6d6ae491f4e88482ad451051224d97b96c60c48a4"
        hex"0000000000000000000000000000000010da187b728eac76eaf47000751e1b97"
        hex"69f18489d3e7561f66f1359a9fcebab73cc68b389f04e306808b215c12b75617"
        hex"000000000000000000000000000000001898dcca0e05db0e8c9da428f0a5d6a0"
        hex"f83d5255c67751fd69ee4e63b4f19dbef03df4e12e90abfd6a74758bdddcbf1b";

    bytes private constant EXPECTED_HASH_TO_G1_85 =
        hex"00000000000000000000000000000000056546544e80758e33473e16695c6307"
        hex"a89083891d7d64f09747cd8112a0b3c6bcb55119a1ee82861bd67737069a017c"
        hex"00000000000000000000000000000000158b0c5dba47dbdc98ddc32d4cf6de95"
        hex"df095689c5cc8ac6d0032e705eb3e8b8612c216529f91de413ad2904be927745";

    bytes private constant VALID_SIG_TRUSTED_85 =
        hex"000000000000000000000000000000000f119459313794c6328076e4c7c7fad4"
        hex"6d765ff758f4d47a449e99d5d55b1020167a17d29f97a03f4217be111f32dcc9"
        hex"0000000000000000000000000000000010ce15e403fb9f866dde4545b745462f"
        hex"0c97ab617c7adc6b45d92310f05cc36f210a4780f0e287c217a8d13f685f7816";

    bytes private constant VALID_SIG_UNTRUSTED_85 =
        hex"000000000000000000000000000000000647e65b54d508fb9476485c2f9db747"
        hex"4d4c73f66f560c6df55ffaae11f6c17cd06b92e67e4460b44324300f757d1a7f"
        hex"000000000000000000000000000000001454e231be5e039000bd3daeffd76364"
        hex"4e7ac54270ad907d5fcbb1d859f9e0082977a86483fda26d2fa0d0879c0ab855";

    BLS12_381Verifier private verifier;

    function setUp() public {
        verifier = new BLS12_381Verifier(TRUSTED_PUBKEY_G2);
    }

    function testConstructorStoresImmutableVerifyingKey() public view {
        require(
            keccak256(verifier.verifyingKey()) == keccak256(TRUSTED_PUBKEY_G2),
            "chave de verificacao divergente"
        );
    }

    function testConstructorRejectsInvalidKeyLength() public {
        try new BLS12_381Verifier(new bytes(128)) {
            revert("deveria reverter para chave com comprimento invalido");
        } catch (bytes memory err) {
            require(
                bytes4(err) == BLS12_381Verifier.InvalidVerifyingKeyLength.selector,
                "erro inesperado para comprimento invalido"
            );
        }
    }

    function testConstructorRejectsPointAtInfinity() public {
        try new BLS12_381Verifier(new bytes(256)) {
            revert("deveria reverter para ponto no infinito");
        } catch (bytes memory err) {
            require(
                bytes4(err) == BLS12_381Verifier.PointAtInfinity.selector,
                "erro inesperado para ponto no infinito"
            );
        }
    }

    function testConstructorRejectsNonCanonicalFieldElement() public {
        bytes memory badKey = TRUSTED_PUBKEY_G2;
        // Define byte de padding superior como nao-nulo (valor >= 2^384 > p).
        badKey[0] = 0x01;
        try new BLS12_381Verifier(badKey) {
            revert("deveria reverter para coordenada Fp fora do intervalo");
        } catch (bytes memory err) {
            require(
                bytes4(err) == BLS12_381Verifier.InvalidFieldElement.selector,
                "erro inesperado para coordenada invalida"
            );
        }
    }

    function testIsEip2537Active() public view {
        require(verifier.isEip2537Active(), "EIP-2537 deve estar ativo no EVM Prague");
    }

    function testHashToG1MatchesReferenceVector() public view {
        bytes memory derived = verifier.hashToG1(bytes32(uint256(85)));
        require(
            keccak256(derived) == keccak256(EXPECTED_HASH_TO_G1_85),
            "hashToG1 divergente do vetor py_ecc"
        );
    }

    function testVerifyValidSignaturePassesAndEmitsVerified() public {
        bytes32[1] memory pubInput = [bytes32(uint256(85))];

        VM.expectEmit(true, false, false, true);
        emit Verified(address(this), true, pubInput[0]);

        bool ok = verifier.verify(VALID_SIG_TRUSTED_85, pubInput);
        require(ok, "assinatura valida deveria ser aceita");
    }

    function testVerifyRejectsAllZeroSignature() public {
        bytes32[1] memory pubInput = [bytes32(uint256(85))];

        VM.expectEmit(true, false, false, true);
        emit Verified(address(this), false, pubInput[0]);

        bool ok = verifier.verify(new bytes(128), pubInput);
        require(!ok, "assinatura toda zerada deve ser rejeitada");
    }

    function testVerifyRejectsWrongLengthSignature() public {
        bytes32[1] memory pubInput = [bytes32(uint256(85))];

        require(!verifier.verify(new bytes(0), pubInput), "assinatura vazia deve falhar");
        require(!verifier.verify(new bytes(96), pubInput), "assinatura de 96B deve falhar");
        require(!verifier.verify(new bytes(256), pubInput), "assinatura de 256B deve falhar");
    }

    function testVerifyRejectsSignatureForDifferentPublicInput() public {
        bytes32[1] memory wrongInput = [bytes32(uint256(86))];

        VM.expectEmit(true, false, false, true);
        emit Verified(address(this), false, wrongInput[0]);

        bool ok = verifier.verify(VALID_SIG_TRUSTED_85, wrongInput);
        require(!ok, "assinatura valida para phi=85 deve falhar para phi=86");
    }

    function testVerifyRejectsSignatureFromUntrustedKey() public {
        bytes32[1] memory pubInput = [bytes32(uint256(85))];

        VM.expectEmit(true, false, false, true);
        emit Verified(address(this), false, pubInput[0]);

        bool ok = verifier.verify(VALID_SIG_UNTRUSTED_85, pubInput);
        require(!ok, "assinatura de chave nao confiavel deve ser rejeitada");
    }

    function testVerifyRejectsInvalidCurvePoint() public {
        bytes32[1] memory pubInput = [bytes32(uint256(85))];
        bytes memory invalidPoint = VALID_SIG_TRUSTED_85;
        // Corrompe a coordenada y para sair da curva BLS12-381.
        invalidPoint[127] ^= 0x01;

        bool ok = verifier.verify(invalidPoint, pubInput);
        require(!ok, "ponto fora da curva deve ser rejeitado");
    }
}
