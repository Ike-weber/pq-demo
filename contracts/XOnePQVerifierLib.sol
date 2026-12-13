// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @title XOnePQVerifierLib
/// @notice Calls the xOneRS post-quantum verify precompiles from Solidity.
/// @dev Precompile ABI, as implemented by xOneRS in its `pq-devnet` build:
///  - input   = publicKey ++ signature ++ message, no length prefixes. The message may have any
///              length; the key and signature have the exact fixed sizes of the scheme.
///  - output  = 32 bytes, big-endian 1 for a valid signature and 0 for anything else. A wrong
///              length, an undecodable key or a bad signature returns 0 and never reverts.
///  - gas     = base + 6 * ceil(messageLength / 32). A call with too little gas halts, so the
///              STATICCALL returns false and this library reports the signature as not valid.
///  - mode    = pure signing (FIPS 204 / FIPS 205 external interface) with an empty context.
library XOnePQVerifierLib {
    /// @dev Scheme 0 is deliberately unused so an unset field never selects a verifier.
    uint8 internal constant SCHEME_ML_DSA_65 = 1;
    uint8 internal constant SCHEME_SLH_DSA_SHA2_128S = 2;

    address internal constant ML_DSA_65_PRECOMPILE = address(0x0113);
    address internal constant SLH_DSA_SHA2_128S_PRECOMPILE = address(0x0115);

    // FIPS 204 Table 2 (ML-DSA-65).
    uint256 internal constant ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
    uint256 internal constant ML_DSA_65_SIGNATURE_BYTES = 3309;
    uint256 internal constant ML_DSA_65_BASE_GAS = 16_000;

    // FIPS 205 Table 2 (SLH-DSA-SHA2-128s).
    uint256 internal constant SLH_DSA_SHA2_128S_PUBLIC_KEY_BYTES = 32;
    uint256 internal constant SLH_DSA_SHA2_128S_SIGNATURE_BYTES = 7856;
    uint256 internal constant SLH_DSA_SHA2_128S_BASE_GAS = 60_000;

    uint256 internal constant GAS_PER_MESSAGE_WORD = 6;

    error UnknownScheme(uint8 scheme);

    /// @return supported True for a scheme this library can verify.
    function isSupported(uint8 scheme) internal pure returns (bool supported) {
        return scheme == SCHEME_ML_DSA_65 || scheme == SCHEME_SLH_DSA_SHA2_128S;
    }

    /// @return pk Public key size in bytes.
    /// @return sig Signature size in bytes.
    function sizes(uint8 scheme) internal pure returns (uint256 pk, uint256 sig) {
        if (scheme == SCHEME_ML_DSA_65) return (ML_DSA_65_PUBLIC_KEY_BYTES, ML_DSA_65_SIGNATURE_BYTES);
        if (scheme == SCHEME_SLH_DSA_SHA2_128S) {
            return (SLH_DSA_SHA2_128S_PUBLIC_KEY_BYTES, SLH_DSA_SHA2_128S_SIGNATURE_BYTES);
        }
        revert UnknownScheme(scheme);
    }

    /// @return The precompile that verifies `scheme`.
    function precompileOf(uint8 scheme) internal pure returns (address) {
        if (scheme == SCHEME_ML_DSA_65) return ML_DSA_65_PRECOMPILE;
        if (scheme == SCHEME_SLH_DSA_SHA2_128S) return SLH_DSA_SHA2_128S_PRECOMPILE;
        revert UnknownScheme(scheme);
    }

    /// @notice Gas the precompile charges for one verify of a `messageLength`-byte message.
    function verifyGas(uint8 scheme, uint256 messageLength) internal pure returns (uint256) {
        uint256 base;
        if (scheme == SCHEME_ML_DSA_65) base = ML_DSA_65_BASE_GAS;
        else if (scheme == SCHEME_SLH_DSA_SHA2_128S) base = SLH_DSA_SHA2_128S_BASE_GAS;
        else revert UnknownScheme(scheme);
        return base + GAS_PER_MESSAGE_WORD * ((messageLength + 31) / 32);
    }

    /// @notice Verify `signature` over `message` for `publicKey`.
    /// @dev Returns false for a wrong size without calling the precompile, and for any precompile
    /// failure (out of gas, absent precompile, short or non-boolean output). Reverts only for an
    /// unknown scheme.
    function verify(uint8 scheme, bytes memory publicKey, bytes memory signature, bytes memory message)
        internal
        view
        returns (bool)
    {
        (uint256 pkLen, uint256 sigLen) = sizes(scheme);
        if (publicKey.length != pkLen || signature.length != sigLen) return false;

        (bool ok, bytes memory ret) =
            precompileOf(scheme).staticcall(abi.encodePacked(publicKey, signature, message));
        if (!ok || ret.length != 32) return false;
        return abi.decode(ret, (uint256)) == 1;
    }
}
