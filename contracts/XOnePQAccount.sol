// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {IAccount} from "./interfaces/IAccount.sol";
import {PackedUserOperation} from "./interfaces/IEntryPoint.sol";
import {XOnePQVerifierLib} from "./XOnePQVerifierLib.sol";

/// @title XOnePQAccount
/// @notice ERC-4337 v0.8 smart account whose owner is a post-quantum public key.
/// @dev The account stores the keccak256 hash of the owner key, not the key. Each operation
/// carries the key and the signature in `userOp.signature` as `abi.encode(bytes publicKey, bytes
/// signature)`; the account checks the key against the stored hash and then verifies the
/// signature over `userOpHash` with an xOneRS precompile (0x0113 ML-DSA-65, 0x0115
/// SLH-DSA-SHA2-128s). The three fixed fields are immutables, so validation reads no storage.
/// Unaudited demo code for a devnet; do not use it with real funds.
contract XOnePQAccount is IAccount {
    uint256 internal constant SIG_VALIDATION_FAILED = 1;
    uint256 internal constant SIG_VALIDATION_SUCCESS = 0;

    /// @notice One call of an `executeBatch`.
    struct Call {
        address target;
        uint256 value;
        bytes data;
    }

    address public immutable entryPoint;
    uint8 public immutable scheme;
    bytes32 public immutable ownerPubKeyHash;

    error NotEntryPoint();
    error UnsupportedScheme(uint8 scheme);
    error CallFailed(uint256 index, bytes reason);

    event Executed(address indexed target, uint256 value, bytes data);

    constructor(address entryPoint_, uint8 scheme_, bytes32 ownerPubKeyHash_) {
        if (!XOnePQVerifierLib.isSupported(scheme_)) revert UnsupportedScheme(scheme_);
        entryPoint = entryPoint_;
        scheme = scheme_;
        ownerPubKeyHash = ownerPubKeyHash_;
    }

    receive() external payable {}

    modifier onlyEntryPoint() {
        if (msg.sender != entryPoint) revert NotEntryPoint();
        _;
    }

    /// @inheritdoc IAccount
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        onlyEntryPoint
        returns (uint256 validationData)
    {
        validationData = _validateSignature(userOp.signature, userOpHash);
        if (missingAccountFunds != 0) {
            // The EntryPoint checks its own deposit after this call, so the result is not needed.
            (bool paid,) = payable(msg.sender).call{value: missingAccountFunds}("");
            paid;
        }
    }

    /// @notice Run one call from the account. Only the EntryPoint may call it.
    function execute(address dest, uint256 value, bytes calldata func) external onlyEntryPoint {
        _call(0, dest, value, func);
    }

    /// @notice Run several calls in order; one failure reverts the whole batch.
    function executeBatch(Call[] calldata calls) external onlyEntryPoint {
        for (uint256 i = 0; i < calls.length; i++) {
            _call(i, calls[i].target, calls[i].value, calls[i].data);
        }
    }

    function _call(uint256 index, address target, uint256 value, bytes calldata data) internal {
        (bool ok, bytes memory ret) = target.call{value: value}(data);
        if (!ok) revert CallFailed(index, ret);
        emit Executed(target, value, data);
    }

    function _validateSignature(bytes calldata packed, bytes32 userOpHash) internal view returns (uint256) {
        // Two offsets and two lengths are the smallest well-formed encoding.
        if (packed.length < 128) return SIG_VALIDATION_FAILED;
        (bytes memory publicKey, bytes memory signature) = abi.decode(packed, (bytes, bytes));
        if (keccak256(publicKey) != ownerPubKeyHash) return SIG_VALIDATION_FAILED;
        bool valid = XOnePQVerifierLib.verify(scheme, publicKey, signature, abi.encodePacked(userOpHash));
        return valid ? SIG_VALIDATION_SUCCESS : SIG_VALIDATION_FAILED;
    }
}
