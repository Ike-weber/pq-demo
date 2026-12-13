// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice ERC-4337 v0.8 packed user operation.
/// @dev accountGasLimits = verificationGasLimit (high 16 bytes) | callGasLimit (low 16 bytes).
/// gasFees = maxPriorityFeePerGas (high 16 bytes) | maxFeePerGas (low 16 bytes).
struct PackedUserOperation {
    address sender;
    uint256 nonce;
    bytes initCode;
    bytes callData;
    bytes32 accountGasLimits;
    uint256 preVerificationGas;
    bytes32 gasFees;
    bytes paymasterAndData;
    bytes signature;
}

/// @notice The subset of the ERC-4337 v0.8 EntryPoint that this demo uses.
interface IEntryPoint {
    function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;

    function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);

    function getNonce(address sender, uint192 key) external view returns (uint256 nonce);

    function balanceOf(address account) external view returns (uint256);

    function depositTo(address account) external payable;
}
