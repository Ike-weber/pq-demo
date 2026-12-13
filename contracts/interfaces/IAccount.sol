// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {PackedUserOperation} from "./IEntryPoint.sol";

/// @notice The account side of ERC-4337 v0.8: the EntryPoint calls it once per operation
/// during the validation phase.
interface IAccount {
    /// @param userOp The packed operation to validate.
    /// @param userOpHash EIP-712 hash of the operation, as the EntryPoint computes it.
    /// @param missingAccountFunds Wei the account must send to the EntryPoint to cover the prefund.
    /// @return validationData 0 for a valid signature, 1 for a failed signature, otherwise a
    /// packed (aggregator or failure flag, validUntil, validAfter) word.
    function validateUserOp(PackedUserOperation calldata userOp, bytes32 userOpHash, uint256 missingAccountFunds)
        external
        returns (uint256 validationData);
}
