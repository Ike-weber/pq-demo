// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {XOnePQAccount} from "./XOnePQAccount.sol";

/// @title XOnePQAccountFactory
/// @notice Deterministic CREATE2 factory for XOnePQAccount. A caller may use it as the
/// `initCode` target of an ERC-4337 operation: `factory ++ createAccount(scheme, hash, salt)`.
contract XOnePQAccountFactory {
    address public immutable entryPoint;

    event AccountCreated(address indexed account, uint8 scheme, bytes32 ownerPubKeyHash, uint256 salt);

    constructor(address entryPoint_) {
        entryPoint = entryPoint_;
    }

    /// @notice Deploy the account, or return it when it already exists.
    function createAccount(uint8 scheme, bytes32 ownerPubKeyHash, uint256 salt) external returns (XOnePQAccount account) {
        address predicted = getAddress(scheme, ownerPubKeyHash, salt);
        if (predicted.code.length != 0) return XOnePQAccount(payable(predicted));
        account = new XOnePQAccount{salt: bytes32(salt)}(entryPoint, scheme, ownerPubKeyHash);
        emit AccountCreated(address(account), scheme, ownerPubKeyHash, salt);
    }

    /// @notice The address `createAccount` produces for these arguments.
    function getAddress(uint8 scheme, bytes32 ownerPubKeyHash, uint256 salt) public view returns (address) {
        bytes32 initCodeHash =
            keccak256(abi.encodePacked(type(XOnePQAccount).creationCode, abi.encode(entryPoint, scheme, ownerPubKeyHash)));
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), bytes32(salt), initCodeHash)))));
    }
}
