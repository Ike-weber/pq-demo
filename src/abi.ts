import { parseAbi } from "viem";

export const factoryAbi = parseAbi([
  "function entryPoint() view returns (address)",
  "function createAccount(uint8 scheme, bytes32 ownerPubKeyHash, uint256 salt) returns (address account)",
  "function getAddress(uint8 scheme, bytes32 ownerPubKeyHash, uint256 salt) view returns (address)",
  "event AccountCreated(address indexed account, uint8 scheme, bytes32 ownerPubKeyHash, uint256 salt)",
]);

export const accountAbi = parseAbi([
  "function entryPoint() view returns (address)",
  "function scheme() view returns (uint8)",
  "function ownerPubKeyHash() view returns (bytes32)",
  "function execute(address dest, uint256 value, bytes func)",
  "function executeBatch((address target, uint256 value, bytes data)[] calls)",
  "function validateUserOp((address sender, uint256 nonce, bytes initCode, bytes callData, bytes32 accountGasLimits, uint256 preVerificationGas, bytes32 gasFees, bytes paymasterAndData, bytes signature) userOp, bytes32 userOpHash, uint256 missingAccountFunds) returns (uint256 validationData)",
]);

export const entryPointAbi = parseAbi([
  "function getNonce(address sender, uint192 key) view returns (uint256 nonce)",
  "function balanceOf(address account) view returns (uint256)",
  "function depositTo(address account) payable",
]);
