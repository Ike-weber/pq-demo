// ERC-4337 v0.8 user operations: packing, hashing, call encoding and a bundler JSON-RPC client.
import {
  concatHex,
  encodeFunctionData,
  hashTypedData,
  hexToBigInt,
  numberToHex,
  pad,
  size,
  slice,
  toHex,
  type Address,
  type Hex,
} from "viem";
import { accountAbi, factoryAbi } from "./abi.ts";

/** Canonical ERC-4337 v0.8 EntryPoint address. */
export const ENTRY_POINT_V08: Address = "0x4337084D9E255Ff0702461CF8895CE9E3b5Ff108";

export interface PackedUserOperation {
  sender: Address;
  nonce: bigint;
  initCode: Hex;
  callData: Hex;
  /** verificationGasLimit (high 16 bytes) | callGasLimit (low 16 bytes) */
  accountGasLimits: Hex;
  preVerificationGas: bigint;
  /** maxPriorityFeePerGas (high 16 bytes) | maxFeePerGas (low 16 bytes) */
  gasFees: Hex;
  paymasterAndData: Hex;
  signature: Hex;
}

export interface Call {
  target: Address;
  value: bigint;
  data: Hex;
}

export const MAX_UINT128 = (1n << 128n) - 1n;

/** Pack two uint128 values into one bytes32, `high` first. */
export function packUint128Pair(high: bigint, low: bigint): Hex {
  if (high < 0n || low < 0n || high > MAX_UINT128 || low > MAX_UINT128) throw new Error("value does not fit in uint128");
  return concatHex([pad(toHex(high), { size: 16 }), pad(toHex(low), { size: 16 })]);
}

export function unpackUint128Pair(word: Hex): [bigint, bigint] {
  if (size(word) !== 32) throw new Error("expected a bytes32 word");
  return [hexToBigInt(slice(word, 0, 16)), hexToBigInt(slice(word, 16, 32))];
}

export interface UserOpFields {
  sender: Address;
  nonce: bigint;
  initCode?: Hex;
  callData: Hex;
  verificationGasLimit: bigint;
  callGasLimit: bigint;
  preVerificationGas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  paymasterAndData?: Hex;
  signature?: Hex;
}

export function buildUserOp(f: UserOpFields): PackedUserOperation {
  return {
    sender: f.sender,
    nonce: f.nonce,
    initCode: f.initCode ?? "0x",
    callData: f.callData,
    accountGasLimits: packUint128Pair(f.verificationGasLimit, f.callGasLimit),
    preVerificationGas: f.preVerificationGas,
    gasFees: packUint128Pair(f.maxPriorityFeePerGas, f.maxFeePerGas),
    paymasterAndData: f.paymasterAndData ?? "0x",
    signature: f.signature ?? "0x",
  };
}

const userOpTypes = {
  PackedUserOperation: [
    { name: "sender", type: "address" },
    { name: "nonce", type: "uint256" },
    { name: "initCode", type: "bytes" },
    { name: "callData", type: "bytes" },
    { name: "accountGasLimits", type: "bytes32" },
    { name: "preVerificationGas", type: "uint256" },
    { name: "gasFees", type: "bytes32" },
    { name: "paymasterAndData", type: "bytes" },
  ],
} as const;

/**
 * The v0.8 userOpHash: an EIP-712 digest over every field except the signature, under the domain
 * (name "ERC4337", version "1", chainId, entryPoint).
 */
export function getUserOpHash(op: PackedUserOperation, entryPoint: Address, chainId: number | bigint): Hex {
  return hashTypedData({
    domain: { name: "ERC4337", version: "1", chainId: Number(chainId), verifyingContract: entryPoint },
    types: userOpTypes,
    primaryType: "PackedUserOperation",
    message: {
      sender: op.sender,
      nonce: op.nonce,
      initCode: op.initCode,
      callData: op.callData,
      accountGasLimits: op.accountGasLimits,
      preVerificationGas: op.preVerificationGas,
      gasFees: op.gasFees,
      paymasterAndData: op.paymasterAndData,
    },
  });
}

/** `factory ++ createAccount(scheme, ownerPubKeyHash, salt)`: the deployment part of a first operation. */
export function encodeInitCode(factory: Address, scheme: number, ownerPubKeyHash: Hex, salt: bigint): Hex {
  const data = encodeFunctionData({ abi: factoryAbi, functionName: "createAccount", args: [scheme, ownerPubKeyHash, salt] });
  return concatHex([factory, data]);
}

export function encodeExecute(dest: Address, value: bigint, data: Hex = "0x"): Hex {
  return encodeFunctionData({ abi: accountAbi, functionName: "execute", args: [dest, value, data] });
}

export function encodeExecuteBatch(calls: readonly Call[]): Hex {
  return encodeFunctionData({ abi: accountAbi, functionName: "executeBatch", args: [calls] });
}

/** The unpacked JSON shape that v0.7+ bundlers accept over RPC. */
export function toRpcUserOp(op: PackedUserOperation): Record<string, string> {
  const [verificationGasLimit, callGasLimit] = unpackUint128Pair(op.accountGasLimits);
  const [maxPriorityFeePerGas, maxFeePerGas] = unpackUint128Pair(op.gasFees);
  const out: Record<string, string> = {
    sender: op.sender,
    nonce: numberToHex(op.nonce),
    callData: op.callData,
    callGasLimit: numberToHex(callGasLimit),
    verificationGasLimit: numberToHex(verificationGasLimit),
    preVerificationGas: numberToHex(op.preVerificationGas),
    maxFeePerGas: numberToHex(maxFeePerGas),
    maxPriorityFeePerGas: numberToHex(maxPriorityFeePerGas),
    signature: op.signature,
  };
  if (size(op.initCode) > 0) {
    out.factory = slice(op.initCode, 0, 20);
    out.factoryData = slice(op.initCode, 20);
  }
  if (size(op.paymasterAndData) > 0) {
    out.paymaster = slice(op.paymasterAndData, 0, 20);
    out.paymasterVerificationGasLimit = numberToHex(hexToBigInt(slice(op.paymasterAndData, 20, 36)));
    out.paymasterPostOpGasLimit = numberToHex(hexToBigInt(slice(op.paymasterAndData, 36, 52)));
    out.paymasterData = slice(op.paymasterAndData, 52);
  }
  return out;
}

export interface GasEstimate {
  preVerificationGas: bigint;
  verificationGasLimit: bigint;
  callGasLimit: bigint;
}

export interface UserOpReceipt {
  userOpHash: Hex;
  success: boolean;
  actualGasCost: Hex;
  actualGasUsed: Hex;
  receipt: { transactionHash: Hex; blockNumber: Hex };
}

type Fetch = typeof fetch;

/** Minimal bundler JSON-RPC client. */
export class BundlerClient {
  readonly url: string;
  private readonly doFetch: Fetch;
  private nextId = 1;

  constructor(url: string, doFetch: Fetch = fetch) {
    this.url = url;
    this.doFetch = doFetch;
  }

  async request<T>(method: string, params: unknown[]): Promise<T> {
    const res = await this.doFetch(this.url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: this.nextId++, method, params }),
    });
    if (!res.ok) throw new Error(`bundler HTTP ${res.status} for ${method}`);
    const body = (await res.json()) as { result?: T; error?: { code: number; message: string } };
    if (body.error) throw new Error(`bundler ${method} failed (${body.error.code}): ${body.error.message}`);
    return body.result as T;
  }

  async estimateUserOperationGas(op: PackedUserOperation, entryPoint: Address): Promise<GasEstimate> {
    const r = await this.request<Record<string, Hex>>("eth_estimateUserOperationGas", [toRpcUserOp(op), entryPoint]);
    return {
      preVerificationGas: hexToBigInt(r.preVerificationGas as Hex),
      verificationGasLimit: hexToBigInt(r.verificationGasLimit as Hex),
      callGasLimit: hexToBigInt(r.callGasLimit as Hex),
    };
  }

  /** @returns the userOpHash the bundler computed. */
  async sendUserOperation(op: PackedUserOperation, entryPoint: Address): Promise<Hex> {
    return this.request<Hex>("eth_sendUserOperation", [toRpcUserOp(op), entryPoint]);
  }

  async getUserOperationReceipt(userOpHash: Hex): Promise<UserOpReceipt | null> {
    return this.request<UserOpReceipt | null>("eth_getUserOperationReceipt", [userOpHash]);
  }

  async waitForReceipt(userOpHash: Hex, timeoutMs = 120_000, intervalMs = 2_000): Promise<UserOpReceipt> {
    const deadline = Date.now() + timeoutMs;
    for (;;) {
      const r = await this.getUserOperationReceipt(userOpHash);
      if (r) return r;
      if (Date.now() > deadline) throw new Error(`timed out waiting for user operation ${userOpHash}`);
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
  }
}

/** Calldata gas of a byte string: 16 per non-zero byte, 4 per zero byte. */
export function calldataGas(data: Hex): bigint {
  let gas = 0n;
  for (let i = 2; i < data.length; i += 2) gas += data.slice(i, i + 2) === "00" ? 4n : 16n;
  return gas;
}

/**
 * A rough preVerificationGas: the 21,000 base plus the calldata gas of every byte field and a flat
 * allowance for the fixed words. Bundlers compute their own figure; this is for offline sizing.
 */
export function estimatePreVerificationGas(op: PackedUserOperation): bigint {
  const dynamic = [op.initCode, op.callData, op.paymasterAndData, op.signature];
  const fixedWords = 9n * 32n * 16n;
  return 21_000n + fixedWords + dynamic.reduce((sum, f) => sum + calldataGas(f), 0n);
}
