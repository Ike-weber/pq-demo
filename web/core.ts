// Browser-safe demo core: real key generation, user operation building, signing and the
// account-side validation path. No DOM and no Node APIs, so the page and the tests share it.
import { bytesToHex, getContractAddress, hexToBytes, keccak256, size, type Address, type Hex } from "viem";
import { predictAccountAddress } from "../src/account.ts";
import { packUserOpSignature, precompileGas, runPrecompile, unpackUserOpSignature, encodePrecompileInput } from "../src/precompile.ts";
import { getScheme, type Scheme, type SchemeName } from "../src/schemes.ts";
import {
  ENTRY_POINT_V08,
  buildUserOp,
  encodeExecute,
  encodeInitCode,
  estimatePreVerificationGas,
  getUserOpHash,
  type PackedUserOperation,
} from "../src/userop.ts";

/** Deployer of the demo factory. The factory address is this account's first CREATE address. */
export const DEMO_DEPLOYER: Address = "0x00000000000000000000000000000000000000d0";
export const DEMO_FACTORY: Address = getContractAddress({ from: DEMO_DEPLOYER, nonce: 0n });
export const SIG_VALIDATION_FAILED = 1;

export interface DemoAccount {
  scheme: Scheme;
  publicKey: Uint8Array;
  secretKey: Uint8Array;
  ownerPubKeyHash: Hex;
  factory: Address;
  entryPoint: Address;
  sender: Address;
  salt: bigint;
  chainId: number;
  keygenMs: number;
}

export interface DemoOptions {
  schemeName: SchemeName;
  salt: bigint;
  chainId: number;
  seed?: Uint8Array;
  now?: () => number;
}

/** Step 1: a real key pair and the counterfactual account address. */
export function createDemoAccount(o: DemoOptions): DemoAccount {
  const now = o.now ?? (() => Date.now());
  const scheme = getScheme(o.schemeName);
  const t0 = now();
  const { publicKey, secretKey } = scheme.keygen(o.seed);
  const keygenMs = now() - t0;
  const ownerPubKeyHash = keccak256(bytesToHex(publicKey));
  const sender = predictAccountAddress({
    factory: DEMO_FACTORY,
    entryPoint: ENTRY_POINT_V08,
    scheme: scheme.contractId,
    ownerPubKeyHash,
    salt: o.salt,
  });
  return { scheme, publicKey, secretKey, ownerPubKeyHash, factory: DEMO_FACTORY, entryPoint: ENTRY_POINT_V08, sender, salt: o.salt, chainId: o.chainId, keygenMs };
}

export interface SignedOp {
  label: string;
  op: PackedUserOperation;
  userOpHash: Hex;
  signature: Uint8Array;
  signMs: number;
  /** pk ++ sig ++ msg: the exact input of the verify precompile. */
  precompileInput: Uint8Array;
  precompileGas: bigint;
}

/** Step 2: the deploy operation (nonce 0, initCode) and the transfer operation (nonce 1, execute). */
export function buildAndSignOps(a: DemoAccount, recipient: Address, amountWei: bigint, now: () => number = () => Date.now()): SignedOp[] {
  const initCode = encodeInitCode(a.factory, a.scheme.contractId, a.ownerPubKeyHash, a.salt);
  const base = {
    sender: a.sender,
    verificationGasLimit: 600_000n,
    callGasLimit: 120_000n,
    preVerificationGas: 0n,
    maxFeePerGas: 2_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
  };
  const drafts: [string, PackedUserOperation][] = [
    ["UserOp 1: deploy (nonce 0, initCode)", buildUserOp({ ...base, nonce: 0n, initCode, callData: "0x" })],
    ["UserOp 2: transfer (nonce 1, execute)", buildUserOp({ ...base, nonce: 1n, callData: encodeExecute(recipient, amountWei) })],
  ];
  return drafts.map(([label, draft]) => {
    const sized = { ...draft, signature: packUserOpSignature(a.publicKey, new Uint8Array(a.scheme.signatureBytes)) };
    const withGas = { ...draft, preVerificationGas: estimatePreVerificationGas(sized) };
    const userOpHash = getUserOpHash(withGas, a.entryPoint, a.chainId);
    const hashBytes = hexToBytes(userOpHash);
    const t0 = now();
    const signature = a.scheme.sign(hashBytes, a.secretKey);
    const signMs = now() - t0;
    const op: PackedUserOperation = { ...withGas, signature: packUserOpSignature(a.publicKey, signature) };
    const precompileInput = encodePrecompileInput(a.scheme, { publicKey: a.publicKey, signature, message: hashBytes });
    return { label, op, userOpHash, signature, signMs, precompileInput, precompileGas: precompileGas(a.scheme, hashBytes.length) };
  });
}

export interface ValidationOutcome {
  ownerHashOk: boolean;
  /** The 32-byte precompile answer. */
  output: Hex;
  /** What XOnePQAccount.validateUserOp returns: 0 for a valid signature, 1 for any failure. */
  validationData: number;
}

/** The account-side path of XOnePQAccount.validateUserOp, with the precompile modelled by runPrecompile. */
export function validateLikeAccount(a: DemoAccount, op: PackedUserOperation, userOpHash: Hex): ValidationOutcome {
  const { publicKey, signature } = unpackUserOpSignature(op.signature);
  const ownerHashOk = keccak256(bytesToHex(publicKey)) === a.ownerPubKeyHash;
  let answer: Uint8Array = new Uint8Array(32);
  if (ownerHashOk && publicKey.length === a.scheme.publicKeyBytes && signature.length === a.scheme.signatureBytes) {
    const input = encodePrecompileInput(a.scheme, { publicKey, signature, message: hexToBytes(userOpHash) });
    answer = runPrecompile(a.scheme.precompile, input).output;
  }
  const valid = answer[31] === 1;
  return { ownerHashOk, output: bytesToHex(answer), validationData: valid ? 0 : SIG_VALIDATION_FAILED };
}

export interface VerifyReport {
  label: string;
  valid: ValidationOutcome;
  tampered: ValidationOutcome;
  /** Index of the signature byte that was flipped. */
  flippedByte: number;
}

/** Step 3: verify each operation, then flip one signature byte and verify again. */
export function verifyAndTamper(a: DemoAccount, ops: readonly SignedOp[], flippedByte = 0): VerifyReport[] {
  return ops.map((s) => {
    const valid = validateLikeAccount(a, s.op, s.userOpHash);
    const flipped = s.signature.slice();
    flipped[flippedByte] = (flipped[flippedByte] ?? 0) ^ 0x01;
    const tamperedOp = { ...s.op, signature: packUserOpSignature(a.publicKey, flipped) };
    return { label: s.label, valid, tampered: validateLikeAccount(a, tamperedOp, s.userOpHash), flippedByte };
  });
}

/** JSON of a user operation. Hex strings longer than `maxHex` characters are shortened unless it is 0. */
export function userOpToJson(op: PackedUserOperation, maxHex = 0): string {
  const cut = (h: string): string =>
    maxHex > 0 && h.length > maxHex ? `${h.slice(0, maxHex - 12)}...${h.slice(-8)} (${size(h as Hex)} bytes)` : h;
  return JSON.stringify(
    {
      sender: op.sender,
      nonce: `0x${op.nonce.toString(16)}`,
      initCode: cut(op.initCode),
      callData: cut(op.callData),
      accountGasLimits: op.accountGasLimits,
      preVerificationGas: `0x${op.preVerificationGas.toString(16)}`,
      gasFees: op.gasFees,
      paymasterAndData: op.paymasterAndData,
      signature: cut(op.signature),
    },
    null,
    2,
  );
}

/** Head and tail of a hex string for display. */
export function hexPreview(hex: string, head = 66, tail = 16): string {
  return hex.length <= head + tail + 3 ? hex : `${hex.slice(0, head)}...${hex.slice(-tail)}`;
}
