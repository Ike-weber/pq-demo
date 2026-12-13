import {
  concatHex,
  encodeAbiParameters,
  getCreate2Address,
  keccak256,
  pad,
  toHex,
  type Address,
  type Hex,
} from "viem";
import { loadArtifact } from "./artifacts.ts";

export interface AccountParams {
  factory: Address;
  entryPoint: Address;
  /** Contract scheme id: 1 = ML-DSA-65, 2 = SLH-DSA-SHA2-128s. */
  scheme: number;
  ownerPubKeyHash: Hex;
  salt: bigint;
}

/** keccak256 of the account creation code with its constructor arguments appended. */
export function accountInitCodeHash(p: Pick<AccountParams, "entryPoint" | "scheme" | "ownerPubKeyHash">): Hex {
  const args = encodeAbiParameters(
    [{ type: "address" }, { type: "uint8" }, { type: "bytes32" }],
    [p.entryPoint, p.scheme, p.ownerPubKeyHash],
  );
  return keccak256(concatHex([loadArtifact("XOnePQAccount").bytecode, args]));
}

/** The address XOnePQAccountFactory.getAddress returns, computed without a chain. */
export function predictAccountAddress(p: AccountParams): Address {
  return getCreate2Address({
    from: p.factory,
    salt: pad(toHex(p.salt), { size: 32 }),
    bytecodeHash: accountInitCodeHash(p),
  });
}
