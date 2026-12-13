// Registry of the post-quantum signature schemes that xOneRS exposes to smart contracts.
// Sizes, addresses and gas come from the xOneRS pq-devnet precompile table (pq_scheme.rs).
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { slh_dsa_sha2_128s } from "@noble/post-quantum/slh-dsa.js";

export type SchemeName = "ml-dsa-65" | "slh-dsa-sha2-128s";

export interface Scheme {
  readonly name: SchemeName;
  readonly label: string;
  readonly standard: string;
  /** Value stored in XOnePQAccount.scheme and passed to the factory. */
  readonly contractId: 1 | 2;
  /** Algorithm id used by native type 0x50 transactions on xOneRS. */
  readonly algorithmId: number;
  /** Precompile that verifies this scheme from contract code. */
  readonly precompile: `0x${string}`;
  readonly publicKeyBytes: number;
  readonly signatureBytes: number;
  readonly secretKeyBytes: number;
  readonly seedBytes: number;
  /** Fixed part of the precompile gas charge. */
  readonly baseGas: bigint;
  /** Gas per 32-byte word of message, rounded up. */
  readonly gasPerWord: bigint;
  keygen(seed?: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
  /** Pure signing, empty context, over the message itself. */
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): boolean;
}

export const ML_DSA_65: Scheme = {
  name: "ml-dsa-65",
  label: "ML-DSA-65",
  standard: "FIPS 204",
  contractId: 1,
  algorithmId: 0x0002,
  precompile: "0x0000000000000000000000000000000000000113",
  publicKeyBytes: 1952,
  signatureBytes: 3309,
  secretKeyBytes: 4032,
  seedBytes: 32,
  baseGas: 16_000n,
  gasPerWord: 6n,
  keygen: (seed) => ml_dsa65.keygen(seed),
  sign: (message, secretKey) => ml_dsa65.sign(message, secretKey),
  verify: (signature, message, publicKey) => ml_dsa65.verify(signature, message, publicKey),
};

export const SLH_DSA_SHA2_128S: Scheme = {
  name: "slh-dsa-sha2-128s",
  label: "SLH-DSA-SHA2-128s",
  standard: "FIPS 205",
  contractId: 2,
  algorithmId: 0x0004,
  precompile: "0x0000000000000000000000000000000000000115",
  publicKeyBytes: 32,
  signatureBytes: 7856,
  secretKeyBytes: 64,
  seedBytes: 48,
  baseGas: 60_000n,
  gasPerWord: 6n,
  keygen: (seed) => slh_dsa_sha2_128s.keygen(seed),
  sign: (message, secretKey) => slh_dsa_sha2_128s.sign(message, secretKey),
  verify: (signature, message, publicKey) => slh_dsa_sha2_128s.verify(signature, message, publicKey),
};

export const SCHEMES: Readonly<Record<SchemeName, Scheme>> = {
  "ml-dsa-65": ML_DSA_65,
  "slh-dsa-sha2-128s": SLH_DSA_SHA2_128S,
};

export const SCHEME_NAMES = Object.keys(SCHEMES) as SchemeName[];

export function getScheme(name: string): Scheme {
  const s = (SCHEMES as Record<string, Scheme | undefined>)[name];
  if (!s) throw new Error(`unknown scheme "${name}"; expected one of ${SCHEME_NAMES.join(", ")}`);
  return s;
}

export function schemeByContractId(id: number): Scheme {
  const s = Object.values(SCHEMES).find((x) => x.contractId === id);
  if (!s) throw new Error(`unknown contract scheme id ${id}`);
  return s;
}

export function schemeByPrecompile(address: string): Scheme {
  const s = Object.values(SCHEMES).find((x) => x.precompile.toLowerCase() === address.toLowerCase());
  if (!s) throw new Error(`no post-quantum verifier at ${address}`);
  return s;
}
