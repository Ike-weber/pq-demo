// Payload codec and a reference model of the xOneRS verify precompiles (0x0113, 0x0115).
//
//   input  = publicKey ++ signature ++ message   (fixed-size key and signature, message of any length)
//   output = 32 bytes, big-endian 1 for a valid signature, 0 for anything else (never a revert)
//   gas    = baseGas + 6 * ceil(messageLength / 32); not enough gas halts the call
import { concatHex, decodeAbiParameters, encodeAbiParameters, hexToBytes, bytesToHex, type Hex } from "viem";
import { getScheme, schemeByPrecompile, type Scheme, type SchemeName } from "./schemes.ts";

export interface PrecompileParts {
  publicKey: Uint8Array;
  signature: Uint8Array;
  message: Uint8Array;
}

function scheme(s: Scheme | SchemeName): Scheme {
  return typeof s === "string" ? getScheme(s) : s;
}

/** Build the exact precompile input. Rejects a key or signature of the wrong size. */
export function encodePrecompileInput(s: Scheme | SchemeName, parts: PrecompileParts): Uint8Array {
  const sch = scheme(s);
  if (parts.publicKey.length !== sch.publicKeyBytes) {
    throw new Error(`${sch.label} public key must be ${sch.publicKeyBytes} bytes, got ${parts.publicKey.length}`);
  }
  if (parts.signature.length !== sch.signatureBytes) {
    throw new Error(`${sch.label} signature must be ${sch.signatureBytes} bytes, got ${parts.signature.length}`);
  }
  const out = new Uint8Array(parts.publicKey.length + parts.signature.length + parts.message.length);
  out.set(parts.publicKey, 0);
  out.set(parts.signature, parts.publicKey.length);
  out.set(parts.message, parts.publicKey.length + parts.signature.length);
  return out;
}

/** Split a precompile input back into its three parts. Throws when it is shorter than key + signature. */
export function decodePrecompileInput(s: Scheme | SchemeName, input: Uint8Array): PrecompileParts {
  const sch = scheme(s);
  const fixed = sch.publicKeyBytes + sch.signatureBytes;
  if (input.length < fixed) {
    throw new Error(`${sch.label} input must be at least ${fixed} bytes, got ${input.length}`);
  }
  return {
    publicKey: input.slice(0, sch.publicKeyBytes),
    signature: input.slice(sch.publicKeyBytes, fixed),
    message: input.slice(fixed),
  };
}

/** Gas the precompile charges for a message of `messageLength` bytes. */
export function precompileGas(s: Scheme | SchemeName, messageLength: number): bigint {
  const sch = scheme(s);
  return sch.baseGas + sch.gasPerWord * BigInt(Math.ceil(messageLength / 32));
}

export interface PrecompileResult {
  /** False when the gas limit is below the charge: the call halts and returns no data. */
  ok: boolean;
  gasUsed: bigint;
  output: Uint8Array;
}

/**
 * Behave like the xOneRS precompile at `address`: charge gas first, then answer 32 bytes with a
 * final byte of 1 for a valid signature. A short input, a key that does not decode or a bad
 * signature answer 0.
 */
export function runPrecompile(address: string, input: Uint8Array, gasLimit: bigint = BigInt(Number.MAX_SAFE_INTEGER)): PrecompileResult {
  const sch = schemeByPrecompile(address);
  const fixed = sch.publicKeyBytes + sch.signatureBytes;
  const gas = precompileGas(sch, Math.max(0, input.length - fixed));
  if (gas > gasLimit) return { ok: false, gasUsed: gasLimit, output: new Uint8Array() };
  const output = new Uint8Array(32);
  if (input.length >= fixed) {
    const { publicKey, signature, message } = decodePrecompileInput(sch, input);
    let valid = false;
    try {
      valid = sch.verify(signature, message, publicKey);
    } catch {
      valid = false;
    }
    output[31] = valid ? 1 : 0;
  }
  return { ok: true, gasUsed: gas, output };
}

/** Pack a key and signature into `userOp.signature`: `abi.encode(bytes publicKey, bytes signature)`. */
export function packUserOpSignature(publicKey: Uint8Array, signature: Uint8Array): Hex {
  return encodeAbiParameters([{ type: "bytes" }, { type: "bytes" }], [bytesToHex(publicKey), bytesToHex(signature)]);
}

export function unpackUserOpSignature(packed: Hex): { publicKey: Uint8Array; signature: Uint8Array } {
  const [pk, sig] = decodeAbiParameters([{ type: "bytes" }, { type: "bytes" }], packed);
  return { publicKey: hexToBytes(pk), signature: hexToBytes(sig) };
}

/** The same input as hex, convenient for logs and RPC calls. */
export function precompileInputHex(s: Scheme | SchemeName, parts: PrecompileParts): Hex {
  return concatHex([bytesToHex(encodePrecompileInput(s, parts))]);
}
