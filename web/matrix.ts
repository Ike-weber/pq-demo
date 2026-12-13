// Every post-quantum scheme id that xOneRS reserves for native type 0x50 transactions and PqAggregate.
// Sizes are in bytes. Base verify gas is the fixed part of base + 6 * ceil(messageLength / 32).
export interface MatrixRow {
  id: string;
  scheme: string;
  standard: string;
  publicKey: number;
  signature: number;
  /** null for the stateful scheme, which has no verifier. */
  baseGas: number | null;
  /** Precompile address when contracts can call the scheme, else null. */
  precompile: string | null;
}

export const MATRIX: readonly MatrixRow[] = [
  { id: "0x0002", scheme: "ML-DSA-65", standard: "FIPS 204, cat. 3", publicKey: 1952, signature: 3309, baseGas: 16000, precompile: "0x0113" },
  { id: "0x0003", scheme: "ML-DSA-87", standard: "FIPS 204, cat. 5", publicKey: 2592, signature: 4627, baseGas: 24000, precompile: null },
  { id: "0x0004", scheme: "SLH-DSA-SHA2-128s", standard: "FIPS 205, cat. 1", publicKey: 32, signature: 7856, baseGas: 60000, precompile: "0x0115" },
  { id: "0x0006", scheme: "leanXMSS-Keccak256-2L16 (stateful)", standard: "validator keys only", publicKey: 32, signature: 2404, baseGas: null, precompile: null },
  { id: "0x0008", scheme: "ML-DSA-44", standard: "FIPS 204, cat. 2", publicKey: 1312, signature: 2420, baseGas: 12000, precompile: null },
  { id: "0x0009", scheme: "Falcon-512", standard: "NIST round 3, cat. 1", publicKey: 897, signature: 666, baseGas: 16000, precompile: null },
  { id: "0x000a", scheme: "Falcon-1024", standard: "NIST round 3, cat. 5", publicKey: 1793, signature: 1280, baseGas: 64000, precompile: null },
  { id: "0x000b", scheme: "SLH-DSA-SHA2-128f", standard: "FIPS 205, cat. 1", publicKey: 32, signature: 17088, baseGas: 170000, precompile: null },
  { id: "0x000c", scheme: "SLH-DSA-SHA2-192s", standard: "FIPS 205, cat. 3", publicKey: 48, signature: 16224, baseGas: 85000, precompile: null },
  { id: "0x000d", scheme: "SLH-DSA-SHA2-192f", standard: "FIPS 205, cat. 3", publicKey: 48, signature: 35664, baseGas: 250000, precompile: null },
  { id: "0x000e", scheme: "SLH-DSA-SHA2-256s", standard: "FIPS 205, cat. 5", publicKey: 64, signature: 29792, baseGas: 125000, precompile: null },
  { id: "0x000f", scheme: "SLH-DSA-SHA2-256f", standard: "FIPS 205, cat. 5", publicKey: 64, signature: 49856, baseGas: 255000, precompile: null },
  { id: "0x0010", scheme: "SLH-DSA-SHAKE-128s", standard: "FIPS 205, cat. 1", publicKey: 32, signature: 7856, baseGas: 60000, precompile: null },
  { id: "0x0011", scheme: "SLH-DSA-SHAKE-128f", standard: "FIPS 205, cat. 1", publicKey: 32, signature: 17088, baseGas: 170000, precompile: null },
  { id: "0x0012", scheme: "SLH-DSA-SHAKE-192s", standard: "FIPS 205, cat. 3", publicKey: 48, signature: 16224, baseGas: 85000, precompile: null },
  { id: "0x0013", scheme: "SLH-DSA-SHAKE-192f", standard: "FIPS 205, cat. 3", publicKey: 48, signature: 35664, baseGas: 250000, precompile: null },
  { id: "0x0014", scheme: "SLH-DSA-SHAKE-256s", standard: "FIPS 205, cat. 5", publicKey: 64, signature: 29792, baseGas: 125000, precompile: null },
  { id: "0x0015", scheme: "SLH-DSA-SHAKE-256f", standard: "FIPS 205, cat. 5", publicKey: 64, signature: 49856, baseGas: 255000, precompile: null },
];
