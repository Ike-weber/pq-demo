import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { bytesToHex } from "viem";
import {
  decodePrecompileInput,
  encodePrecompileInput,
  packUserOpSignature,
  precompileGas,
  runPrecompile,
  unpackUserOpSignature,
} from "../src/precompile.ts";
import { SCHEMES } from "../src/schemes.ts";

const message = new Uint8Array(32).map((_, i) => i);

for (const scheme of Object.values(SCHEMES)) {
  describe(`${scheme.precompile} ${scheme.label}`, () => {
    const { publicKey, secretKey } = scheme.keygen();
    const signature = scheme.sign(message, secretKey);
    const input = encodePrecompileInput(scheme, { publicKey, signature, message });

    it("lays the input out as pk || sig || msg with no prefixes", () => {
      assert.equal(input.length, scheme.publicKeyBytes + scheme.signatureBytes + message.length);
      assert.deepEqual(input.slice(0, scheme.publicKeyBytes), publicKey);
      assert.deepEqual(input.slice(scheme.publicKeyBytes, scheme.publicKeyBytes + scheme.signatureBytes), signature);
      assert.deepEqual(input.slice(scheme.publicKeyBytes + scheme.signatureBytes), message);
    });

    it("decodes what it encodes", () => {
      const parts = decodePrecompileInput(scheme, input);
      assert.deepEqual(parts, { publicKey, signature, message });
    });

    it("accepts an empty message and a long message", () => {
      const empty = new Uint8Array();
      const long = new Uint8Array(1000).fill(9);
      for (const m of [empty, long]) {
        const sig = scheme.sign(m, secretKey);
        const r = runPrecompile(scheme.precompile, encodePrecompileInput(scheme, { publicKey, signature: sig, message: m }));
        assert.equal(r.output[31], 1);
        assert.equal(r.gasUsed, precompileGas(scheme, m.length));
      }
    });

    it("answers 32 bytes with a final 1 for a valid signature", () => {
      const r = runPrecompile(scheme.precompile, input);
      assert.equal(r.ok, true);
      assert.equal(r.output.length, 32);
      assert.equal(bytesToHex(r.output), `0x${"00".repeat(31)}01`);
      assert.equal(r.gasUsed, scheme.baseGas + 6n);
    });

    it("answers 0 for a flipped signature byte", () => {
      const bad = input.slice();
      bad[scheme.publicKeyBytes + 5] = (bad[scheme.publicKeyBytes + 5] ?? 0) ^ 0x01;
      const r = runPrecompile(scheme.precompile, bad);
      assert.equal(bytesToHex(r.output), `0x${"00".repeat(32)}`);
    });

    it("answers 0 for a wrong public key and for a changed message", () => {
      const other = scheme.keygen().publicKey;
      const wrongKey = encodePrecompileInput(scheme, { publicKey: other, signature, message });
      assert.equal(runPrecompile(scheme.precompile, wrongKey).output[31], 0);
      const wrongMsg = input.slice();
      wrongMsg[wrongMsg.length - 1] = (wrongMsg[wrongMsg.length - 1] ?? 0) ^ 0xff;
      assert.equal(runPrecompile(scheme.precompile, wrongMsg).output[31], 0);
    });

    it("answers 0, never an error, for a truncated input", () => {
      for (const len of [0, 1, scheme.publicKeyBytes, scheme.publicKeyBytes + scheme.signatureBytes - 1]) {
        const r = runPrecompile(scheme.precompile, input.slice(0, len));
        assert.equal(r.ok, true);
        assert.equal(r.output[31], 0);
      }
      assert.throws(() => decodePrecompileInput(scheme, input.slice(0, 10)), /input must be at least/);
    });

    it("halts when the gas limit is below the charge", () => {
      const r = runPrecompile(scheme.precompile, input, scheme.baseGas + 5n);
      assert.equal(r.ok, false);
      assert.equal(r.output.length, 0);
      assert.equal(runPrecompile(scheme.precompile, input, scheme.baseGas + 6n).ok, true);
    });

    it("refuses to encode a key or signature of the wrong size", () => {
      assert.throws(() => encodePrecompileInput(scheme, { publicKey: publicKey.slice(1), signature, message }), /public key must be/);
      assert.throws(() => encodePrecompileInput(scheme, { publicKey, signature: signature.slice(1), message }), /signature must be/);
    });

    it("round-trips userOp.signature", () => {
      const packed = packUserOpSignature(publicKey, signature);
      const back = unpackUserOpSignature(packed);
      assert.deepEqual(back.publicKey, publicKey);
      assert.deepEqual(back.signature, signature);
    });
  });
}

describe("precompile model", () => {
  it("rejects an address that is not a PQ verifier", () => {
    assert.throws(() => runPrecompile("0x0000000000000000000000000000000000000114", new Uint8Array()), /no post-quantum verifier/);
  });

  it("charges base + 6 per started 32-byte word", () => {
    assert.equal(precompileGas("ml-dsa-65", 0), 16_000n);
    assert.equal(precompileGas("ml-dsa-65", 1), 16_006n);
    assert.equal(precompileGas("ml-dsa-65", 32), 16_006n);
    assert.equal(precompileGas("ml-dsa-65", 33), 16_012n);
    assert.equal(precompileGas("slh-dsa-sha2-128s", 64), 60_012n);
  });

  it("sizes userOp.signature as the ABI encoding of two byte strings", () => {
    const ml = packUserOpSignature(new Uint8Array(1952), new Uint8Array(3309));
    const slh = packUserOpSignature(new Uint8Array(32), new Uint8Array(7856));
    assert.equal((ml.length - 2) / 2, 5408);
    assert.equal((slh.length - 2) / 2, 8032);
  });
});
