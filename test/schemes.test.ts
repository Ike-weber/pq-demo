import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { ML_DSA_65, SCHEMES, SCHEME_NAMES, SLH_DSA_SHA2_128S, getScheme, schemeByContractId, schemeByPrecompile } from "../src/schemes.ts";

const message = new TextEncoder().encode("xone post-quantum account");

describe("scheme registry", () => {
  it("lists exactly the two contract-callable schemes", () => {
    assert.deepEqual(SCHEME_NAMES, ["ml-dsa-65", "slh-dsa-sha2-128s"]);
  });

  it("matches the xOneRS precompile table", () => {
    assert.equal(ML_DSA_65.precompile, "0x0000000000000000000000000000000000000113");
    assert.equal(ML_DSA_65.algorithmId, 0x0002);
    assert.equal(ML_DSA_65.publicKeyBytes, 1952);
    assert.equal(ML_DSA_65.signatureBytes, 3309);
    assert.equal(ML_DSA_65.baseGas, 16_000n);
    assert.equal(SLH_DSA_SHA2_128S.precompile, "0x0000000000000000000000000000000000000115");
    assert.equal(SLH_DSA_SHA2_128S.algorithmId, 0x0004);
    assert.equal(SLH_DSA_SHA2_128S.publicKeyBytes, 32);
    assert.equal(SLH_DSA_SHA2_128S.signatureBytes, 7856);
    assert.equal(SLH_DSA_SHA2_128S.baseGas, 60_000n);
    for (const s of Object.values(SCHEMES)) assert.equal(s.gasPerWord, 6n);
  });

  it("looks schemes up and rejects unknown ones", () => {
    assert.equal(getScheme("ml-dsa-65"), ML_DSA_65);
    assert.equal(schemeByContractId(2), SLH_DSA_SHA2_128S);
    assert.equal(schemeByPrecompile("0x0000000000000000000000000000000000000113"), ML_DSA_65);
    assert.throws(() => getScheme("falcon-512"), /unknown scheme/);
    assert.throws(() => schemeByContractId(0), /unknown contract scheme id/);
    assert.throws(() => schemeByPrecompile("0x0000000000000000000000000000000000000114"), /no post-quantum verifier/);
  });
});

for (const scheme of Object.values(SCHEMES)) {
  describe(`${scheme.label} (${scheme.standard})`, () => {
    const { publicKey, secretKey } = scheme.keygen();
    const signature = scheme.sign(message, secretKey);

    it("produces the exact key and signature sizes", () => {
      assert.equal(publicKey.length, scheme.publicKeyBytes);
      assert.equal(secretKey.length, scheme.secretKeyBytes);
      assert.equal(signature.length, scheme.signatureBytes);
    });

    it("verifies its own signature", () => {
      assert.equal(scheme.verify(signature, message, publicKey), true);
    });

    it("rejects a flipped signature byte, another message and another key", () => {
      const flipped = signature.slice();
      flipped[10] = (flipped[10] ?? 0) ^ 0x80;
      assert.equal(scheme.verify(flipped, message, publicKey), false);
      assert.equal(scheme.verify(signature, new TextEncoder().encode("other"), publicKey), false);
      assert.equal(scheme.verify(signature, message, scheme.keygen().publicKey), false);
    });

    it("derives the same key from the same seed", () => {
      const seed = new Uint8Array(scheme.seedBytes).fill(7);
      assert.deepEqual(scheme.keygen(seed).publicKey, scheme.keygen(seed).publicKey);
    });
  });
}
