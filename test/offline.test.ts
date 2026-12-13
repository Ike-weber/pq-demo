import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { runOfflineDemo } from "../src/offline.ts";
import { SCHEME_NAMES } from "../src/schemes.ts";

for (const name of SCHEME_NAMES) {
  describe(`offline demo, ${name}`, () => {
    it("signs two user operations and every check passes", async () => {
      const report = await runOfflineDemo(name);
      assert.equal(report.ops.length, 2);
      for (const op of report.ops) {
        assert.equal(op.nobleVerify, true);
        assert.equal(op.modelVerify, true);
        assert.equal(op.tamperedRejected, true);
        assert.equal(op.evmValidation, 0);
        assert.equal(op.evmTamperedValidation, 1);
      }
      assert.equal(report.recipientBalance, 1n);
    });
  });
}
