import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  concatHex,
  decodeFunctionData,
  encodeAbiParameters,
  keccak256,
  pad,
  slice,
  stringToHex,
  toHex,
  type Address,
  type Hex,
} from "viem";
import { accountAbi, factoryAbi } from "../src/abi.ts";
import {
  BundlerClient,
  ENTRY_POINT_V08,
  buildUserOp,
  calldataGas,
  encodeExecute,
  encodeExecuteBatch,
  encodeInitCode,
  getUserOpHash,
  packUint128Pair,
  toRpcUserOp,
  unpackUint128Pair,
} from "../src/userop.ts";

const sender: Address = "0x1111111111111111111111111111111111111111";
const factory: Address = "0x2222222222222222222222222222222222222222";
const target: Address = "0x3333333333333333333333333333333333333333";
const ownerHash = keccak256("0x1234");

const op = buildUserOp({
  sender,
  nonce: 5n,
  initCode: encodeInitCode(factory, 1, ownerHash, 9n),
  callData: encodeExecute(target, 7n, "0xdeadbeef"),
  verificationGasLimit: 500_000n,
  callGasLimit: 100_000n,
  preVerificationGas: 60_000n,
  maxFeePerGas: 3_000_000_000n,
  maxPriorityFeePerGas: 1_000_000_000n,
});

describe("packed user operation", () => {
  it("packs gas limits and fees as high|low uint128 words", () => {
    assert.equal(op.accountGasLimits, concatHex([pad(toHex(500_000n), { size: 16 }), pad(toHex(100_000n), { size: 16 })]));
    assert.deepEqual(unpackUint128Pair(op.gasFees), [1_000_000_000n, 3_000_000_000n]);
    assert.throws(() => packUint128Pair(1n << 128n, 0n), /uint128/);
    assert.throws(() => unpackUint128Pair("0x01"), /bytes32/);
  });

  it("defaults to empty paymaster data and an empty signature", () => {
    assert.equal(op.paymasterAndData, "0x");
    assert.equal(op.signature, "0x");
  });
});

describe("initCode", () => {
  it("is the factory address followed by createAccount calldata", () => {
    assert.equal(slice(op.initCode, 0, 20), factory);
    const decoded = decodeFunctionData({ abi: factoryAbi, data: slice(op.initCode, 20) });
    assert.equal(decoded.functionName, "createAccount");
    assert.deepEqual(decoded.args, [1, ownerHash, 9n]);
  });
});

describe("callData", () => {
  it("encodes execute", () => {
    const d = decodeFunctionData({ abi: accountAbi, data: op.callData });
    assert.equal(d.functionName, "execute");
    assert.deepEqual(d.args, [target, 7n, "0xdeadbeef"]);
  });

  it("encodes executeBatch", () => {
    const calls = [
      { target, value: 1n, data: "0x" as Hex },
      { target: sender, value: 0n, data: "0xaabb" as Hex },
    ];
    const d = decodeFunctionData({ abi: accountAbi, data: encodeExecuteBatch(calls) });
    assert.equal(d.functionName, "executeBatch");
    assert.deepEqual(d.args, [calls]);
  });
});

describe("userOpHash", () => {
  it("is the v0.8 EIP-712 digest", () => {
    const typeHash = keccak256(
      stringToHex(
        "PackedUserOperation(address sender,uint256 nonce,bytes initCode,bytes callData,bytes32 accountGasLimits,uint256 preVerificationGas,bytes32 gasFees,bytes paymasterAndData)",
      ),
    );
    const structHash = keccak256(
      encodeAbiParameters(
        [{ type: "bytes32" }, { type: "address" }, { type: "uint256" }, { type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint256" }, { type: "bytes32" }, { type: "bytes32" }],
        [typeHash, op.sender, op.nonce, keccak256(op.initCode), keccak256(op.callData), op.accountGasLimits, op.preVerificationGas, op.gasFees, keccak256(op.paymasterAndData)],
      ),
    );
    const domainTypeHash = keccak256(stringToHex("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"));
    const domainSeparator = keccak256(
      encodeAbiParameters(
        [{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint256" }, { type: "address" }],
        [domainTypeHash, keccak256(stringToHex("ERC4337")), keccak256(stringToHex("1")), 31337n, ENTRY_POINT_V08],
      ),
    );
    const expected = keccak256(concatHex(["0x1901", domainSeparator, structHash]));
    assert.equal(getUserOpHash(op, ENTRY_POINT_V08, 31337), expected);
  });

  it("ignores the signature and depends on chain id, entry point and every other field", () => {
    const h = getUserOpHash(op, ENTRY_POINT_V08, 1);
    assert.equal(getUserOpHash({ ...op, signature: "0xabcd" }, ENTRY_POINT_V08, 1), h);
    assert.notEqual(getUserOpHash(op, ENTRY_POINT_V08, 2), h);
    assert.notEqual(getUserOpHash(op, factory, 1), h);
    assert.notEqual(getUserOpHash({ ...op, nonce: 6n }, ENTRY_POINT_V08, 1), h);
    assert.notEqual(getUserOpHash({ ...op, callData: "0x" }, ENTRY_POINT_V08, 1), h);
  });
});

describe("RPC encoding and bundler client", () => {
  it("unpacks the operation for eth_sendUserOperation", () => {
    const rpc = toRpcUserOp({ ...op, signature: "0xaa" });
    assert.equal(rpc.factory, factory);
    assert.equal(rpc.factoryData, slice(op.initCode, 20));
    assert.equal(rpc.nonce, "0x5");
    assert.equal(rpc.verificationGasLimit, toHex(500_000n));
    assert.equal(rpc.callGasLimit, toHex(100_000n));
    assert.equal(rpc.maxFeePerGas, toHex(3_000_000_000n));
    assert.equal(rpc.maxPriorityFeePerGas, toHex(1_000_000_000n));
    assert.equal("paymaster" in rpc, false);
    const noInit = toRpcUserOp({ ...op, initCode: "0x" });
    assert.equal("factory" in noInit, false);
  });

  it("calls the three bundler methods", async () => {
    const seen: { method: string; params: unknown[] }[] = [];
    const stub = (async (_url: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as { id: number; method: string; params: unknown[] };
      seen.push({ method: body.method, params: body.params });
      const results: Record<string, unknown> = {
        eth_estimateUserOperationGas: { preVerificationGas: "0x10", verificationGasLimit: "0x20", callGasLimit: "0x30" },
        eth_sendUserOperation: "0xabc0",
        eth_getUserOperationReceipt: { userOpHash: "0xabc0", success: true, actualGasCost: "0x1", actualGasUsed: "0x2", receipt: { transactionHash: "0xdef0", blockNumber: "0x3" } },
      };
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: results[body.method] }), { status: 200 });
    }) as typeof fetch;
    const client = new BundlerClient("http://bundler.invalid", stub);
    assert.deepEqual(await client.estimateUserOperationGas(op, ENTRY_POINT_V08), {
      preVerificationGas: 16n,
      verificationGasLimit: 32n,
      callGasLimit: 48n,
    });
    assert.equal(await client.sendUserOperation(op, ENTRY_POINT_V08), "0xabc0");
    const receipt = await client.waitForReceipt("0xabc0", 1000, 1);
    assert.equal(receipt.success, true);
    assert.deepEqual(seen.map((s) => s.method), ["eth_estimateUserOperationGas", "eth_sendUserOperation", "eth_getUserOperationReceipt"]);
    assert.equal(seen[1]?.params[1], ENTRY_POINT_V08);
  });

  it("surfaces a JSON-RPC error", async () => {
    const stub = (async () => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32500, message: "AA23 reverted" } }), { status: 200 })) as unknown as typeof fetch;
    await assert.rejects(new BundlerClient("http://bundler.invalid", stub).sendUserOperation(op, ENTRY_POINT_V08), /AA23 reverted/);
  });
});

describe("calldata gas", () => {
  it("charges 16 per non-zero byte and 4 per zero byte", () => {
    assert.equal(calldataGas("0x00ff00ff"), 40n);
  });
});
