// The offline demo: real keys, real signatures, and every check that does not need a network.
import { bytesToHex, encodeAbiParameters, encodeFunctionData, hexToBytes, keccak256, parseEther, size, type Address, type Hex } from "viem";
import { accountAbi, factoryAbi } from "./abi.ts";
import { predictAccountAddress } from "./account.ts";
import { artifactsAvailable, loadArtifact } from "./artifacts.ts";
import { LocalChain } from "./localevm.ts";
import { encodePrecompileInput, packUserOpSignature, precompileGas, runPrecompile } from "./precompile.ts";
import { getScheme, type SchemeName } from "./schemes.ts";
import {
  ENTRY_POINT_V08,
  buildUserOp,
  encodeExecute,
  encodeInitCode,
  estimatePreVerificationGas,
  getUserOpHash,
  type PackedUserOperation,
} from "./userop.ts";

export interface OpReport {
  label: string;
  userOpHash: Hex;
  signatureBytes: number;
  userOpSignatureBytes: number;
  precompile: string;
  precompileInputBytes: number;
  precompileGas: bigint;
  nobleVerify: boolean;
  modelVerify: boolean;
  tamperedRejected: boolean;
  evmValidation: number | undefined;
  evmTamperedValidation: number | undefined;
}

export interface OfflineReport {
  scheme: SchemeName;
  sender: Address;
  factory: Address;
  entryPoint: Address;
  ownerPubKeyHash: Hex;
  ops: OpReport[];
  recipientBalance: bigint;
}

const DEPLOYER: Address = "0x00000000000000000000000000000000000000d0";
const RECIPIENT: Address = "0x000000000000000000000000000000000000dEaD";

export async function runOfflineDemo(
  schemeName: SchemeName,
  log: (line: string) => void = () => {},
  opts: { chainId?: number; salt?: bigint; seed?: Uint8Array } = {},
): Promise<OfflineReport> {
  if (!artifactsAvailable()) throw new Error('compiled contracts not found; run "npm run compile" first');
  const scheme = getScheme(schemeName);
  const chainId = opts.chainId ?? 31337;
  const salt = opts.salt ?? 0n;
  const entryPoint = ENTRY_POINT_V08;

  log(`scheme            ${scheme.label} (${scheme.standard}), precompile ${scheme.precompile}`);
  const t0 = Date.now();
  const { publicKey, secretKey } = scheme.keygen(opts.seed);
  log(`keygen            public key ${publicKey.length} bytes, secret key ${secretKey.length} bytes (${Date.now() - t0} ms)`);
  const ownerPubKeyHash = keccak256(bytesToHex(publicKey));

  const chain = await LocalChain.create();
  const factoryArt = loadArtifact("XOnePQAccountFactory");
  const factory = (await chain.deploy(
    (factoryArt.bytecode + encodeAbiParameters([{ type: "address" }], [entryPoint]).slice(2)) as Hex,
    DEPLOYER,
  )) as Address;
  log(`factory           ${factory} (in-memory EVM)`);

  const sender = predictAccountAddress({ factory, entryPoint, scheme: scheme.contractId, ownerPubKeyHash, salt });
  const onChain = await chain.call({
    from: entryPoint,
    to: factory,
    data: encodeFunctionData({ abi: factoryAbi, functionName: "getAddress", args: [scheme.contractId, ownerPubKeyHash, salt] }),
    isStatic: true,
  });
  if (`0x${onChain.returnData.slice(-40)}`.toLowerCase() !== sender.toLowerCase()) {
    throw new Error("counterfactual address differs between the TypeScript model and the factory");
  }
  log(`account           ${sender} (counterfactual, matches factory.getAddress)`);

  const initCode = encodeInitCode(factory, scheme.contractId, ownerPubKeyHash, salt);
  const base = {
    sender,
    verificationGasLimit: 600_000n,
    callGasLimit: 120_000n,
    preVerificationGas: 0n,
    maxFeePerGas: 2_000_000_000n,
    maxPriorityFeePerGas: 1_000_000_000n,
  };
  const deployOp = buildUserOp({ ...base, nonce: 0n, initCode, callData: "0x" });
  const transferOp = buildUserOp({ ...base, nonce: 1n, callData: encodeExecute(RECIPIENT, 1n) });
  const unsigned: [string, PackedUserOperation][] = [
    ["userop #1 deploy", deployOp],
    ["userop #2 transfer", transferOp],
  ];

  // The account does not exist yet; deploy it the way the EntryPoint would, from the factory.
  const created = await chain.call({
    from: entryPoint,
    to: factory,
    data: encodeFunctionData({ abi: factoryAbi, functionName: "createAccount", args: [scheme.contractId, ownerPubKeyHash, salt] }),
  });
  if (!created.ok) throw new Error(`createAccount failed: ${created.error}`);
  await chain.setBalance(sender, parseEther("1"));

  const ops: OpReport[] = [];
  for (const [label, draft] of unsigned) {
    const sized = { ...draft, signature: packUserOpSignature(publicKey, new Uint8Array(scheme.signatureBytes)) };
    const withGas = { ...draft, preVerificationGas: estimatePreVerificationGas(sized) };
    const userOpHash = getUserOpHash(withGas, entryPoint, chainId);
    const hashBytes = hexToBytes(userOpHash);

    const t1 = Date.now();
    const signature = scheme.sign(hashBytes, secretKey);
    const signMs = Date.now() - t1;
    const signed: PackedUserOperation = { ...withGas, signature: packUserOpSignature(publicKey, signature) };

    const input = encodePrecompileInput(scheme, { publicKey, signature, message: hashBytes });
    const nobleVerify = scheme.verify(signature, hashBytes, publicKey);
    const model = runPrecompile(scheme.precompile, input);
    const modelVerify = model.output[31] === 1;

    const flipped = signature.slice();
    flipped[0] = (flipped[0] ?? 0) ^ 0x01;
    const tamperedInput = encodePrecompileInput(scheme, { publicKey, signature: flipped, message: hashBytes });
    const tamperedRejected = runPrecompile(scheme.precompile, tamperedInput).output[31] === 0;

    const validate = async (op: PackedUserOperation): Promise<number> => {
      const r = await chain.call({
        from: entryPoint,
        to: sender,
        data: encodeFunctionData({ abi: accountAbi, functionName: "validateUserOp", args: [op, userOpHash, 0n] }),
      });
      if (!r.ok) throw new Error(`validateUserOp reverted: ${r.error}`);
      return Number(BigInt(r.returnData));
    };
    const evmValidation = await validate(signed);
    const evmTamperedValidation = await validate({ ...signed, signature: packUserOpSignature(publicKey, flipped) });

    log(`${label}`);
    log(`  userOpHash      ${userOpHash}`);
    log(`  signature       ${signature.length} bytes (signed in ${signMs} ms); userOp.signature ${size(signed.signature)} bytes`);
    log(`  precompile      ${scheme.precompile} input ${input.length} bytes = pk ${publicKey.length} + sig ${signature.length} + msg ${hashBytes.length}`);
    log(`  verify gas      ${precompileGas(scheme, hashBytes.length)} (${scheme.baseGas} + ${scheme.gasPerWord} per 32-byte word)`);
    log(`  signature check library ${nobleVerify}, precompile model ${modelVerify}, flipped byte rejected ${tamperedRejected}`);
    log(`  validateUserOp  returns ${evmValidation} (0 = valid); with the flipped byte returns ${evmTamperedValidation} (1 = failed)`);
    ops.push({
      label,
      userOpHash,
      signatureBytes: signature.length,
      userOpSignatureBytes: size(signed.signature),
      precompile: scheme.precompile,
      precompileInputBytes: input.length,
      precompileGas: precompileGas(scheme, hashBytes.length),
      nobleVerify,
      modelVerify,
      tamperedRejected,
      evmValidation,
      evmTamperedValidation,
    });

    if (label.includes("transfer")) {
      const r = await chain.call({ from: entryPoint, to: sender, data: encodeExecute(RECIPIENT, 1n) });
      if (!r.ok) throw new Error(`execute failed: ${r.error}`);
    }
  }

  const recipientBalance = await chain.balanceOf(RECIPIENT);
  log(`transfer          recipient balance after execute: ${recipientBalance} wei`);
  return { scheme: schemeName, sender, factory, entryPoint, ownerPubKeyHash, ops, recipientBalance };
}
