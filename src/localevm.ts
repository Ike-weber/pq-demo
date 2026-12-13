// An in-memory EVM with the two xOneRS verify precompiles installed, so the contracts can be
// exercised without a node. The precompile behaviour comes from runPrecompile (src/precompile.ts).
import { EVM, EVMError, createEVM, type ExecResult, type PrecompileInput } from "@ethereumjs/evm";
import { Address, createAccount, createAddressFromString, hexToBytes as ejsHexToBytes } from "@ethereumjs/util";
import { bytesToHex, type Hex } from "viem";
import { SCHEMES } from "./schemes.ts";
import { runPrecompile } from "./precompile.ts";

export interface CallResult {
  ok: boolean;
  returnData: Hex;
  gasUsed: bigint;
  error?: string;
}

function precompileFor(address: string) {
  return (input: PrecompileInput): ExecResult => {
    const r = runPrecompile(address, input.data, input.gasLimit);
    if (!r.ok) {
      return { executionGasUsed: input.gasLimit, returnValue: new Uint8Array(), exceptionError: new EVMError(EVMError.errorMessages.OUT_OF_GAS) };
    }
    return { executionGasUsed: r.gasUsed, returnValue: r.output };
  };
}

export class LocalChain {
  readonly evm: EVM;

  private constructor(evm: EVM) {
    this.evm = evm;
  }

  static async create(): Promise<LocalChain> {
    const evm = await createEVM({
      customPrecompiles: Object.values(SCHEMES).map((s) => ({ address: s.precompile, function: precompileFor(s.precompile) })),
    });
    return new LocalChain(evm);
  }

  private addr(a: string): Address {
    return createAddressFromString(a);
  }

  /** Deploy creation code (constructor arguments already appended) and return the new address. */
  async deploy(creationCode: Hex, from: string): Promise<Hex> {
    const r = await this.evm.runCall({
      caller: this.addr(from),
      data: ejsHexToBytes(creationCode),
      gasLimit: 30_000_000n,
      skipBalance: true,
    });
    if (r.execResult.exceptionError || !r.createdAddress) {
      throw new Error(`deployment failed: ${r.execResult.exceptionError?.error ?? "no address"}`);
    }
    return r.createdAddress.toString() as Hex;
  }

  async call(opts: { from: string; to: string; data: Hex; value?: bigint; gasLimit?: bigint; isStatic?: boolean }): Promise<CallResult> {
    const r = await this.evm.runCall({
      caller: this.addr(opts.from),
      to: this.addr(opts.to),
      data: ejsHexToBytes(opts.data),
      value: opts.value ?? 0n,
      gasLimit: opts.gasLimit ?? 30_000_000n,
      isStatic: opts.isStatic,
      skipBalance: true,
    });
    const err = r.execResult.exceptionError;
    return {
      ok: !err,
      returnData: bytesToHex(r.execResult.returnValue),
      gasUsed: r.execResult.executionGasUsed,
      error: err ? String(err.error) : undefined,
    };
  }

  async balanceOf(address: string): Promise<bigint> {
    const acc = await this.evm.stateManager.getAccount(this.addr(address));
    return acc?.balance ?? 0n;
  }

  async codeOf(address: string): Promise<Hex> {
    return bytesToHex(await this.evm.stateManager.getCode(this.addr(address)));
  }

  async setBalance(address: string, balance: bigint): Promise<void> {
    const a = this.addr(address);
    const acc = (await this.evm.stateManager.getAccount(a)) ?? createAccount({ balance });
    acc.balance = balance;
    await this.evm.stateManager.putAccount(a, acc);
  }
}
