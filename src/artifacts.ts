import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import type { Abi, Hex } from "viem";

export interface Artifact {
  contractName: string;
  abi: Abi;
  bytecode: Hex;
  deployedBytecode: Hex;
}

const outDir = join(resolve(dirname(fileURLToPath(import.meta.url)), ".."), "out");

/** Load a compiled artifact written by `npm run compile`. */
export function loadArtifact(name: "XOnePQAccount" | "XOnePQAccountFactory"): Artifact {
  try {
    return JSON.parse(readFileSync(join(outDir, `${name}.json`), "utf8")) as Artifact;
  } catch {
    throw new Error(`artifact ${name} not found in out/; run "npm run compile" first`);
  }
}

export function artifactsAvailable(): boolean {
  try {
    loadArtifact("XOnePQAccount");
    loadArtifact("XOnePQAccountFactory");
    return true;
  } catch {
    return false;
  }
}
