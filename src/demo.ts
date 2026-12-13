// CLI: node src/demo.ts --scheme ml-dsa-65|slh-dsa-sha2-128s [--mode offline|live]
import { parseArgs } from "node:util";
import { SCHEME_NAMES, getScheme } from "./schemes.ts";
import { runOfflineDemo } from "./offline.ts";
import { readLiveConfig, runLiveDemo } from "./live.ts";

try {
  process.loadEnvFile(".env");
} catch {
  // no .env file: environment variables only
}

const { values } = parseArgs({
  options: {
    scheme: { type: "string", default: "ml-dsa-65" },
    mode: { type: "string" },
    help: { type: "boolean", short: "h", default: false },
  },
});

if (values.help) {
  console.log(`usage: node src/demo.ts [--scheme ${SCHEME_NAMES.join("|")}] [--mode offline|live]
  offline (default when RPC_URL is unset): real keys and signatures, no network
  live: needs RPC_URL, BUNDLER_URL, FACTORY_ADDRESS, FUNDER_PRIVATE_KEY (see .env.example)`);
  process.exit(0);
}

const scheme = getScheme(values.scheme ?? "ml-dsa-65");
const mode = values.mode ?? (process.env.RPC_URL ? "live" : "offline");
const log = (line: string) => console.log(line);

if (mode === "offline") {
  const report = await runOfflineDemo(scheme.name, log);
  const ok = report.ops.every(
    (o) => o.nobleVerify && o.modelVerify && o.tamperedRejected && o.evmValidation === 0 && o.evmTamperedValidation === 1,
  );
  console.log(ok ? `OK: ${scheme.label} user operations verified offline` : "FAILED: a check did not pass");
  process.exit(ok ? 0 : 1);
} else if (mode === "live") {
  await runLiveDemo(scheme.name, readLiveConfig(process.env), log);
} else {
  console.error(`unknown mode "${mode}"; use offline or live`);
  process.exit(2);
}
