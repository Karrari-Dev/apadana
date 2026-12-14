import { spawnSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { resolve, dirname } from "node:path";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const version = readFileSync(resolve(root, "../VERSION"), "utf8").trim();
if (!/^\d+\.\d+\.\d+$/.test(version)) throw new Error("Unexpected Go panel version");
if (existsSync(resolve(root, "src/app/dev"))) throw new Error("Review routes must not enter product build");
const result = spawnSync(process.execPath, [resolve(root, "node_modules/next/dist/bin/next"), "build"], {
  cwd: root, stdio: "inherit",
  env: { ...process.env, APADANA_STATIC_UI: "1", NEXT_PUBLIC_APADANA_STATIC_UI: "1", NEXT_TELEMETRY_DISABLED: "1" },
});
if (result.error || result.status !== 0) process.exit(result.status || 1);
const verify = spawnSync(process.execPath, [resolve(root, "scripts/verify-go-static.mjs")], { cwd: root, stdio: "inherit" });
process.exit(verify.status || (verify.error ? 1 : 0));
