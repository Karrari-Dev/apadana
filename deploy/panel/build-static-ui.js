#!/usr/bin/env node
/**
 * Cross-platform static UI build.
 * Writes .env.production so Next ALWAYS inlines NEXT_PUBLIC_APADANA_STATIC_UI=1
 * into client bundles (next.config env alone has been unreliable here).
 */
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const webRoot = path.resolve(__dirname, "..", "..", "web");
const mw = path.join(webRoot, "src", "middleware.ts");
const mwBak = path.join(webRoot, "src", "middleware.ts.phase3.bak");
const envFile = path.join(webRoot, ".env.production");
const envBak = path.join(webRoot, ".env.production.apadana.bak");
const envLocal = path.join(webRoot, ".env.local");
const envLocalBak = path.join(webRoot, ".env.local.apadana.bak");

const envContents = [
  "APADANA_STATIC_UI=1",
  "NEXT_PUBLIC_APADANA_STATIC_UI=1",
  "",
].join("\n");

let restored = false;
function restore() {
  if (restored) return;
  if (fs.existsSync(mwBak) && !fs.existsSync(mw)) {
    fs.renameSync(mwBak, mw);
  }
  if (fs.existsSync(envLocalBak) && !fs.existsSync(envLocal)) {
    fs.renameSync(envLocalBak, envLocal);
  }
  if (fs.existsSync(envBak)) {
    if (fs.existsSync(envFile)) fs.unlinkSync(envFile);
    fs.renameSync(envBak, envFile);
  } else if (fs.existsSync(envFile)) {
    const raw = fs.readFileSync(envFile, "utf8");
    if (raw.includes("NEXT_PUBLIC_APADANA_STATIC_UI=1") && raw.trim().split("\n").length <= 3) {
      fs.unlinkSync(envFile);
    }
  }
  restored = true;
}

process.on("exit", restore);
process.on("SIGINT", () => {
  restore();
  process.exit(130);
});

if (fs.existsSync(envFile)) {
  fs.renameSync(envFile, envBak);
}
fs.writeFileSync(envFile, envContents);

if (fs.existsSync(envLocal)) {
  fs.renameSync(envLocal, envLocalBak);
}

if (fs.existsSync(mw)) {
  fs.renameSync(mw, mwBak);
}

console.log("build-static-ui: APADANA_STATIC_UI=1 NEXT_PUBLIC_APADANA_STATIC_UI=1");
const spawnEnv = {
  ...process.env,
  APADANA_STATIC_UI: "1",
  NEXT_PUBLIC_APADANA_STATIC_UI: "1",
};
delete spawnEnv.NEXT_PUBLIC_REALTIME_WS_ORIGIN;
const result = spawnSync(
  process.platform === "win32" ? "npm.cmd" : "npm",
  ["run", "build"],
  {
    cwd: webRoot,
    stdio: "inherit",
    env: spawnEnv,
    shell: process.platform === "win32",
  },
);

restore();
process.exitCode = result.status === null ? 1 : result.status;
