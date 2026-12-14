import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { createHash } from "node:crypto";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const output = resolve(root, "out");
const version = readFileSync(resolve(root, "../VERSION"), "utf8").trim();
if (!existsSync(output)) {
  if (process.env.APADANA_STATIC_UI === "1") throw new Error("Missing static output");
  process.exit(0);
}
for (const path of ["index.html", "login/index.html", "setup/index.html", "users/index.html", "users/_/index.html", "sub/_/index.html"]) {
  if (!existsSync(resolve(output, path))) throw new Error(`Missing product route: ${path}`);
}
const inventory = [];
function visit(directory) {
  for (const name of readdirSync(directory).sort()) {
    const path = resolve(directory, name);
    const rel = relative(output, path).replaceAll("\\", "/");
    if (rel === "go-ui-manifest.json") continue;
    if (statSync(path).isDirectory()) { visit(path); continue; }
    if (rel.split("/").includes("dev") || rel.includes("review") || /(?:\.map|\.test\.[^/]+)$/.test(rel)) throw new Error("Non-product asset in export");
    const bytes = readFileSync(path);
    inventory.push({ path: rel, size: bytes.length, sha256: createHash("sha256").update(bytes).digest("hex") });
  }
}
visit(output);
writeFileSync(resolve(output, "go-ui-manifest.json"), JSON.stringify({ version, backend: "go", schema: 1, files: inventory }, null, 2) + "\n");
console.log(`Verified ${inventory.length} static product assets (Go ${version}); no dev/review routes.`);
