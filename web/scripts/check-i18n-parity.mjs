#!/usr/bin/env node

import esbuild from "esbuild";
import { fileURLToPath, pathToFileURL } from "node:url";
import path from "node:path";
import fs from "node:fs/promises";
import os from "node:os";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function loadModule(relPath) {
  const entry = path.join(__dirname, relPath);
  const result = await esbuild.build({
    entryPoints: [entry],
    bundle: true,
    write: false,
    format: "esm",
    platform: "node",
    target: "node18",
  });
  const code = result.outputFiles[0].text;
  const tmpFile = path.join(
    os.tmpdir(),
    `apadana-i18n-check-${Date.now()}-${Math.random().toString(36).slice(2)}.mjs`,
  );
  await fs.writeFile(tmpFile, code);
  try {
    return await import(pathToFileURL(tmpFile).href);
  } finally {
    await fs.unlink(tmpFile).catch(() => {});
  }
}

function flattenKeys(obj, prefix = "") {
  const keys = [];
  for (const [key, value] of Object.entries(obj)) {
    const keyPath = prefix ? `${prefix}.${key}` : key;
    if (value && typeof value === "object" && !Array.isArray(value)) {
      const isPlural = typeof value.one === "string" && typeof value.other === "string";
      if (isPlural) {
        keys.push(keyPath);
      } else {
        keys.push(...flattenKeys(value, keyPath));
      }
    } else {
      keys.push(keyPath);
    }
  }
  return keys;
}

async function main() {
  const { en } = await loadModule("../src/lib/i18n/messages/en.ts");
  const { fa } = await loadModule("../src/lib/i18n/messages/fa.ts");

  const enKeys = new Set(flattenKeys(en));
  const faKeys = new Set(flattenKeys(fa));

  const missingInFa = [...enKeys].filter((key) => !faKeys.has(key));
  const missingInEn = [...faKeys].filter((key) => !enKeys.has(key));

  if (missingInFa.length === 0 && missingInEn.length === 0) {
    console.log(`i18n parity OK (${enKeys.size} keys).`);
    return;
  }

  if (missingInFa.length > 0) {
    console.error(`Missing in fa.ts (${missingInFa.length}):`);
    for (const key of missingInFa) console.error(`  - ${key}`);
  }
  if (missingInEn.length > 0) {
    console.error(`Missing in en.ts (${missingInEn.length}):`);
    for (const key of missingInEn) console.error(`  - ${key}`);
  }
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err);
  process.exitCode = 1;
});
