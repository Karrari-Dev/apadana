#!/usr/bin/env node

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "src");
const rawShadow = /(?<![A-Za-z-])shadow-(?:sm|md|lg|xl|2xl|none)(?![A-Za-z0-9-])/;

const hits = [];

function walk(dir) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walk(full);
      continue;
    }
    if (!entry.name.endsWith(".ts") && !entry.name.endsWith(".tsx")) continue;
    const text = fs.readFileSync(full, "utf8");
    const lines = text.split(/\r?\n/);
    lines.forEach((line, i) => {
      if (rawShadow.test(line)) {
        hits.push(`${path.relative(root, full).replaceAll("\\", "/")}:${i + 1}:${line.trim()}`);
      }
    });
  }
}

walk(root);

if (hits.length) {
  console.error("Raw Tailwind shadow classes found:\n" + hits.join("\n"));
  process.exit(1);
}

console.log("check:shadow OK — no raw Tailwind shadows in src/**/*.{ts,tsx}");
